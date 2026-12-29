#![forbid(unsafe_code)]

use crate::daemon::{CustodyMode, CustodyReport, DrainOutcome, TargetDaemon};
use crate::ipc::{
    AdminListScope, AdminRequest, AdmissionCode, AgentListScope, AgentRequest,
    DEFAULT_IPC_TIMEOUT_SECS, FrameError, IpcResponse, MAX_IPC_REPLY_BYTES, MAX_IPC_REQUEST_BYTES,
    REQUEST_FRAME_TIMEOUT, decode_admin_request, decode_agent_request, encode_reply_framed_bounded,
    encode_server_preface, read_request_frame_nb, write_all_nb,
};
use crate::os::{
    egid, euid, fchmod_fd, fchown_gid, harden_process, lchown_gid, mkdirat_mode,
    openat_dir_nofollow, peer_credentials, poll_readable_or_wake, unlink_in_dir,
};
use crate::route::{ConfigError, TargetConfig};
use crate::storage::{LifecycleState, default_anchor_dir_path};
use serde_json::json;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::fd::AsFd;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub(crate) struct ReadyNotifier {
    #[cfg(target_os = "linux")]
    target: Option<UnixSocketAddr>,
}

impl ReadyNotifier {
    pub(crate) fn from_env() -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        return Self::parse(std::env::var_os("NOTIFY_SOCKET").as_deref());
        #[cfg(not(target_os = "linux"))]
        Ok(Self {})
    }

    #[cfg(target_os = "linux")]
    fn parse(raw: Option<&OsStr>) -> Result<Self, String> {
        let Some(raw) = raw else {
            return Ok(Self { target: None });
        };
        let bytes = raw.as_bytes();
        let addr = match bytes {
            [] => return Err("invalid NOTIFY_SOCKET: empty".into()),
            _ if bytes.contains(&0) => return Err("invalid NOTIFY_SOCKET: contains NUL".into()),
            [b'/', ..] => UnixSocketAddr::from_pathname(Path::new(raw))
                .map_err(|e| format!("invalid NOTIFY_SOCKET path: {e}"))?,
            [b'@'] => return Err("invalid NOTIFY_SOCKET: empty abstract socket name".into()),
            [b'@', rest @ ..] => UnixSocketAddr::from_abstract_name(rest)
                .map_err(|e| format!("invalid NOTIFY_SOCKET abstract address: {e}"))?,
            _ => return Err("invalid NOTIFY_SOCKET: must start with '/' or '@'".into()),
        };
        Ok(Self { target: Some(addr) })
    }

    #[cfg(target_os = "linux")]
    fn send_dgram(&self, msg: &[u8]) -> Result<bool, String> {
        let Some(ref addr) = self.target else {
            return Ok(false);
        };
        let sock = UnixDatagram::unbound().map_err(|e| format!("notify socket: {e}"))?;
        sock.set_nonblocking(true)
            .map_err(|e| format!("notify nonblocking: {e}"))?;
        sock.send_to_addr(msg, addr)
            .map_err(|e| format!("notify send failed: {e}"))?;
        Ok(true)
    }

    fn notify_ready(&self) -> Result<bool, String> {
        #[cfg(target_os = "linux")]
        return self.send_dgram(b"READY=1\n");
        #[cfg(not(target_os = "linux"))]
        Ok(false)
    }

    fn notify_stopping(&self) {
        #[cfg(target_os = "linux")]
        let _ = self.send_dgram(b"STOPPING=1\n");
    }
}

pub(crate) const ADMIN_MAX_CONNECTIONS: usize = 8;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(3);
const WORKER_STACK_BYTES: usize = 512 * 1024;

struct PoolJob {
    stream: UnixStream,
    lease: ConnSlotGuard,
    peer_uid: u32,
    is_admin: bool,
}

struct IdleWaiter<J> {
    job: Option<J>,
    woken: bool,
}

type WaiterHandle<J> = Arc<(Mutex<IdleWaiter<J>>, Condvar)>;

struct PoolInner<J> {
    queue: VecDeque<J>,
    idle_stack: Vec<WaiterHandle<J>>,
    live_workers: usize,
    starting_workers: usize,
    closed: bool,
}

struct WorkerPool<J, F, E> {
    name: &'static str,
    max_workers: usize,
    idle_timeout: Duration,
    handler: F,
    on_empty: E,
    inner: Mutex<PoolInner<J>>,
}

struct WorkerExitGuard<'a, J, F, E> {
    pool: &'a WorkerPool<J, F, E>,
    counted_down: bool,
}

impl<J, F, E> Drop for WorkerExitGuard<'_, J, F, E> {
    fn drop(&mut self) {
        if !self.counted_down {
            let mut state = self.pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            state.live_workers = state.live_workers.saturating_sub(1);
            if state.live_workers == 0 && state.closed {
                state.queue.clear();
            }
        }
    }
}

impl<J, F, E> WorkerPool<J, F, E>
where
    J: Send + 'static,
    F: Fn(J) + Send + Sync + 'static,
    E: Fn() + Send + Sync + 'static,
{
    fn new(
        name: &'static str,
        max_workers: usize,
        idle_timeout: Duration,
        handler: F,
        on_empty: E,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            max_workers: max_workers.max(1),
            idle_timeout,
            handler,
            on_empty,
            inner: Mutex::new(PoolInner {
                queue: VecDeque::new(),
                idle_stack: Vec::new(),
                live_workers: 0,
                starting_workers: 0,
                closed: false,
            }),
        })
    }

    fn dispatch(self: &Arc<Self>, job: J, active_demand: usize) -> Result<(), J> {
        let target_cap = active_demand.max(1).min(self.max_workers);
        let need_spawn = {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return Err(job);
            }
            let mut pending_job = Some(job);
            while let Some(waiter) = state.idle_stack.pop() {
                let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                if !w.woken {
                    w.job = pending_job.take();
                    w.woken = true;
                    waiter.1.notify_one();
                    return Ok(());
                }
            }
            if let Some(job) = pending_job {
                state.queue.push_back(job);
            }
            if state.queue.len() > state.starting_workers && state.live_workers < target_cap {
                state.live_workers += 1;
                state.starting_workers += 1;
                true
            } else {
                false
            }
        };

        if need_spawn {
            let pool = Arc::clone(self);
            let res = thread::Builder::new()
                .name(self.name.into())
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || pool.worker_loop());
            if res.is_err() {
                let stranded = {
                    let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    state.live_workers = state.live_workers.saturating_sub(1);
                    state.starting_workers = state.starting_workers.saturating_sub(1);
                    let mut handed = false;
                    if !state.queue.is_empty() {
                        while let Some(waiter) = state.idle_stack.pop() {
                            let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                            if !w.woken {
                                w.job = state.queue.pop_front();
                                w.woken = true;
                                waiter.1.notify_one();
                                handed = true;
                                break;
                            }
                        }
                    }
                    if !handed && state.idle_stack.is_empty() && state.starting_workers == 0 {
                        state.queue.pop_back()
                    } else {
                        None
                    }
                };
                if let Some(job) = stranded {
                    return Err(job);
                }
            }
        }
        Ok(())
    }

    fn worker_loop(self: Arc<Self>) {
        let mut exit_guard = WorkerExitGuard {
            pool: &self,
            counted_down: false,
        };
        let waiter: WaiterHandle<J> = Arc::new((
            Mutex::new(IdleWaiter {
                job: None,
                woken: false,
            }),
            Condvar::new(),
        ));
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.starting_workers = state.starting_workers.saturating_sub(1);
        loop {
            if let Some(job) = state.queue.pop_front() {
                drop(state);
                (self.handler)(job);
                state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                continue;
            }
            if state.closed {
                state.live_workers = state.live_workers.saturating_sub(1);
                exit_guard.counted_down = true;
                let became_empty = state.live_workers == 0;
                drop(state);
                if became_empty {
                    (self.on_empty)();
                }
                return;
            }
            {
                let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                w.job = None;
                w.woken = false;
            }
            state.idle_stack.push(Arc::clone(&waiter));
            drop(state);

            let idle_deadline = Instant::now() + self.idle_timeout;
            let handed_job = {
                let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
                while !w.woken {
                    let remaining = idle_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        w.woken = true;
                        break;
                    }
                    let (guard, wait_res) = waiter
                        .1
                        .wait_timeout(w, remaining)
                        .unwrap_or_else(|e| e.into_inner());
                    w = guard;
                    if !w.woken && wait_res.timed_out() {
                        w.woken = true;
                        break;
                    }
                }
                w.job.take()
            };

            if let Some(job) = handed_job {
                (self.handler)(job);
                state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                continue;
            }

            state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            state.idle_stack.retain(|x| !Arc::ptr_eq(x, &waiter));
            if !state.queue.is_empty() {
                continue;
            }
            state.live_workers = state.live_workers.saturating_sub(1);
            exit_guard.counted_down = true;
            let became_empty = state.live_workers == 0;
            drop(state);
            if became_empty {
                (self.on_empty)();
            }
            return;
        }
    }

    fn close(&self) {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        for waiter in state.idle_stack.drain(..) {
            let mut w = waiter.0.lock().unwrap_or_else(|e| e.into_inner());
            w.woken = true;
            waiter.1.notify_one();
        }
    }

    #[cfg(test)]
    fn live_workers(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .live_workers
    }
}

struct ConnSlotGuard {
    daemon: Arc<TargetDaemon>,
    is_admin: bool,
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        if self.is_admin {
            self.daemon
                .active_admin_connections
                .fetch_sub(1, Ordering::AcqRel);
        } else {
            self.daemon
                .active_agent_connections
                .fetch_sub(1, Ordering::AcqRel);
        }
        if self.daemon.is_draining() {
            let _guard = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
            self.daemon.attempt_condvar.notify_all();
        }
    }
}

fn reject_connection(mut stream: UnixStream, code: AdmissionCode) {
    let _ = stream.set_nonblocking(true);
    let preface = encode_server_preface(code, 0);
    let _ = stream.write(&preface);
}

fn file_is_private_to_uid(path: &Path, owner_uid: u32) -> Option<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Some(
            meta.is_file()
                && meta.uid() == owner_uid
                && matches!(meta.mode() & 0o7777, 0o600 | 0o400),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(false),
    }
}

fn check_sensitive_files_private(
    canonical_root: &Path,
    uid: u32,
    credential_file: Option<&str>,
    notes: &mut Vec<String>,
) -> bool {
    let mut sensitive_private = true;
    for rel in [
        "target.toml",
        "effects.sqlite3",
        "effects.sqlite3-wal",
        "effects.sqlite3-shm",
        "effects.sqlite3-journal",
    ] {
        if let Some(ok) = file_is_private_to_uid(&canonical_root.join(rel), uid)
            && !ok
        {
            sensitive_private = false;
            notes.push(format!(
                "{rel} is not strictly private to controller uid {uid} (expected 0600/0400)"
            ));
        }
    }
    if let Some(cf) = credential_file
        && let Some(ok) = file_is_private_to_uid(&canonical_root.join(cf), uid)
        && !ok
    {
        sensitive_private = false;
        notes.push(format!(
            "credential file '{cf}' is not strictly private to controller uid {uid}"
        ));
    }
    sensitive_private
}

fn check_three_account_subdir(
    dir_path: &Path,
    sock_name: &str,
    owner_uid: u32,
    notes: &mut Vec<String>,
) -> Option<(u32, bool)> {
    let meta = match fs::symlink_metadata(dir_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            notes.push(format!("cannot stat {}: {e}", dir_path.display()));
            return None;
        }
    };
    if !meta.file_type().is_dir() || meta.uid() != owner_uid || (meta.mode() & 0o7777) != 0o710 {
        return None;
    }
    let dir_gid = meta.gid();
    let mut sock_ok = true;
    let sock_path = dir_path.join(sock_name);
    match fs::symlink_metadata(&sock_path) {
        Ok(sm) => {
            if !sm.file_type().is_socket()
                || sm.uid() != owner_uid
                || sm.gid() != dir_gid
                || (sm.mode() & 0o7777) != 0o660
            {
                sock_ok = false;
                notes.push(format!(
                    "{sock_name} does not match expected three-account socket custody (uid {owner_uid}, gid {dir_gid}, mode 0660)"
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            sock_ok = false;
            notes.push(format!("cannot stat {sock_name}: {e}"));
        }
    }
    Some((dir_gid, sock_ok))
}

pub fn inspect_custody_mode(
    canonical_root: &Path,
    operator_uid: Option<u32>,
    credential_file: Option<&str>,
) -> CustodyReport {
    let mut notes = Vec::new();
    let uid = euid();
    let gid = egid();
    let Ok(root_meta) = fs::symlink_metadata(canonical_root) else {
        return CustodyReport {
            mode: CustodyMode::SingleUid,
            isolation_mode: "single_uid",
            duplicate_fence: false,
            credential_custody: false,
            credential_custody_status: "unverified",
            operator_separation: false,
            operator_separation_status: "unverified",
            controller_uid: uid,
            operator_uid,
            notes: vec!["cannot stat canonical root".into()],
        };
    };
    let mode = root_meta.mode() & 0o7777;

    if root_meta.uid() != uid {
        notes.push(format!(
            "root owned by uid {}, current controller uid is {uid}",
            root_meta.uid()
        ));
    }

    if root_meta.uid() == uid && mode == 0o711 {
        let admin_dir = check_three_account_subdir(
            &canonical_root.join("admin"),
            "admin.sock",
            uid,
            &mut notes,
        );
        let agent_dir = check_three_account_subdir(
            &canonical_root.join("agent"),
            "agent.sock",
            uid,
            &mut notes,
        );
        if let (Some((operator_gid, admin_sock_ok)), Some((agent_gid, agent_sock_ok))) =
            (admin_dir, agent_dir)
            && operator_gid != agent_gid
        {
            let sensitive_private =
                check_sensitive_files_private(canonical_root, uid, credential_file, &mut notes)
                    && admin_sock_ok
                    && agent_sock_ok;
            let (cred_custody, cred_status) = if sensitive_private {
                (true, "isolated")
            } else {
                (false, "unverified")
            };
            let (op_sep, op_status) = match operator_uid {
                Some(op) if op != 0 && op != uid => {
                    notes.push(format!(
                        "three-account mode active (root 0711, admin/ 0710 gid {operator_gid}, agent/ 0710 gid {agent_gid}, operator uid {op})"
                    ));
                    (
                        sensitive_private,
                        if sensitive_private {
                            "isolated"
                        } else {
                            "unverified"
                        },
                    )
                }
                _ => {
                    notes.push(format!(
                        "three-account directory layout active (root 0711, admin/ gid {operator_gid}, agent/ gid {agent_gid}); configure non-zero distinct target.operator_uid for operator delegation"
                    ));
                    (
                        sensitive_private,
                        if sensitive_private {
                            "isolated"
                        } else {
                            "unverified"
                        },
                    )
                }
            };
            return CustodyReport {
                mode: CustodyMode::ThreeAccount {
                    operator_gid,
                    agent_gid,
                },
                isolation_mode: "three_account",
                duplicate_fence: true,
                credential_custody: cred_custody,
                credential_custody_status: cred_status,
                operator_separation: op_sep,
                operator_separation_status: op_status,
                controller_uid: uid,
                operator_uid,
                notes,
            };
        }
        notes.push(
            "root mode 0711 requires controller-owned 0710 admin/ and agent/ subdirectories with disjoint groups for three-account custody"
                .into(),
        );
    }

    if (mode & 0o007) != 0 {
        notes.push(format!(
            "root is world-accessible ({mode:o}); tighten to 0711 (three-account), 0710, or 0700"
        ));
    }

    let is_two_uid = root_meta.uid() == uid && mode == 0o710 && root_meta.gid() != gid;
    if is_two_uid {
        let sensitive_private =
            check_sensitive_files_private(canonical_root, uid, credential_file, &mut notes);

        let (cred_custody, cred_status) = if sensitive_private {
            (true, "isolated")
        } else {
            (false, "unverified")
        };

        let (op_sep, op_status) = match operator_uid {
            Some(op) if op != uid => {
                notes.push(format!(
                    "admin.sock delegates operator access to uid {op}; operator separation holds only if agents run under a different UID than {op}"
                ));
                (false, "operator_uid_delegated")
            }
            _ => {
                notes.push(format!(
                    "two-UID mode active (root 0710, agent group gid {}); agent UID cannot read effects.sqlite3, credentials, or admin.sock",
                    root_meta.gid()
                ));
                (
                    sensitive_private,
                    if sensitive_private {
                        "isolated"
                    } else {
                        "unverified"
                    },
                )
            }
        };

        CustodyReport {
            mode: CustodyMode::TwoUid {
                agent_gid: root_meta.gid(),
            },
            isolation_mode: "two_uid",
            duplicate_fence: true,
            credential_custody: cred_custody,
            credential_custody_status: cred_status,
            operator_separation: op_sep,
            operator_separation_status: op_status,
            controller_uid: uid,
            operator_uid,
            notes,
        }
    } else {
        notes.push(
            "single-UID mode: credentials and operator access are not isolated from same-UID processes"
                .into(),
        );
        CustodyReport {
            mode: CustodyMode::SingleUid,
            isolation_mode: "single_uid",
            duplicate_fence: root_meta.uid() == uid && (mode & 0o007) == 0,
            credential_custody: false,
            credential_custody_status: "not_isolated",
            operator_separation: false,
            operator_separation_status: "not_isolated",
            controller_uid: uid,
            operator_uid,
            notes,
        }
    }
}

pub fn verify_approval_custody(
    canonical_root: &Path,
    config: &TargetConfig,
    anchor_base: Option<&Path>,
) -> Result<(), ConfigError> {
    if !config.has_approval_routes() {
        return Ok(());
    }
    if config.target.operator_uid.is_none_or(|u| u == 0) {
        return Err(ConfigError::new(
            "target.operator_uid",
            "approval_requires_operator_uid",
            "routes declaring [approval] require a non-zero target.operator_uid",
        ));
    }
    let custody = inspect_custody_mode(
        canonical_root,
        config.target.operator_uid,
        config.target.auth.credential_file.as_deref(),
    );
    if !custody.mode.is_isolated_multi_account() || !custody.credential_custody {
        return Err(ConfigError::new(
            "target",
            "approval_requires_distinct_agent_uid",
            "routes declaring [approval] require multi-account custody (three-account 0711 root with disjoint 0710 admin/ and agent/, or two-UID 0710 root, plus 0600/0400 config, database, and credential files)",
        ));
    }
    let anchor_dir = match anchor_base {
        Some(p) => p.to_path_buf(),
        None => default_anchor_dir_path()
            .map_err(|e| ConfigError::new("target", "approval_requires_distinct_agent_uid", e))?,
    };
    match fs::symlink_metadata(&anchor_dir) {
        Ok(meta) => {
            if !meta.is_dir() || meta.uid() != euid() || (meta.mode() & 0o7777) != 0o700 {
                return Err(ConfigError::new(
                    "target",
                    "approval_requires_distinct_agent_uid",
                    format!(
                        "witness anchor directory {} must be controller-owned mode 0700",
                        anchor_dir.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ConfigError::new(
                "target",
                "approval_requires_distinct_agent_uid",
                format!(
                    "cannot stat witness anchor directory {}: {e}",
                    anchor_dir.display()
                ),
            ));
        }
    }
    Ok(())
}

impl TargetDaemon {
    pub(super) fn verify_live_multi_account_custody(&self) -> Result<(), &'static str> {
        let custody = inspect_custody_mode(
            &self.canonical.path,
            self.config.target.operator_uid,
            self.config.target.auth.credential_file.as_deref(),
        );
        if !self.custody.is_isolated_multi_account()
            || custody.mode != self.custody
            || !custody.credential_custody
        {
            return Err("multi-account custody validation failed");
        }
        Ok(())
    }

    pub(super) fn peer_is_authorized_admin(&self, peer_uid: u32) -> bool {
        peer_uid == self.controller_uid || self.config.target.operator_uid == Some(peer_uid)
    }

    pub(super) fn peer_is_authorized_agent(&self, peer_uid: u32, peer_gid: u32) -> bool {
        if self.peer_is_authorized_admin(peer_uid) {
            return true;
        }
        match self.custody {
            CustodyMode::SingleUid => false,
            CustodyMode::TwoUid { agent_gid } | CustodyMode::ThreeAccount { agent_gid, .. } => {
                peer_gid == agent_gid
            }
        }
    }

    pub fn serve(self: Arc<Self>) -> Result<(), String> {
        self.serve_with_notifier(ReadyNotifier::default())
    }

    pub(crate) fn serve_with_notifier(
        self: Arc<Self>,
        notifier: ReadyNotifier,
    ) -> Result<(), String> {
        harden_process().map_err(|e| format!("process hardening failed: {e}"))?;

        let delegated_operator = self
            .config
            .target
            .operator_uid
            .is_some_and(|op| op != self.controller_uid);
        let ops_gid = egid();
        let (
            agent_dir_mode,
            agent_sock_mode,
            agent_gid,
            admin_dir_mode,
            admin_sock_mode,
            admin_gid,
        ) = match self.custody {
            CustodyMode::ThreeAccount {
                operator_gid,
                agent_gid,
            } => (
                0o710,
                0o660,
                Some(agent_gid),
                0o710,
                0o660,
                Some(operator_gid),
            ),
            CustodyMode::TwoUid { agent_gid } => (
                0o750,
                0o660,
                Some(agent_gid),
                if delegated_operator { 0o710 } else { 0o700 },
                if delegated_operator { 0o660 } else { 0o600 },
                delegated_operator.then_some(ops_gid),
            ),
            CustodyMode::SingleUid => (
                0o700,
                0o600,
                None,
                if delegated_operator { 0o710 } else { 0o700 },
                if delegated_operator { 0o660 } else { 0o600 },
                delegated_operator.then_some(ops_gid),
            ),
        };

        let (agent_dir_fd, admin_dir_fd) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let root_fd = inner.store.root_dir();
            let ensure_subdir =
                |name: &str, mode: u32, chgrp: Option<u32>| -> Result<fs::File, String> {
                    match mkdirat_mode(root_fd, OsStr::new(name), mode) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(format!("mkdir {name}: {e}")),
                    }
                    let fd = openat_dir_nofollow(root_fd, OsStr::new(name))
                        .map_err(|e| format!("open {name} dir (no symlink allowed): {e}"))?;
                    let meta = fd.metadata().map_err(|e| format!("stat {name} dir: {e}"))?;
                    if meta.uid() != self.controller_uid {
                        return Err(format!("{name} dir must be owned by controller UID"));
                    }
                    fchmod_fd(&fd, mode).map_err(|e| format!("chmod {name} dir: {e}"))?;
                    if let Some(gid) = chgrp
                        && meta.gid() != gid
                    {
                        fchown_gid(&fd, gid)
                            .map_err(|e| format!("chgrp {name} dir to gid {gid}: {e}"))?;
                    }
                    Ok(fd)
                };
            let agent_fd = ensure_subdir("agent", agent_dir_mode, agent_gid)?;
            let admin_fd = ensure_subdir("admin", admin_dir_mode, admin_gid)?;
            (agent_fd, admin_fd)
        };

        let _ = unlink_in_dir(&agent_dir_fd, OsStr::new("agent.sock"));
        let _ = unlink_in_dir(&admin_dir_fd, OsStr::new("admin.sock"));

        let agent_listener = UnixListener::bind(&self.canonical.agent_socket)
            .map_err(|e| format!("bind agent.sock: {e}"))?;
        let admin_listener = UnixListener::bind(&self.canonical.admin_socket)
            .map_err(|e| format!("bind admin.sock: {e}"))?;

        if let Some(gid) = agent_gid {
            let sm = fs::symlink_metadata(&self.canonical.agent_socket)
                .map_err(|e| format!("stat agent.sock: {e}"))?;
            if sm.gid() != gid {
                lchown_gid(&self.canonical.agent_socket, gid)
                    .map_err(|e| format!("chgrp agent.sock to gid {gid}: {e}"))?;
            }
        }
        if let Some(gid) = admin_gid {
            let sm = fs::symlink_metadata(&self.canonical.admin_socket)
                .map_err(|e| format!("stat admin.sock: {e}"))?;
            if sm.gid() != gid {
                lchown_gid(&self.canonical.admin_socket, gid)
                    .map_err(|e| format!("chgrp admin.sock to gid {gid}: {e}"))?;
            }
        }
        fs::set_permissions(
            &self.canonical.agent_socket,
            fs::Permissions::from_mode(agent_sock_mode),
        )
        .map_err(|e| format!("chmod agent.sock: {e}"))?;
        fs::set_permissions(
            &self.canonical.admin_socket,
            fs::Permissions::from_mode(admin_sock_mode),
        )
        .map_err(|e| format!("chmod admin.sock: {e}"))?;

        agent_listener
            .set_nonblocking(true)
            .map_err(|e| format!("agent listener nonblocking: {e}"))?;
        admin_listener
            .set_nonblocking(true)
            .map_err(|e| format!("admin listener nonblocking: {e}"))?;

        let gate = Arc::new((Mutex::new(0u8), Condvar::new()));
        let set_gate = |v: u8| {
            *gate.0.lock().unwrap_or_else(|e| e.into_inner()) = v;
            gate.1.notify_all();
        };
        let d_agent = Arc::clone(&self);
        let gate_agent = Arc::clone(&gate);
        let t_agent = thread::Builder::new()
            .name("spent-agent-accept".into())
            .spawn(move || {
                let mut state = gate_agent.0.lock().unwrap_or_else(|e| e.into_inner());
                while *state == 0 {
                    state = gate_agent.1.wait(state).unwrap_or_else(|e| e.into_inner());
                }
                if *state == 1 {
                    drop(state);
                    d_agent.accept_loop(agent_listener, false);
                }
            })
            .map_err(|e| format!("spawn agent accept thread: {e}"))?;

        let ready_outcome = {
            let _guard = self
                .notify_shutdown_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.is_draining() {
                None
            } else {
                Some(notifier.notify_ready())
            }
        };
        let mut startup_err = None;
        match ready_outcome {
            None => set_gate(2),
            Some(Ok(sent)) => {
                set_gate(1);
                self.announce_listening();
                self.accept_loop(admin_listener, true);
                if sent {
                    notifier.notify_stopping();
                }
            }
            Some(Err(e)) => {
                set_gate(2);
                self.begin_shutdown_with_signal("NOTIFY_FAILED");
                self.complete_shutdown_barrier();
                startup_err = Some(e);
            }
        }
        let _ = t_agent.join();

        let _ = unlink_in_dir(&agent_dir_fd, OsStr::new("agent.sock"));
        let _ = unlink_in_dir(&admin_dir_fd, OsStr::new("admin.sock"));

        let drain_outcome = self
            .drain_deadline()
            .map_or(DrainOutcome::Complete, |d| self.wait_for_drain(d));
        if let Some(err) = startup_err {
            return Err(err);
        }
        let drain_label = match drain_outcome {
            DrainOutcome::Complete => "complete",
            DrainOutcome::GraceExpired => "grace_expired",
        };
        self.emit_stopped_event(drain_label);
        Ok(())
    }

    fn accept_loop(self: &Arc<Self>, listener: UnixListener, is_admin: bool) {
        let (counter, max_conns, pool_name) = if is_admin {
            (
                &self.active_admin_connections,
                ADMIN_MAX_CONNECTIONS,
                "spent-admin-conn",
            )
        } else {
            (
                &self.active_agent_connections,
                self.config.target.limits.max_connections,
                "spent-agent-conn",
            )
        };
        let idle_daemon = Arc::downgrade(self);
        let pool = WorkerPool::new(
            pool_name,
            max_conns,
            WORKER_IDLE_TIMEOUT,
            |job: PoolJob| {
                let daemon = Arc::clone(&job.lease.daemon);
                daemon.handle_authenticated_connection(job.stream, job.peer_uid, job.is_admin);
                drop(job.lease);
            },
            move || {
                if !is_admin
                    && let Some(daemon) = idle_daemon.upgrade()
                    && !daemon.is_draining()
                {
                    let inner = daemon.state.lock().unwrap_or_else(|e| e.into_inner());
                    inner.store.shrink_memory();
                }
            },
        );
        while !self.is_draining() {
            match listener.accept() {
                Ok((stream, _)) => {
                    if self.is_draining() {
                        reject_connection(stream, AdmissionCode::ShuttingDown);
                        continue;
                    }
                    let (peer_uid, peer_gid) = match peer_credentials(&stream) {
                        Ok(c) => c,
                        Err(_) => {
                            reject_connection(stream, AdmissionCode::PeerAuthFailed);
                            continue;
                        }
                    };
                    if (is_admin && !self.peer_is_authorized_admin(peer_uid))
                        || (!is_admin && !self.peer_is_authorized_agent(peer_uid, peer_gid))
                    {
                        reject_connection(stream, AdmissionCode::Unauthorized);
                        continue;
                    }
                    let mut reserved_slots = 0usize;
                    let mut cur = counter.load(Ordering::Acquire);
                    while cur < max_conns {
                        match counter.compare_exchange_weak(
                            cur,
                            cur + 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                reserved_slots = cur + 1;
                                break;
                            }
                            Err(actual) => cur = actual,
                        }
                    }
                    if reserved_slots == 0 {
                        reject_connection(stream, AdmissionCode::ConnectionLimit);
                        continue;
                    }
                    let lease = ConnSlotGuard {
                        daemon: Arc::clone(self),
                        is_admin,
                    };
                    if let Err(rejected) = pool.dispatch(
                        PoolJob {
                            stream,
                            lease,
                            peer_uid,
                            is_admin,
                        },
                        reserved_slots,
                    ) {
                        let code = if self.is_draining() {
                            AdmissionCode::ShuttingDown
                        } else {
                            AdmissionCode::ConnectionLimit
                        };
                        reject_connection(rejected.stream, code);
                        drop(rejected.lease);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    poll_readable_or_wake(listener.as_fd(), self.shutdown_wake.read_fd());
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
        pool.close();
    }

    fn handle_authenticated_connection(
        self: &Arc<Self>,
        mut stream: UnixStream,
        peer_uid: u32,
        is_admin: bool,
    ) {
        if stream.set_nonblocking(true).is_err() {
            return;
        }
        let max_req = self
            .config
            .target
            .limits
            .max_frame_bytes
            .min(MAX_IPC_REQUEST_BYTES);
        let preface_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;

        if self.is_draining() {
            let preface = encode_server_preface(AdmissionCode::ShuttingDown, 0);
            let _ = write_all_nb(&mut stream, &preface, preface_deadline);
            return;
        }

        let ready_preface = encode_server_preface(AdmissionCode::Ready, max_req as u32);
        if write_all_nb(&mut stream, &ready_preface, preface_deadline).is_err() {
            return;
        }

        let req_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
        let raw = match read_request_frame_nb(&mut stream, max_req, req_deadline) {
            Ok(b) => b,
            Err(FrameError::InvalidLength { length, limit }) => {
                let resp = IpcResponse::refused(
                    "frame_too_large",
                    format!("ipc frame size {length} out of bounds (1..={limit})"),
                    None,
                );
                let framed = encode_reply_framed_bounded(&resp, MAX_IPC_REPLY_BYTES);
                let _ = write_all_nb(&mut stream, &framed, Instant::now() + REQUEST_FRAME_TIMEOUT);
                return;
            }
            Err(_) => return,
        };

        let resp = if is_admin {
            match decode_admin_request(&raw) {
                Ok(req) => self.handle_admin_request(peer_uid, req),
                Err(e) => IpcResponse::refused("invalid_request", e, None),
            }
        } else {
            match decode_agent_request(&raw) {
                Ok(req) => self.handle_agent_request(peer_uid, req),
                Err(e) => IpcResponse::refused("invalid_request", e, None),
            }
        };

        self.flush_lifecycle_event();

        let framed = encode_reply_framed_bounded(&resp, MAX_IPC_REPLY_BYTES);
        let reply_deadline = Instant::now() + Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS);
        let _ = write_all_nb(&mut stream, &framed, reply_deadline);

        if self.runtime_cache.checkpoint_due.load(Ordering::Acquire)
            && self
                .runtime_cache
                .checkpoint_due
                .swap(false, Ordering::AcqRel)
        {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            inner.store.periodic_maintenance();
        }
    }

    pub fn handle_agent_request(self: &Arc<Self>, peer_uid: u32, req: AgentRequest) -> IpcResponse {
        match req {
            AgentRequest::Capabilities => self.op_capabilities(),
            AgentRequest::Call {
                route,
                work_key,
                params_json,
                wait_secs,
            } => self.op_call(
                peer_uid,
                &route,
                work_key.as_deref(),
                &params_json,
                wait_secs,
            ),
            AgentRequest::Withdraw {
                work_key,
                approval_ref,
            } => self.op_withdraw(peer_uid, &work_key, &approval_ref),
            AgentRequest::InspectWork { work_key } => self.op_inspect(peer_uid, &work_key),
            AgentRequest::List {
                route,
                since_unix,
                limit,
                cursor,
                scope,
            } => self.op_list(
                peer_uid,
                false,
                route.as_deref(),
                since_unix,
                limit.unwrap_or(50),
                cursor.as_deref(),
                scope == AgentListScope::UnresolvedWorks,
            ),
        }
    }

    pub fn handle_admin_request(self: &Arc<Self>, peer_uid: u32, req: AdminRequest) -> IpcResponse {
        let mutates_authority = matches!(
            req,
            AdminRequest::Approve { .. }
                | AdminRequest::Deny { .. }
                | AdminRequest::Pause { .. }
                | AdminRequest::Resume
                | AdminRequest::ResolveLookup { .. }
                | AdminRequest::ResolveExecuted { .. }
                | AdminRequest::ResolveNotExecuted { .. }
                | AdminRequest::ResolveClose { .. }
                | AdminRequest::ResolveReplace { .. }
        );
        if mutates_authority
            && self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            return IpcResponse::refused(
                "unauthorized",
                "authority-changing command rejected: live multi-account VFS custody validation failed",
                None,
            );
        }
        match req {
            AdminRequest::Health => self.op_health(),
            AdminRequest::InspectWork { work_key, cursor } => {
                self.op_admin_inspect(peer_uid, &work_key, cursor.as_deref())
            }
            AdminRequest::InspectApproval { approval_ref } => {
                self.op_admin_inspect_approval(&approval_ref)
            }
            AdminRequest::List {
                route,
                since_unix,
                limit,
                cursor,
                scope,
            } => match scope {
                AdminListScope::PendingApprovals => self.op_admin_list_pending_approvals(
                    peer_uid,
                    route.as_deref(),
                    since_unix,
                    limit.unwrap_or(50),
                    cursor.as_deref(),
                ),
                AdminListScope::NeedsAction => self.op_admin_list_needs_action(
                    peer_uid,
                    route.as_deref(),
                    since_unix,
                    limit.unwrap_or(50),
                    cursor.as_deref(),
                ),
                AdminListScope::Works | AdminListScope::UnresolvedWorks => self.op_list(
                    peer_uid,
                    true,
                    route.as_deref(),
                    since_unix,
                    limit.unwrap_or(50),
                    cursor.as_deref(),
                    scope == AdminListScope::UnresolvedWorks,
                ),
            },
            AdminRequest::Approve {
                approval_ref,
                confirm,
                wait_secs,
            } => self.op_approve(peer_uid, &approval_ref, confirm, wait_secs),
            AdminRequest::Deny {
                approval_ref,
                reason,
            } => self.op_deny(peer_uid, &approval_ref, &reason),
            AdminRequest::Pause { reason } => {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let why = reason.as_deref().unwrap_or("operator_paused");
                let echo_cred = match self.resolve_echo_credential(&inner) {
                    Ok(c) => c,
                    Err(e) => {
                        if reason.is_some() {
                            return IpcResponse::refused(
                                "credential_unreadable",
                                format!(
                                    "cannot verify credential echo policy for pause reason: {e}"
                                ),
                                None,
                            );
                        }
                        None
                    }
                };
                if let Err(resp) =
                    Self::reject_if_input_echoes_secret(echo_cred.as_deref(), &[why], None)
                {
                    return *resp;
                }
                inner.advance_binding_epoch();
                let res = match self.set_lifecycle_committed(
                    &mut inner,
                    LifecycleState::Paused,
                    Some(why),
                ) {
                    Ok(()) => IpcResponse::ok(json!({ "lifecycle": "paused", "reason": why })),
                    Err(e) => {
                        self.latch_fault(&mut inner, format!("pause_persist_failed:{e}"));
                        IpcResponse::uncertain("storage_error", e, None)
                    }
                };
                self.attempt_condvar.notify_all();
                res
            }
            AdminRequest::Resume => self.op_resume(),
            AdminRequest::ResolveLookup { attempt_ref } => self.op_resolve_lookup(&attempt_ref),
            AdminRequest::ResolveExecuted {
                attempt_ref,
                reason,
                execution_id,
                confirm,
            } => self.op_resolve_executed(
                peer_uid,
                &attempt_ref,
                &reason,
                execution_id.as_deref(),
                confirm,
            ),
            AdminRequest::ResolveNotExecuted {
                attempt_ref,
                reason,
                close,
                confirm,
            } => self.op_resolve_not_executed(peer_uid, &attempt_ref, &reason, close, confirm),
            AdminRequest::ResolveClose {
                attempt_ref,
                reason,
                confirm,
            } => self.op_resolve_close(peer_uid, &attempt_ref, &reason, confirm),
            AdminRequest::ResolveReplace {
                attempt_ref,
                params_json,
                confirm,
                wait_secs,
            } => self.op_resolve_replace(peer_uid, &attempt_ref, &params_json, confirm, wait_secs),
        }
    }
}

#[cfg(test)]
mod pool_tests {
    use super::WorkerPool;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn worker_pool_reuses_caps_and_expires_idle_workers() {
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let done_count = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel::<thread::ThreadId>();

        let active_c = Arc::clone(&active);
        let max_seen_c = Arc::clone(&max_seen);
        let done_c = Arc::clone(&done_count);
        let idle_calls = Arc::new(AtomicUsize::new(0));
        let idle_calls_c = Arc::clone(&idle_calls);
        let pool = WorkerPool::new(
            "spent-pool-test",
            4,
            Duration::from_millis(60),
            move |barrier: Option<Arc<Barrier>>| {
                let cur = active_c.fetch_add(1, Ordering::AcqRel) + 1;
                max_seen_c.fetch_max(cur, Ordering::AcqRel);
                if let Some(b) = barrier {
                    b.wait();
                }
                active_c.fetch_sub(1, Ordering::AcqRel);
                done_c.fetch_add(1, Ordering::AcqRel);
                let _ = tx.send(thread::current().id());
            },
            move || {
                idle_calls_c.fetch_add(1, Ordering::AcqRel);
            },
        );

        let barrier = Arc::new(Barrier::new(4));
        for i in 1..=4 {
            pool.dispatch(Some(Arc::clone(&barrier)), i).unwrap();
        }
        let mut first_wave = Vec::new();
        for _ in 0..4 {
            first_wave.push(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        }
        assert_eq!(max_seen.load(Ordering::Acquire), 4);
        assert!(pool.live_workers() <= 4);

        for _ in 0..8 {
            pool.dispatch(None, 4).unwrap();
        }
        let mut second_wave = Vec::new();
        for _ in 0..8 {
            second_wave.push(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        }
        assert_eq!(done_count.load(Ordering::Acquire), 12);
        assert!(second_wave.iter().all(|id| first_wave.contains(id)));

        let deadline = Instant::now() + Duration::from_secs(2);
        while (pool.live_workers() > 0 || idle_calls.load(Ordering::Acquire) == 0)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pool.live_workers(), 0);
        assert!(idle_calls.load(Ordering::Acquire) >= 1);

        pool.close();
        assert!(pool.dispatch(None, 1).is_err());
    }

    #[test]
    fn three_account_custody_and_wakeable_idle_drain_under_20ms() {
        use super::{CustodyMode, TargetDaemon, inspect_custody_mode, verify_approval_custody};
        use crate::ipc::{AdminRequest, IpcCallKind, MAX_IPC_REQUEST_BYTES, send_ipc_request};
        use crate::os::{
            canonicalize_root_and_check_sockets, egid, euid, lchown_gid, random_uuid_v4,
        };
        use crate::route::TargetConfig;
        use crate::storage::AuthorityStore;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        let id = random_uuid_v4().unwrap();
        let base = PathBuf::from(format!("/tmp/spent-custody-{}", &id[..8]));
        let root = base.join("r");
        let anchor = base.join("a");
        fs::create_dir_all(root.join("admin")).unwrap();
        fs::create_dir_all(root.join("agent")).unwrap();
        fs::create_dir_all(&anchor).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();

        let cfg_str = format!(
            "[target]\norigin = \"https://api.example.com\"\noperator_uid = {}\n[routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_allowed = [\"amount\"]\nbody_required = [\"amount\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.pay.approval]\nttl_secs = 300\n",
            euid().saturating_add(1)
        );
        fs::write(root.join("target.toml"), &cfg_str).unwrap();
        fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = TargetConfig::parse_str(&cfg_str).unwrap();
        let pd = cfg.policy_digest().unwrap();
        let canon = canonicalize_root_and_check_sockets(&root).unwrap();
        let store = AuthorityStore::init(
            &canon.path,
            &cfg.target.origin,
            "none",
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap();
        drop(store);

        let cur_gid = egid();
        let alt_gid = std::process::Command::new("id")
            .arg("-G")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                s.split_whitespace()
                    .filter_map(|t| t.parse::<u32>().ok())
                    .find(|&g| g != cur_gid)
            });

        fs::set_permissions(&root, fs::Permissions::from_mode(0o711)).unwrap();
        fs::set_permissions(root.join("admin"), fs::Permissions::from_mode(0o710)).unwrap();
        fs::set_permissions(root.join("agent"), fs::Permissions::from_mode(0o710)).unwrap();

        let same_gid_rep = inspect_custody_mode(&canon.path, cfg.target.operator_uid, None);
        assert_eq!(same_gid_rep.mode, CustodyMode::SingleUid);

        if let Some(agent_gid) = alt_gid {
            lchown_gid(&root.join("admin"), cur_gid).unwrap();
            lchown_gid(&root.join("agent"), agent_gid).unwrap();
            let rep3 = inspect_custody_mode(&canon.path, cfg.target.operator_uid, None);
            assert_eq!(
                rep3.mode,
                CustodyMode::ThreeAccount {
                    operator_gid: cur_gid,
                    agent_gid,
                }
            );
            assert_eq!(rep3.isolation_mode, "three_account");
            assert!(rep3.credential_custody);
            assert!(rep3.operator_separation);
            verify_approval_custody(&canon.path, &cfg, Some(&anchor)).unwrap();

            fs::write(root.join("effects.sqlite3-wal"), b"").unwrap();
            fs::set_permissions(
                root.join("effects.sqlite3-wal"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            let bad_wal = inspect_custody_mode(&canon.path, cfg.target.operator_uid, None);
            assert!(!bad_wal.credential_custody);
            assert!(verify_approval_custody(&canon.path, &cfg, Some(&anchor)).is_err());

            fs::set_permissions(
                root.join("effects.sqlite3-wal"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            assert!(verify_approval_custody(&canon.path, &cfg, Some(&anchor)).is_ok());

            let d_live = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
            assert_eq!(
                d_live.custody,
                CustodyMode::ThreeAccount {
                    operator_gid: cur_gid,
                    agent_gid,
                }
            );
            fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o644))
                .unwrap();
            let drifted = d_live.handle_admin_request(
                euid(),
                AdminRequest::Pause {
                    reason: Some("test".into()),
                },
            );
            assert_eq!(drifted.exit_code, 3);
            assert_eq!(drifted.error_code(), Some("unauthorized"));
            fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600))
                .unwrap();
            drop(d_live);
        }

        let _ = fs::remove_dir_all(&base);

        let mut drain_ms = Vec::new();
        for run_idx in 0..5usize {
            let rid = random_uuid_v4().unwrap();
            let sbase = PathBuf::from(format!("/tmp/spent-wake-{run_idx}-{}", &rid[..8]));
            let sroot = sbase.join("r");
            let sanchor = sbase.join("a");
            fs::create_dir_all(&sroot).unwrap();
            fs::set_permissions(&sroot, fs::Permissions::from_mode(0o700)).unwrap();
            let scfg = "[target]\norigin = \"https://api.example.com\"\n[routes.ping]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
            fs::write(sroot.join("target.toml"), scfg).unwrap();
            let spd = TargetConfig::parse_str(scfg)
                .unwrap()
                .policy_digest()
                .unwrap();
            let scanon = canonicalize_root_and_check_sockets(&sroot).unwrap();
            let st = AuthorityStore::init(
                &scanon.path,
                "https://api.example.com",
                "none",
                &spd,
                None,
                Some(&sanchor),
            )
            .unwrap();
            drop(st);
            let daemon = TargetDaemon::open(scanon.clone(), Some(&sanchor)).unwrap();
            let serve_d = Arc::clone(&daemon);
            let handle = thread::spawn(move || serve_d.serve());
            let ready_deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < ready_deadline {
                if send_ipc_request(
                    &scanon.admin_socket,
                    &AdminRequest::Health,
                    MAX_IPC_REQUEST_BYTES,
                    Duration::from_millis(500),
                    IpcCallKind::ReadOnly,
                )
                .is_ok()
                {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let t0 = Instant::now();
            daemon.request_shutdown();
            handle.join().unwrap().unwrap();
            drain_ms.push(t0.elapsed().as_millis() as u64);
            let _ = fs::remove_dir_all(&sbase);
        }
        drain_ms.sort_unstable();
        let median_ms = drain_ms[drain_ms.len() / 2];
        assert!(
            median_ms <= 20,
            "idle shutdown drain median {median_ms}ms exceeded 20ms: {drain_ms:?}"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod notify_tests {
    use super::ReadyNotifier;
    use std::ffi::OsStr;

    #[test]
    fn parse_notify_socket_validates_paths_and_abstract_addresses() {
        assert!(ReadyNotifier::parse(None).unwrap().target.is_none());
        assert!(
            ReadyNotifier::parse(Some(OsStr::new("/run/systemd/notify")))
                .unwrap()
                .target
                .is_some()
        );
        assert!(
            ReadyNotifier::parse(Some(OsStr::new("@spent-notify-test")))
                .unwrap()
                .target
                .is_some()
        );
        for bad in ["", "relative/notify", "@", "/a\0b"] {
            assert!(ReadyNotifier::parse(Some(OsStr::new(bad))).is_err());
        }
        let too_long = format!("/{}", "a".repeat(200));
        assert!(ReadyNotifier::parse(Some(OsStr::new(&too_long))).is_err());
    }
}
