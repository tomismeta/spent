#![forbid(unsafe_code)]

use crate::daemon::{CustodyMode, CustodyReport, DrainOutcome, TargetDaemon};
use crate::ipc::{
    AdminRequest, AdmissionCode, AgentRequest, DEFAULT_IPC_TIMEOUT_SECS, FrameError, IpcResponse,
    MAX_IPC_REPLY_BYTES, MAX_IPC_REQUEST_BYTES, REQUEST_FRAME_TIMEOUT, decode_admin_request,
    decode_agent_request, encode_reply_bounded, encode_server_preface, read_request_frame,
    write_all_until, write_frame_until,
};
use crate::os::{
    egid, euid, fchmod_fd, fchown_gid, harden_process, lchown_gid, mkdirat_mode,
    openat_dir_nofollow, peer_credentials, unlink_in_dir, wait_readable_fd,
};
use crate::storage::LifecycleState;
use serde_json::json;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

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
    let meta = fs::symlink_metadata(path).ok()?;
    Some(meta.is_file() && meta.uid() == owner_uid && (meta.mode() & 0o7077) == 0)
}

pub fn inspect_custody_mode(
    canonical_root: &Path,
    operator_uid: Option<u32>,
    credential_file: Option<&str>,
) -> CustodyReport {
    let mut notes = Vec::new();
    let uid = euid();
    let gid = egid();
    let Ok(root_meta) = fs::metadata(canonical_root) else {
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
    let mode = root_meta.mode() & 0o777;

    if root_meta.uid() != uid {
        notes.push(format!(
            "root owned by uid {}, current controller uid is {uid}",
            root_meta.uid()
        ));
    }
    if (mode & 0o007) != 0 {
        notes.push(format!(
            "root is world-accessible ({mode:o}); tighten to 0710 or 0700"
        ));
    }

    let is_two_uid = root_meta.uid() == uid && mode == 0o710 && root_meta.gid() != gid;
    if is_two_uid {
        let mut sensitive_private = true;
        for rel in ["target.toml", "effects.sqlite3"] {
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

impl TargetDaemon {
    pub(super) fn peer_is_authorized_admin(&self, peer_uid: u32) -> bool {
        peer_uid == self.controller_uid || self.config.target.operator_uid == Some(peer_uid)
    }

    pub(super) fn peer_is_authorized_agent(&self, peer_uid: u32, peer_gid: u32) -> bool {
        if self.peer_is_authorized_admin(peer_uid) {
            return true;
        }
        match self.custody {
            CustodyMode::SingleUid => false,
            CustodyMode::TwoUid { agent_gid } => peer_gid == agent_gid,
        }
    }

    pub fn serve(self: Arc<Self>) -> Result<(), String> {
        harden_process().map_err(|e| format!("process hardening failed: {e}"))?;

        let (agent_dir_mode, agent_sock_mode, two_uid_gid) = match self.custody {
            CustodyMode::TwoUid { agent_gid } => (0o750, 0o660, Some(agent_gid)),
            CustodyMode::SingleUid => (0o700, 0o600, None),
        };
        let delegated_operator = self
            .config
            .target
            .operator_uid
            .is_some_and(|op| op != self.controller_uid);
        let (admin_dir_mode, admin_sock_mode) = if delegated_operator {
            (0o710, 0o660)
        } else {
            (0o700, 0o600)
        };
        let ops_gid = egid();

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
            let agent_fd = ensure_subdir("agent", agent_dir_mode, two_uid_gid)?;
            let admin_fd = ensure_subdir(
                "admin",
                admin_dir_mode,
                delegated_operator.then_some(ops_gid),
            )?;
            (agent_fd, admin_fd)
        };

        let _ = unlink_in_dir(&agent_dir_fd, OsStr::new("agent.sock"));
        let _ = unlink_in_dir(&admin_dir_fd, OsStr::new("admin.sock"));

        let agent_listener = UnixListener::bind(&self.canonical.agent_socket)
            .map_err(|e| format!("bind agent.sock: {e}"))?;
        let admin_listener = UnixListener::bind(&self.canonical.admin_socket)
            .map_err(|e| format!("bind admin.sock: {e}"))?;

        if let Some(gid) = two_uid_gid {
            let sm = fs::symlink_metadata(&self.canonical.agent_socket)
                .map_err(|e| format!("stat agent.sock: {e}"))?;
            if sm.gid() != gid {
                lchown_gid(&self.canonical.agent_socket, gid)
                    .map_err(|e| format!("chgrp agent.sock to gid {gid}: {e}"))?;
            }
        }
        if delegated_operator {
            let sm = fs::symlink_metadata(&self.canonical.admin_socket)
                .map_err(|e| format!("stat admin.sock: {e}"))?;
            if sm.gid() != ops_gid {
                lchown_gid(&self.canonical.admin_socket, ops_gid)
                    .map_err(|e| format!("chgrp admin.sock to gid {ops_gid}: {e}"))?;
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

        let d_agent = Arc::clone(&self);
        let t_agent = thread::Builder::new()
            .name("spent-agent-accept".into())
            .spawn(move || d_agent.accept_loop(agent_listener, false))
            .map_err(|e| format!("spawn agent accept thread: {e}"))?;

        self.announce_listening();
        self.accept_loop(admin_listener, true);
        let _ = t_agent.join();

        let _ = unlink_in_dir(&agent_dir_fd, OsStr::new("agent.sock"));
        let _ = unlink_in_dir(&admin_dir_fd, OsStr::new("admin.sock"));

        let drain_outcome = if let Some(deadline) = self.drain_deadline() {
            self.wait_for_drain(deadline)
        } else {
            DrainOutcome::Complete
        };
        let drain_label = match drain_outcome {
            DrainOutcome::Complete => "complete",
            DrainOutcome::GraceExpired => "grace_expired",
        };
        self.emit_stopped_event(drain_label);
        Ok(())
    }

    fn accept_loop(self: &Arc<Self>, listener: UnixListener, is_admin: bool) {
        while !self.is_draining() {
            match listener.accept() {
                Ok((stream, _)) => {
                    if self.is_draining() {
                        reject_connection(stream, AdmissionCode::ShuttingDown);
                        continue;
                    }
                    let (counter, max_conns) = if is_admin {
                        (
                            &self.active_admin_connections,
                            self.config.target.limits.max_connections.max(8),
                        )
                    } else {
                        (
                            &self.active_agent_connections,
                            self.config.target.limits.max_connections,
                        )
                    };
                    let mut reserved = false;
                    let mut cur = counter.load(Ordering::Acquire);
                    while cur < max_conns {
                        match counter.compare_exchange_weak(
                            cur,
                            cur + 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                reserved = true;
                                break;
                            }
                            Err(actual) => cur = actual,
                        }
                    }
                    if !reserved {
                        reject_connection(stream, AdmissionCode::ConnectionLimit);
                        continue;
                    }
                    let lease = ConnSlotGuard {
                        daemon: Arc::clone(self),
                        is_admin,
                    };
                    let _ = thread::Builder::new()
                        .name(
                            if is_admin {
                                "spent-admin-conn"
                            } else {
                                "spent-agent-conn"
                            }
                            .into(),
                        )
                        .spawn(move || {
                            let daemon = Arc::clone(&lease.daemon);
                            daemon.handle_connection(stream, is_admin);
                            drop(lease);
                        });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    wait_readable_fd(listener.as_fd(), 100);
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    fn handle_connection(self: &Arc<Self>, mut stream: UnixStream, is_admin: bool) {
        let _ = stream.set_nonblocking(false);
        let max_req = self
            .config
            .target
            .limits
            .max_frame_bytes
            .min(MAX_IPC_REQUEST_BYTES);
        let preface_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;

        let (peer_uid, peer_gid) = match peer_credentials(&stream) {
            Ok(c) => c,
            Err(_) => {
                let preface = encode_server_preface(AdmissionCode::PeerAuthFailed, 0);
                let _ = write_all_until(&mut stream, &preface, preface_deadline);
                return;
            }
        };

        if (is_admin && !self.peer_is_authorized_admin(peer_uid))
            || (!is_admin && !self.peer_is_authorized_agent(peer_uid, peer_gid))
        {
            let preface = encode_server_preface(AdmissionCode::Unauthorized, 0);
            let _ = write_all_until(&mut stream, &preface, preface_deadline);
            return;
        }

        if self.is_draining() {
            let preface = encode_server_preface(AdmissionCode::ShuttingDown, 0);
            let _ = write_all_until(&mut stream, &preface, preface_deadline);
            return;
        }

        let ready_preface = encode_server_preface(AdmissionCode::Ready, max_req as u32);
        if write_all_until(&mut stream, &ready_preface, preface_deadline).is_err() {
            return;
        }

        let req_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
        let raw = match read_request_frame(&mut stream, max_req, req_deadline) {
            Ok(b) => b,
            Err(FrameError::InvalidLength { length, limit }) => {
                let resp = IpcResponse::refused(
                    "frame_too_large",
                    format!("ipc frame size {length} out of bounds (1..={limit})"),
                    None,
                );
                let bytes = encode_reply_bounded(&resp, MAX_IPC_REPLY_BYTES);
                let _ = write_frame_until(
                    &mut stream,
                    &bytes,
                    MAX_IPC_REPLY_BYTES,
                    Instant::now() + REQUEST_FRAME_TIMEOUT,
                );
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

        let bytes = encode_reply_bounded(&resp, MAX_IPC_REPLY_BYTES);
        let reply_deadline = Instant::now() + Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS);
        let _ = write_frame_until(&mut stream, &bytes, MAX_IPC_REPLY_BYTES, reply_deadline);

        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.ops_since_maint = inner.ops_since_maint.saturating_add(1);
        if inner.ops_since_maint.is_multiple_of(64) {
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
            AgentRequest::Inspect { work_key } => self.op_inspect(peer_uid, &work_key),
            AgentRequest::List {
                route,
                since_unix,
                limit,
                unresolved,
            } => self.op_list(
                peer_uid,
                route.as_deref(),
                since_unix,
                limit.unwrap_or(50),
                unresolved,
            ),
        }
    }

    pub fn handle_admin_request(self: &Arc<Self>, peer_uid: u32, req: AdminRequest) -> IpcResponse {
        match req {
            AdminRequest::Health => self.op_health(),
            AdminRequest::Inspect { work_key } => self.op_admin_inspect(&work_key),
            AdminRequest::Pause { reason } => {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let why = reason.as_deref().unwrap_or("operator_paused");
                if let Err(resp) =
                    Self::reject_if_input_echoes_secret(inner.credential.as_deref(), &[why], None)
                {
                    return *resp;
                }
                inner.binding_verified_this_boot = false;
                inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
                let res = match self.set_lifecycle_committed(
                    &mut inner,
                    LifecycleState::Paused,
                    Some(why),
                ) {
                    Ok(()) => {
                        IpcResponse::ok("paused", json!({ "lifecycle": "paused", "reason": why }))
                    }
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
            AdminRequest::ResolveAccepted {
                attempt_ref,
                reason,
                acceptance_id,
                confirm,
            } => self.op_resolve_accepted(
                peer_uid,
                &attempt_ref,
                &reason,
                acceptance_id.as_deref(),
                confirm,
            ),
            AdminRequest::ResolveNotExecuted {
                attempt_ref,
                reason,
                confirm,
            } => self.op_resolve_not_executed(peer_uid, &attempt_ref, &reason, confirm),
            AdminRequest::ResolveReplace {
                attempt_ref,
                params_json,
                confirm,
                wait_secs,
            } => self.op_resolve_replace(peer_uid, &attempt_ref, &params_json, confirm, wait_secs),
        }
    }
}
