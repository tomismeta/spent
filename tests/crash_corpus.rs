use rusqlite::Connection;
use serde_json::Value;
use spent::daemon::TargetDaemon;
use spent::ipc::{
    AdminRequest, AgentRequest, IpcCallKind, IpcResponse, ServerPreface, UNCERTAIN_DIRECTIVE,
    read_preface, send_ipc_request, write_request_frame,
};
use spent::json_strict::sha256_hex;
use spent::os::{
    account_home_for_uid, canonicalize_root_and_check_sockets, euid, now_unix_secs, random_uuid_v4,
};
use spent::storage::AuthorityStore;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

enum CorpusAction {
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    DropAfterRead,
    RejectBeforeCommitDrop,
    CommitAndHold {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<Option<(u16, String)>>,
    },
    StallDuringRead {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    },
}

struct RecordedMut {
    first_line: String,
    body: Vec<u8>,
    idem_key: Option<String>,
}

struct CorpusUpstream {
    addr: SocketAddr,
    physical_requests: Arc<AtomicUsize>,
    committed_effects: Arc<AtomicUsize>,
    recorded: Arc<Mutex<Vec<RecordedMut>>>,
    actions: Arc<Mutex<VecDeque<CorpusAction>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

fn read_complete_http_request(sock: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match sock.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 64 * 1024 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let content_len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0)
        .min(2 * 1024 * 1024);
    while raw.len() < header_end + content_len {
        match sock.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
    }
    let first_line = head.lines().next().unwrap_or("").to_owned();
    let body = raw[header_end..header_end + content_len].to_vec();
    Some((first_line, head, body))
}

impl CorpusUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let physical_requests = Arc::new(AtomicUsize::new(0));
        let committed_effects = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let actions: Arc<Mutex<VecDeque<CorpusAction>>> = Arc::new(Mutex::new(VecDeque::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let pr = Arc::clone(&physical_requests);
        let ce = Arc::clone(&committed_effects);
        let rec = Arc::clone(&recorded);
        let acts = Arc::clone(&actions);
        let st = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));

                        let next_is_stall = matches!(
                            acts.lock().unwrap().front(),
                            Some(CorpusAction::StallDuringRead { .. })
                        );
                        if next_is_stall {
                            let mut peek = [0u8; 24];
                            let _ = sock.read(&mut peek);
                            if !peek.starts_with(b"GET /user ") {
                                let act = acts.lock().unwrap().pop_front();
                                if let Some(CorpusAction::StallDuringRead { entered, release }) =
                                    act
                                {
                                    let _ = entered.send(());
                                    let _ = release.recv_timeout(Duration::from_secs(5));
                                    drop(sock);
                                    continue;
                                }
                            } else {
                                let body = r#"{"id":777}"#;
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes());
                                continue;
                            }
                        }

                        let Some((first_line, head, body)) = read_complete_http_request(&mut sock)
                        else {
                            continue;
                        };
                        if first_line.starts_with("GET /user ") {
                            let body = r#"{"id":777}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes());
                            continue;
                        }

                        let is_mut = first_line.starts_with("POST ")
                            || first_line.starts_with("PUT ")
                            || first_line.starts_with("PATCH ")
                            || first_line.starts_with("DELETE ");
                        if is_mut {
                            pr.fetch_add(1, Ordering::AcqRel);
                            let idem_key = head.lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("idempotency-key")
                                    .then(|| v.trim().to_owned())
                            });
                            rec.lock().unwrap().push(RecordedMut {
                                first_line: first_line.clone(),
                                body: body.clone(),
                                idem_key,
                            });
                        }

                        let action =
                            acts.lock()
                                .unwrap()
                                .pop_front()
                                .unwrap_or(CorpusAction::Respond {
                                    status: 201,
                                    headers: vec![],
                                    body: r#"{"id":101}"#.into(),
                                });

                        match action {
                            CorpusAction::DropAfterRead => {
                                if is_mut {
                                    ce.fetch_add(1, Ordering::AcqRel);
                                }
                                drop(sock);
                            }
                            CorpusAction::RejectBeforeCommitDrop => {
                                drop(sock);
                            }
                            CorpusAction::CommitAndHold { entered, release } => {
                                if is_mut {
                                    ce.fetch_add(1, Ordering::AcqRel);
                                }
                                let _ = entered.send(());
                                if let Ok(Some((status, resp_body))) =
                                    release.recv_timeout(Duration::from_secs(10))
                                {
                                    let raw = format!(
                                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        resp_body.len(),
                                        resp_body
                                    );
                                    let _ = sock.write_all(raw.as_bytes());
                                }
                                drop(sock);
                            }
                            CorpusAction::StallDuringRead { .. } => {
                                drop(sock);
                            }
                            CorpusAction::Respond {
                                status,
                                headers,
                                body,
                            } => {
                                if is_mut && (200..300).contains(&status) {
                                    ce.fetch_add(1, Ordering::AcqRel);
                                }
                                let mut raw = format!(
                                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                                    body.len()
                                );
                                for (k, v) in headers {
                                    raw.push_str(&format!("{k}: {v}\r\n"));
                                }
                                raw.push_str("\r\n");
                                raw.push_str(&body);
                                let _ = sock.write_all(raw.as_bytes());
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            physical_requests,
            committed_effects,
            recorded,
            actions,
            stop,
            handle: Some(handle),
        }
    }

    fn push(&self, a: CorpusAction) {
        self.actions.lock().unwrap().push_back(a);
    }

    fn physical(&self) -> usize {
        self.physical_requests.load(Ordering::Acquire)
    }

    fn committed(&self) -> usize {
        self.committed_effects.load(Ordering::Acquire)
    }
}

impl Drop for CorpusUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ChildDaemonGuard {
    child: Option<Child>,
    base: PathBuf,
    anchor_files: Vec<PathBuf>,
}

impl ChildDaemonGuard {
    fn kill_now(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildDaemonGuard {
    fn drop(&mut self) {
        self.kill_now();
        for f in &self.anchor_files {
            let _ = std::fs::remove_file(f);
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn corpus_target_toml(relay_addr: SocketAddr, extra_limits: &str) -> String {
    format!(
        r#"[target]
origin = "https://api.github.com"
traffic = "github"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{relay_addr}"

[target.headers]
Accept = "application/vnd.github+json"
User-Agent = "spent"

[target.limits]
{extra_limits}

[routes.create_issue]
kind = "mutation"
method = "POST"
path = "/repos/o/r/issues"
body_required = ["title"]
body_allowed = ["title", "body"]
idempotency_key_header = "Idempotency-Key"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.create_issue.lookup]
path = "/lookup/{{attempt_ref}}"
correlation_header = "X-Spent-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/id"
receipt_pointer = "/receipt"
max_lookups = 2

[routes.put_item]
kind = "mutation"
method = "PUT"
path = "/items/{{id}}"
path_params = {{ id = "positive_integer" }}
body_required = ["val"]
body_allowed = ["val"]
success_statuses = [200]
response = "json"

[routes.delete_item]
kind = "mutation"
method = "DELETE"
path = "/items/{{id}}"
path_params = {{ id = "positive_integer" }}
body_allowed = ["reason"]
success_statuses = [200]
response = "json"

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"

[routes.dispatch_empty]
kind = "mutation"
method = "POST"
path = "/dispatch"
body_required = ["ref"]
body_allowed = ["ref"]
success_statuses = [204]
response = "empty"
"#
    )
}

fn make_inproc_target(relay_addr: SocketAddr, extra_limits: &str) -> (PathBuf, PathBuf, PathBuf) {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-cc-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        root.join("target.toml"),
        corpus_target_toml(relay_addr, extra_limits),
    )
    .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.github.com",
        "none",
        &pd,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);
    (base, canon.path, anchor)
}

fn make_child_target(relay_addr: SocketAddr) -> (PathBuf, PathBuf, Vec<PathBuf>) {
    make_child_target_with_limits(relay_addr, "")
}

fn make_child_target_with_limits(
    relay_addr: SocketAddr,
    extra_limits: &str,
) -> (PathBuf, PathBuf, Vec<PathBuf>) {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-sub-{}", &id[..8]));
    let root = base.join("r");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        root.join("target.toml"),
        corpus_target_toml(relay_addr, extra_limits),
    )
    .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let home = account_home_for_uid(euid()).unwrap();
    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let anchor_dir = home.join(".spent-targets");
    let anchor_files = vec![
        anchor_dir.join(format!("{prefix}.lock")),
        anchor_dir.join(format!("{prefix}.witness")),
    ];

    let bin = env!("CARGO_BIN_EXE_spent");
    let init = Command::new(bin)
        .args(["--root", canon.path.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert_eq!(
        init.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    (base, canon.path, anchor_files)
}

fn spawn_child_daemon(root: &Path) -> Child {
    let bin = env!("CARGO_BIN_EXE_spent");
    let mut child = Command::new(bin)
        .env_remove("NOTIFY_SOCKET")
        .args(["--root", root.to_str().unwrap(), "run"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(root).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if canon.agent_socket.exists() && canon.admin_socket.exists() {
            let probe = send_ipc_request(
                &canon.admin_socket,
                &AdminRequest::Health,
                256 * 1024,
                Duration::from_secs(5),
                IpcCallKind::ReadOnly,
            );
            if probe.is_ok() {
                return child;
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("child daemon sockets did not become ready in time");
}

fn resume_child_daemon(root: &Path) {
    let canon = canonicalize_root_and_check_sockets(root).unwrap();
    let r = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::Resume,
        256 * 1024,
        Duration::from_secs(5),
        IpcCallKind::AdminStateChange,
    )
    .unwrap();
    assert_eq!(r.exit_code, 0, "resume failed: {r:?}");
}

#[test]
fn group_01_kill_before_admission_commit() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    // Connect a client socket, hold a half-sent frame so admission has not yet committed, then SIGKILL daemon.
    let mut partial = UnixStream::connect(&canon.agent_socket).unwrap();
    assert!(matches!(
        read_preface(&mut partial, Instant::now() + Duration::from_secs(3)),
        Ok(ServerPreface::Ready { .. })
    ));
    partial.write_all(b"SPRQ\x00\x00\x00\x40{").unwrap();
    partial.flush().unwrap();
    thread::sleep(Duration::from_millis(30));
    guard.kill_now();
    drop(partial);
    assert_eq!(mock.physical(), 0);
    assert_eq!(mock.committed(), 0);
    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let seq: i64 = db
            .query_row(
                "SELECT admission_seq FROM authority WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let cnt: i64 = db
            .query_row("SELECT COUNT(*) FROM attempts", [], |r| r.get(0))
            .unwrap();
        assert_eq!((seq, cnt), (0, 0));
    }

    guard.child = Some(spawn_child_daemon(&root));
    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":101}"#.into(),
    });
    let resp = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g1-wk".into()),
            params_json: r#"{"title":"after-pre-admit-kill"}"#.into(),
            wait_secs: 5,
        },
        256 * 1024,
        Duration::from_secs(10),
        IpcCallKind::WriteSubmission,
    )
    .unwrap();
    assert_eq!(resp.exit_code, 0);
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);
}

#[test]
fn group_02_kill_after_admission_before_wire_and_witness_double_crash() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    d1.verify_binding_live(true).unwrap();
    assert_eq!(
        d1.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let prefix = sha256_hex(root.to_string_lossy().as_bytes())[..32].to_owned();
    let witness_path = anchor.join(format!("{prefix}.witness"));
    let read_w = |p: &Path| -> Value {
        let raw = std::fs::read(p).unwrap();
        serde_json::from_slice(&raw[b"SPENT-WITNESS-3\n".len()..]).unwrap()
    };
    let before_w = read_w(&witness_path);
    assert_eq!(before_w["admission_seq"], 0);

    // Fail witness advancement on a real production submission after SQLite commit:
    // DispatchPermit is never issued, so zero HTTP bytes leave the process.
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed_submit = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g2-wk".into()),
            params_json: r#"{"title":"g2"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(failed_submit.exit_code, 4);
    assert_eq!(failed_submit.error_code(), Some("authority_error"));
    assert_eq!(mock.physical(), 0);
    assert_eq!(mock.committed(), 0);

    // Live inspect and list must expose unknown / operator_required (never phantom in_flight) before restart.
    let live_insp = d1.handle_agent_request(
        euid(),
        AgentRequest::InspectWork {
            work_key: "g2-wk".into(),
        },
    );
    assert_eq!(live_insp.exit_code, 0);
    assert_eq!(
        live_insp.data.as_ref().unwrap()["work"]["disposition"],
        "outcome_unknown"
    );
    assert_eq!(live_insp.next, spent::ipc::NextAction::OperatorRequired);
    let live_list = d1.handle_agent_request(
        euid(),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(10),
            cursor: None,
            scope: spent::ipc::AgentListScope::Works,
        },
    );
    assert_eq!(live_list.exit_code, 0);
    assert_eq!(
        live_list.data.as_ref().unwrap()["items"][0]["disposition"],
        "outcome_unknown"
    );
    let live_unres = d1.handle_agent_request(
        euid(),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(10),
            cursor: None,
            scope: spent::ipc::AgentListScope::UnresolvedWorks,
        },
    );
    assert_eq!(live_unres.exit_code, 0);
    assert_eq!(
        live_unres.data.as_ref().unwrap()["items"][0]["disposition"],
        "outcome_unknown"
    );
    drop(d1);

    let (att_ref, db_seq, att_state): (String, i64, String) = {
        let db_chk = Connection::open(root.join("effects.sqlite3")).unwrap();
        let seq: i64 = db_chk
            .query_row(
                "SELECT admission_seq FROM authority WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let (aref, st): (String, String) = db_chk
            .query_row("SELECT attempt_ref, state FROM attempts LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        (aref, seq, st)
    };
    assert_eq!(db_seq, 1);
    assert_eq!(att_state, "admitted");
    let still_zero = read_w(&witness_path);
    assert_eq!(still_zero["admission_seq"], 0);

    // First recovery attempt while anchor is still unwritable must fail without settling orphan.
    assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state_after_failed_repair: String = {
        let db_chk = Connection::open(root.join("effects.sqlite3")).unwrap();
        db_chk
            .query_row(
                "SELECT state FROM attempts WHERE attempt_ref = ?1",
                rusqlite::params![att_ref],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(state_after_failed_repair, "admitted");

    // Extra trigger tampering must be rejected before touching the witness.
    {
        let saboteur = Connection::open(root.join("effects.sqlite3")).unwrap();
        saboteur
            .execute_batch(
                "CREATE TRIGGER fail_orphan_scan BEFORE INSERT ON evidence
                 BEGIN SELECT RAISE(ABORT, 'injected_orphan_crash'); END;",
            )
            .unwrap();
    }
    let trig_err = AuthorityStore::open_existing(&root, Some(&anchor))
        .err()
        .expect("extra trigger must fail schema verification before witness repair");
    assert!(
        trig_err.contains("effects schema mismatch"),
        "err={trig_err}"
    );
    assert_eq!(read_w(&witness_path)["admission_seq"], 0);
    {
        let fixer = Connection::open(root.join("effects.sqlite3")).unwrap();
        fixer
            .execute_batch("DROP TRIGGER fail_orphan_scan;")
            .unwrap();
    }

    // Second crash window: witness repairs to seq 1, then orphan scan fails on SQLite write lock.
    {
        let mut locker = Connection::open(root.join("effects.sqlite3")).unwrap();
        let tx = locker
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());
        let repaired_w = read_w(&witness_path);
        assert_eq!(repaired_w["admission_seq"], 1);
        drop(tx);
    }

    // Final recovery settles orphan to unknown; replay returns exit 4 with zero upstream writes:
    // an attempt can be spent even when the upstream received nothing.
    let d2 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let replay = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g2-wk".into()),
            params_json: r#"{"title":"g2"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay.exit_code, 4);
    assert!(
        replay
            .error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert_eq!(mock.physical(), 0);
    assert_eq!(mock.committed(), 0);
    drop(d2);

    // Forged admission_seq without matching attempts fails relational invariants.
    {
        let db3 = Connection::open(root.join("effects.sqlite3")).unwrap();
        db3.execute("UPDATE authority SET admission_seq = 2 WHERE id = 1", [])
            .unwrap();
    }
    let rel_err = AuthorityStore::open_existing(&root, Some(&anchor))
        .err()
        .expect("forged admission_seq must fail relational invariant check");
    assert!(
        rel_err.contains("attempts relational invariant violation"),
        "err={rel_err}"
    );
    // Forged 1-step continuity_seq with wrong prev_witness_digest fails witness continuity.
    {
        let db3 = Connection::open(root.join("effects.sqlite3")).unwrap();
        let bad_prev = "f".repeat(64);
        db3.execute(
            "UPDATE authority SET admission_seq = 1, continuity_seq = continuity_seq + 1, prev_witness_digest = ?1 WHERE id = 1",
            rusqlite::params![bad_prev],
        )
        .unwrap();
    }
    let lag_err = AuthorityStore::open_existing(&root, Some(&anchor))
        .err()
        .expect("forged 1-step continuity_seq must fail witness continuity");
    assert!(
        lag_err.contains("witness continuity mismatch"),
        "err={lag_err}"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_03_sigkill_during_request_transmission() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    mock.push(CorpusAction::StallDuringRead {
        entered: tx_entered,
        release: rx_release,
    });

    let sock = canon.agent_socket.clone();
    let client = thread::spawn(move || {
        send_ipc_request(
            &sock,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some("g3-wk".into()),
                params_json: r#"{"title":"mid-tx-kill"}"#.into(),
                wait_secs: 10,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
    });

    rx_entered
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream did not enter mid-transmission stall");
    guard.kill_now();
    let _ = tx_release.send(());
    let _ = client.join();

    guard.child = Some(spawn_child_daemon(&root));
    let replay = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g3-wk".into()),
            params_json: r#"{"title":"mid-tx-kill"}"#.into(),
            wait_secs: 5,
        },
        256 * 1024,
        Duration::from_secs(10),
        IpcCallKind::WriteSubmission,
    )
    .unwrap();
    assert_eq!(replay.exit_code, 4);
    assert!(
        replay
            .error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert!(mock.physical() <= 1);
    assert_eq!(mock.committed(), 0);
}

#[test]
fn group_04_commit_upstream_drop_before_response() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    d1.verify_binding_live(true).unwrap();
    d1.handle_admin_request(euid(), AdminRequest::Resume);

    mock.push(CorpusAction::DropAfterRead);
    let r1 = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g4-wk".into()),
            params_json: r#"{"title":"drop-resp"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 4);
    assert!(
        r1.error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);
    drop(d1);

    let d2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    let r2 = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g4-wk".into()),
            params_json: r#"{"title":"drop-resp"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r2.exit_code, 4);
    assert!(
        r2.error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);
    drop(d2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_05_commit_upstream_sigkill_daemon_before_persist() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_entered,
        release: rx_release,
    });

    let sock = canon.agent_socket.clone();
    let client = thread::spawn(move || {
        send_ipc_request(
            &sock,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some("g5-wk".into()),
                params_json: r#"{"title":"kill-after-commit"}"#.into(),
                wait_secs: 10,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
    });

    rx_entered
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream never received committed request");
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);
    println!(
        "group_05: upstream committed write (physical={}, committed={}); sending SIGKILL to spent daemon before local persist",
        mock.physical(),
        mock.committed()
    );

    guard.kill_now();
    let _ = tx_release.send(None);
    let _ = client.join();

    guard.child = Some(spawn_child_daemon(&root));
    let replay = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g5-wk".into()),
            params_json: r#"{"title":"kill-after-commit"}"#.into(),
            wait_secs: 5,
        },
        256 * 1024,
        Duration::from_secs(10),
        IpcCallKind::WriteSubmission,
    )
    .unwrap();
    assert_eq!(replay.exit_code, 4);
    assert!(
        replay
            .error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);
    println!(
        "group_05: restarted daemon returned exit={} status={} (physical={}, committed={}; zero duplicate write sent)",
        replay.exit_code,
        replay.error_code().unwrap_or(""),
        mock.physical(),
        mock.committed()
    );
}

#[test]
fn group_06_disconnect_client_after_durable_persist() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let _guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_entered,
        release: rx_release,
    });

    let mut raw_stream = UnixStream::connect(&canon.agent_socket).unwrap();
    assert!(matches!(
        read_preface(&mut raw_stream, Instant::now() + Duration::from_secs(3)),
        Ok(ServerPreface::Ready { .. })
    ));
    let req_bytes = serde_json::to_vec(&AgentRequest::Call {
        route: "create_issue".into(),
        work_key: Some("g6-wk".into()),
        params_json: r#"{"title":"drop-client"}"#.into(),
        wait_secs: 5,
    })
    .unwrap();
    write_request_frame(
        &mut raw_stream,
        &req_bytes,
        256 * 1024,
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();

    rx_entered.recv_timeout(Duration::from_secs(5)).unwrap();
    let _ = tx_release.send(Some((201, r#"{"id":606}"#.into())));

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut settled = false;
    while Instant::now() < deadline {
        let insp = send_ipc_request(
            &canon.agent_socket,
            &AgentRequest::InspectWork {
                work_key: "g6-wk".into(),
            },
            256 * 1024,
            Duration::from_secs(5),
            IpcCallKind::ReadOnly,
        )
        .unwrap();
        if insp.exit_code == 0
            && insp
                .data
                .as_ref()
                .and_then(|d| d["work"]["disposition"].as_str())
                == Some("http_success_validated")
        {
            settled = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(settled, "work never reached durable dispatched_unverified");
    // Disconnect client after durable persistence without reading the reply frame.
    drop(raw_stream);

    let replay = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g6-wk".into()),
            params_json: r#"{"title":"drop-client"}"#.into(),
            wait_secs: 5,
        },
        256 * 1024,
        Duration::from_secs(10),
        IpcCallKind::WriteSubmission,
    )
    .unwrap();
    assert_eq!(replay.exit_code, 0);
    assert_eq!(
        replay.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );
    assert_eq!(replay.data.unwrap()["receipt"], 606);
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);
}

#[test]
fn group_07_race_identical_callers_and_conflicting_payload() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_entered,
        release: rx_release,
    });

    let mut handles = Vec::new();
    for _ in 0..6 {
        let d = Arc::clone(&daemon);
        handles.push(thread::spawn(move || {
            d.handle_agent_request(
                euid(),
                AgentRequest::Call {
                    route: "create_issue".into(),
                    work_key: Some("g7-wk".into()),
                    params_json: r#"{"title":"race-same"}"#.into(),
                    wait_secs: 5,
                },
            )
        }));
    }

    rx_entered.recv_timeout(Duration::from_secs(5)).unwrap();
    thread::sleep(Duration::from_millis(80));
    let _ = tx_release.send(Some((201, r#"{"id":707}"#.into())));

    let results: Vec<IpcResponse> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(results.iter().any(|r| r.exit_code == 0));
    assert!(results.iter().all(|r| r.exit_code == 0 || r.exit_code == 2));
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);

    let conflict = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g7-wk".into()),
            params_json: r#"{"title":"CONFLICTING-PAYLOAD"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(conflict.exit_code, 3);
    assert_eq!(conflict.error_code(), Some("work_binding_conflict"));
    assert_eq!(mock.physical(), 1);

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_08_race_live_sender_against_operator_resolve() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_entered,
        release: rx_release,
    });

    let d_call = Arc::clone(&daemon);
    let caller = thread::spawn(move || {
        d_call.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some("g8-wk".into()),
                params_json: r#"{"title":"live-sender"}"#.into(),
                wait_secs: 5,
            },
        )
    });

    rx_entered.recv_timeout(Duration::from_secs(5)).unwrap();
    let insp = daemon.handle_agent_request(
        euid(),
        AgentRequest::InspectWork {
            work_key: "g8-wk".into(),
        },
    );
    let att_ref = insp.data.unwrap()["work"]["attempts"][0]["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let r_acc = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref.clone(),
            reason: "racing".into(),
            execution_id: None,
            confirm: true,
        },
    );
    assert_eq!(r_acc.exit_code, 3);
    assert_eq!(r_acc.error_code(), Some("live_sender_active"));

    let r_nonexec = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_ref.clone(),
            reason: "racing".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(r_nonexec.exit_code, 3);
    assert_eq!(r_nonexec.error_code(), Some("live_sender_active"));

    let r_lookup = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(r_lookup.exit_code, 3);
    assert_eq!(r_lookup.error_code(), Some("live_sender_active"));

    let r_retry = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: att_ref,
            params_json: r#"{"title":"alt"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(r_retry.exit_code, 3);
    assert_eq!(r_retry.error_code(), Some("live_sender_active"));

    let _ = tx_release.send(Some((201, r#"{"id":808}"#.into())));
    let res = caller.join().unwrap();
    assert_eq!(res.exit_code, 0);
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_09_sqlite_persistence_fault_after_upstream_success() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_entered,
        release: rx_release,
    });

    let d_call = Arc::clone(&daemon);
    let caller = thread::spawn(move || {
        d_call.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some("g9-wk".into()),
                params_json: r#"{"title":"persist-fail"}"#.into(),
                wait_secs: 5,
            },
        )
    });

    rx_entered.recv_timeout(Duration::from_secs(5)).unwrap();

    let saboteur = Connection::open(root.join("effects.sqlite3")).unwrap();
    saboteur
        .execute_batch(
            "CREATE TRIGGER inject_ev_fail BEFORE INSERT ON evidence
             BEGIN SELECT RAISE(ABORT, 'injected_disk_full'); END;",
        )
        .unwrap();
    drop(saboteur);

    let _ = tx_release.send(Some((201, r#"{"id":909}"#.into())));
    let r1 = caller.join().unwrap();
    assert_eq!(r1.exit_code, 4);
    assert!(
        r1.error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);

    let health = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        health.data.as_ref().unwrap()["health"],
        serde_json::json!("needs_operator")
    );
    let hdata = health.data.unwrap();
    assert!(hdata["storage_fault"].as_str().is_some());

    let blocked = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g9-wk-2".into()),
            params_json: r#"{"title":"must-fail-closed"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(blocked.exit_code, 4);
    assert_eq!(blocked.error_code(), Some("storage_fault"));
    assert_eq!(mock.physical(), 1);
    drop(daemon);

    let fixer = Connection::open(root.join("effects.sqlite3")).unwrap();
    fixer.execute_batch("DROP TRIGGER inject_ev_fail;").unwrap();
    drop(fixer);

    let d2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    let new_while_paused = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g9-wk-paused-new".into()),
            params_json: r#"{"title":"blocked-while-paused"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(new_while_paused.exit_code, 2);

    let replay = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g9-wk".into()),
            params_json: r#"{"title":"persist-fail"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay.exit_code, 4);
    assert!(
        replay
            .error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);

    drop(d2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_10_root_or_witness_removal_replacement_and_seq_mismatch() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let prefix = sha256_hex(root.to_string_lossy().as_bytes())[..32].to_owned();
    let witness_path = anchor.join(format!("{prefix}.witness"));
    let orig_witness = std::fs::read(&witness_path).unwrap();

    std::fs::remove_file(&witness_path).unwrap();
    assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());

    let mut bad_uuid: Value =
        serde_json::from_slice(&orig_witness[b"SPENT-WITNESS-3\n".len()..]).unwrap();
    bad_uuid["authority_uuid"] = Value::String("00000000-0000-4000-8000-000000000000".into());
    std::fs::write(
        &witness_path,
        format!(
            "SPENT-WITNESS-3\n{}\n",
            serde_json::to_string(&bad_uuid).unwrap()
        ),
    )
    .unwrap();
    assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());

    let mut ahead: Value =
        serde_json::from_slice(&orig_witness[b"SPENT-WITNESS-3\n".len()..]).unwrap();
    ahead["admission_seq"] = Value::Number(99.into());
    std::fs::write(
        &witness_path,
        format!(
            "SPENT-WITNESS-3\n{}\n",
            serde_json::to_string(&ahead).unwrap()
        ),
    )
    .unwrap();
    assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());

    std::fs::write(&witness_path, &orig_witness).unwrap();
    std::fs::set_permissions(&witness_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);
    let live_witness = std::fs::read(&witness_path).unwrap();

    std::fs::remove_file(&witness_path).unwrap();
    let r_missing_w = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g10-wk1".into()),
            params_json: r#"{"title":"no-witness"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_missing_w.exit_code, 4);
    assert_eq!(mock.physical(), 0);

    std::fs::write(&witness_path, &live_witness).unwrap();
    std::fs::set_permissions(&witness_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let moved_root = base.join("r-moved");
    std::fs::rename(&root, &moved_root).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    let r_replaced_root = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g10-wk2".into()),
            params_json: r#"{"title":"replaced-root"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_replaced_root.exit_code, 4);
    assert_eq!(mock.physical(), 0);

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_11_reboot_during_restriction_and_403_distinction() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    d1.verify_binding_live(true).unwrap();
    d1.handle_admin_request(euid(), AdminRequest::Resume);

    mock.push(CorpusAction::Respond {
        status: 403,
        headers: vec![("X-RateLimit-Remaining".into(), "4999".into())],
        body: r#"{"message":"Resource not accessible by integration"}"#.into(),
    });
    let perm_403 = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g11-perm".into()),
            params_json: r#"{"title":"perm403"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(perm_403.exit_code, 4);

    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":1101}"#.into(),
    });
    let after_perm = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g11-after-perm".into()),
            params_json: r#"{"title":"no-restriction"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(after_perm.exit_code, 0);

    let reset_ts = now_unix_secs() + 2;
    mock.push(CorpusAction::Respond {
        status: 403,
        headers: vec![
            ("X-RateLimit-Remaining".into(), "0".into()),
            ("X-RateLimit-Reset".into(), reset_ts.to_string()),
        ],
        body: r#"{"message":"API rate limit exceeded"}"#.into(),
    });
    let rl_403 = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g11-rl".into()),
            params_json: r#"{"title":"rl403"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(rl_403.exit_code, 4);
    while Arc::strong_count(&d1) > 1 {
        thread::yield_now();
    }
    drop(d1);

    let d2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    let during_reboot = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g11-blocked".into()),
            params_json: r#"{"title":"still-restricted"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(during_reboot.exit_code, 2);
    assert_eq!(mock.physical(), 3);

    thread::sleep(Duration::from_millis(2300));
    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":1102}"#.into(),
    });
    let after_expiry = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g11-blocked".into()),
            params_json: r#"{"title":"still-restricted"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(after_expiry.exit_code, 0);
    assert_eq!(mock.physical(), 4);

    drop(d2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_12_redirects_307_308_and_single_send_put_post_delete() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    for (wk, route, params, code) in [
        ("g12-p307", "create_issue", r#"{"title":"p307"}"#, 307u16),
        ("g12-p308", "create_issue", r#"{"title":"p308"}"#, 308u16),
        ("g12-u307", "put_item", r#"{"id":1,"val":"a"}"#, 307u16),
        ("g12-u308", "put_item", r#"{"id":2,"val":"b"}"#, 308u16),
    ] {
        mock.push(CorpusAction::Respond {
            status: code,
            headers: vec![("Location".into(), "https://example.invalid/redir".into())],
            body: String::new(),
        });
        let r = daemon.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: route.into(),
                work_key: Some(wk.into()),
                params_json: params.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(
            r.exit_code, 4,
            "{wk} must settle uncertain without redirect"
        );
    }
    assert_eq!(mock.physical(), 4);

    mock.push(CorpusAction::Respond {
        status: 200,
        headers: vec![],
        body: r#"{"deleted":true}"#.into(),
    });
    let del_empty_obj = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "delete_item".into(),
            work_key: Some("g12-del-empty-json".into()),
            params_json: r#"{"id":7}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(del_empty_obj.exit_code, 0);
    assert_eq!(mock.physical(), 5);
    let last = mock.recorded.lock().unwrap();
    assert!(last[4].first_line.starts_with("DELETE /items/7 "));
    assert_eq!(last[4].body, b"{}");

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn group_13_valid_204_empty_response_without_receipt() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    mock.push(CorpusAction::Respond {
        status: 204,
        headers: vec![],
        body: String::new(),
    });
    let r1 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "dispatch_empty".into(),
            work_key: Some("g13-wk".into()),
            params_json: r#"{"ref":"main"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 0);
    assert_eq!(
        r1.data.as_ref().unwrap()["disposition"],
        serde_json::json!("http_success_validated")
    );
    assert!(r1.data.unwrap()["receipt"].is_null());
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);

    let r2 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "dispatch_empty".into(),
            work_key: Some("g13-wk".into()),
            params_json: r#"{"ref":"main"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r2.exit_code, 0);
    assert_eq!(
        r2.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );
    assert_eq!(mock.physical(), 1);

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn authorized_replacement_after_proven_non_execution() {
    let mock = CorpusUpstream::start();
    let (base, root, anchor) = make_inproc_target(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    mock.push(CorpusAction::RejectBeforeCommitDrop);
    let r1 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("rep-wk".into()),
            params_json: r#"{"title":"rev1"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 4);
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 0);
    let att1 = r1.data.unwrap()["attempt_ref"].as_str().unwrap().to_owned();

    let ne = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att1.clone(),
            reason: "verified absent in upstream audit log".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(ne.exit_code, 0);

    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":202}"#.into(),
    });
    let r2 = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: att1.clone(),
            params_json: r#"{"title":"rev2"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(r2.exit_code, 0);

    let stale = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: att1,
            params_json: r#"{"title":"rev3-stale"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(stale.exit_code, 3);
    assert_eq!(mock.physical(), 2);
    assert_eq!(mock.committed(), 1);

    let rec = mock.recorded.lock().unwrap();
    assert_ne!(rec[0].idem_key, rec[1].idem_key);

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

enum WireReply {
    Respond { status: u16, body: Vec<u8> },
    Disconnect,
}

struct WireEvent {
    target: String,
    body: Vec<u8>,
    attempt_ref: Option<String>,
    release: mpsc::SyncSender<WireReply>,
}

struct ConcurrentUpstream {
    addr: SocketAddr,
    events: mpsc::Receiver<WireEvent>,
    physical_mutations: Arc<AtomicUsize>,
    physical_reads: Arc<AtomicUsize>,
    physical_lookups: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    acceptor: Option<thread::JoinHandle<()>>,
}

impl ConcurrentUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (ev_tx, ev_rx) = mpsc::channel();
        let physical_mutations = Arc::new(AtomicUsize::new(0));
        let physical_reads = Arc::new(AtomicUsize::new(0));
        let physical_lookups = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let pm = Arc::clone(&physical_mutations);
        let pr = Arc::clone(&physical_reads);
        let pl = Arc::clone(&physical_lookups);
        let st = Arc::clone(&stop);

        let acceptor = thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let tx = ev_tx.clone();
                        let pm_c = Arc::clone(&pm);
                        let pr_c = Arc::clone(&pr);
                        let pl_c = Arc::clone(&pl);
                        let _ = thread::spawn(move || {
                            let _ = sock.set_nonblocking(false);
                            let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                            let Some((first_line, head, body)) =
                                read_complete_http_request(&mut sock)
                            else {
                                return;
                            };
                            let mut parts = first_line.split_whitespace();
                            let method = parts.next().unwrap_or("").to_owned();
                            let target = parts.next().unwrap_or("").to_owned();
                            if method == "GET" && target == "/user" {
                                let body_s = r#"{"id":42}"#;
                                let raw = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body_s.len(),
                                    body_s
                                );
                                let _ = sock.write_all(raw.as_bytes());
                                return;
                            }
                            let attempt_ref = head.lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("x-spent-attempt-ref")
                                    .then(|| v.trim().to_owned())
                            });
                            if method == "GET" && target.starts_with("/lookup/") {
                                pl_c.fetch_add(1, Ordering::AcqRel);
                            } else if method == "GET" {
                                pr_c.fetch_add(1, Ordering::AcqRel);
                            } else {
                                pm_c.fetch_add(1, Ordering::AcqRel);
                            }
                            let (rel_tx, rel_rx) = mpsc::sync_channel(1);
                            let ev = WireEvent {
                                target,
                                body,
                                attempt_ref,
                                release: rel_tx,
                            };
                            if tx.send(ev).is_err() {
                                return;
                            }
                            match rel_rx.recv_timeout(Duration::from_secs(20)) {
                                Ok(WireReply::Respond { status, body }) => {
                                    let head = format!(
                                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = sock.write_all(head.as_bytes());
                                    let _ = sock.write_all(&body);
                                }
                                Ok(WireReply::Disconnect) | Err(_) => {}
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            events: ev_rx,
            physical_mutations,
            physical_reads,
            physical_lookups,
            stop,
            acceptor: Some(acceptor),
        }
    }

    fn physical_mutations(&self) -> usize {
        self.physical_mutations.load(Ordering::Acquire)
    }
}

impl Drop for ConcurrentUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.acceptor.take() {
            let _ = h.join();
        }
    }
}

fn send_signal_to_child(child: &Child, sig: &str) {
    let status = Command::new("/bin/kill")
        .args([sig, &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "kill {sig} failed");
}

fn wait_child_exit(child: &mut Child, max_wait: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + max_wait;
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return st;
        }
        assert!(
            Instant::now() < deadline,
            "child did not exit within {max_wait:?}"
        );
        thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn group_15_sigterm_while_idle_clean_exit_and_socket_cleanup() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-TERM");
    let st = wait_child_exit(child, Duration::from_secs(5));
    assert_eq!(st.code(), Some(0));
    guard.child = None;
    assert!(!canon.agent_socket.exists());
    assert!(!canon.admin_socket.exists());

    guard.child = Some(spawn_child_daemon(&root));
    let h = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::Health,
        256 * 1024,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(h.exit_code, 0);
    assert_eq!(h.data.unwrap()["lifecycle"], "running");
    assert_eq!(mock.physical_mutations(), 0);
}

#[test]
fn group_16_sigint_with_one_attached_sender_drains_cleanly() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let sock = canon.agent_socket.clone();
    let caller = thread::spawn(move || {
        send_ipc_request(
            &sock,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some("g16-wk".into()),
                params_json: r#"{"title":"g16"}"#.into(),
                wait_secs: 15,
            },
            256 * 1024,
            Duration::from_secs(20),
            IpcCallKind::WriteSubmission,
        )
    });

    let ev = mock.events.recv_timeout(Duration::from_secs(5)).unwrap();
    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-INT");
    thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "daemon must remain alive draining active sender"
    );

    ev.release
        .send(WireReply::Respond {
            status: 201,
            body: br#"{"id":1601}"#.to_vec(),
        })
        .unwrap();

    let call_resp = caller.join().unwrap().unwrap();
    assert_eq!(call_resp.exit_code, 0);
    assert_eq!(call_resp.data.unwrap()["receipt"], 1601);

    let st = wait_child_exit(child, Duration::from_secs(5));
    assert_eq!(st.code(), Some(0));
    guard.child = None;

    guard.child = Some(spawn_child_daemon(&root));
    let replay = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("g16-wk".into()),
            params_json: r#"{"title":"g16"}"#.into(),
            wait_secs: 5,
        },
        256 * 1024,
        Duration::from_secs(10),
        IpcCallKind::WriteSubmission,
    )
    .unwrap();
    assert_eq!(replay.exit_code, 0);
    assert_eq!(
        replay.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );
    assert_eq!(mock.physical_mutations(), 1);
}

#[test]
fn group_17_sigterm_with_32_attached_senders_settles_all_zero_orphans() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target_with_limits(
        mock.addr,
        "max_connections = 32\nmax_unresolved_attempts = 64\n",
    );
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let mut callers = Vec::new();
    for i in 0..32 {
        let sock = canon.agent_socket.clone();
        callers.push(thread::spawn(move || {
            send_ipc_request(
                &sock,
                &AgentRequest::Call {
                    route: "create_issue".into(),
                    work_key: Some(format!("g17-wk-{i}")),
                    params_json: format!(r#"{{"title":"g17-{i}"}}"#),
                    wait_secs: 20,
                },
                256 * 1024,
                Duration::from_secs(25),
                IpcCallKind::WriteSubmission,
            )
        }));
    }

    let mut held = Vec::with_capacity(32);
    for _ in 0..32 {
        held.push(mock.events.recv_timeout(Duration::from_secs(10)).unwrap());
    }
    let h = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::Health,
        256 * 1024,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(h.data.unwrap()["active_senders"], 32);

    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-TERM");

    for (idx, ev) in held.into_iter().enumerate() {
        ev.release
            .send(WireReply::Respond {
                status: 201,
                body: format!(r#"{{"id":{}}}"#, 1700 + idx).into_bytes(),
            })
            .unwrap();
    }

    for c in callers {
        let r = c.join().unwrap().unwrap();
        assert_eq!(r.exit_code, 0, "expected settled exit 0: {r:?}");
    }
    let st = wait_child_exit(child, Duration::from_secs(10));
    assert_eq!(st.code(), Some(0));
    guard.child = None;

    guard.child = Some(spawn_child_daemon(&root));
    for i in 0..32 {
        let rep = send_ipc_request(
            &canon.agent_socket,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some(format!("g17-wk-{i}")),
                params_json: format!(r#"{{"title":"g17-{i}"}}"#),
                wait_secs: 5,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
        .unwrap();
        assert_eq!(rep.exit_code, 0);
        assert_eq!(
            rep.data.as_ref().unwrap()["replayed"],
            serde_json::json!(true)
        );
    }
    assert_eq!(mock.physical_mutations(), 32);
}

#[test]
fn group_18_sigint_with_32_detached_wait0_senders_drains_after_clients_disconnect() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target_with_limits(
        mock.addr,
        "max_connections = 32\nmax_unresolved_attempts = 64\n",
    );
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    for i in 0..32 {
        let r = send_ipc_request(
            &canon.agent_socket,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some(format!("g18-wk-{i}")),
                params_json: format!(r#"{{"title":"g18-{i}"}}"#),
                wait_secs: 0,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
        .unwrap();
        assert_eq!(r.exit_code, 2);
        assert_eq!(r.error_code(), Some("in_flight"));
    }

    let mut held = Vec::with_capacity(32);
    for _ in 0..32 {
        held.push(mock.events.recv_timeout(Duration::from_secs(10)).unwrap());
    }

    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-INT");
    thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "daemon must wait for 32 detached senders even with 0 open IPC clients"
    );

    for (idx, ev) in held.into_iter().enumerate() {
        ev.release
            .send(WireReply::Respond {
                status: 201,
                body: format!(r#"{{"id":{}}}"#, 1800 + idx).into_bytes(),
            })
            .unwrap();
    }

    let st = wait_child_exit(child, Duration::from_secs(10));
    assert_eq!(st.code(), Some(0));
    guard.child = None;

    guard.child = Some(spawn_child_daemon(&root));
    for i in 0..32 {
        let rep = send_ipc_request(
            &canon.agent_socket,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some(format!("g18-wk-{i}")),
                params_json: format!(r#"{{"title":"g18-{i}"}}"#),
                wait_secs: 5,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
        .unwrap();
        assert_eq!(rep.exit_code, 0);
        assert_eq!(
            rep.data.as_ref().unwrap()["replayed"],
            serde_json::json!(true)
        );
    }
    assert_eq!(mock.physical_mutations(), 32);
}

#[test]
fn group_19_sigterm_during_pending_preadmission_frames_rejects_without_wire_or_revision() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let sock_pre = canon.agent_socket.clone();
    let prep_thread = thread::spawn(move || {
        send_ipc_request(
            &sock_pre,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some("g19-rep".into()),
                params_json: r#"{"title":"rev1"}"#.into(),
                wait_secs: 5,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
        .unwrap()
    });
    let ev0 = mock.events.recv_timeout(Duration::from_secs(5)).unwrap();
    ev0.release.send(WireReply::Disconnect).unwrap();
    let r0 = prep_thread.join().unwrap();
    assert_eq!(r0.exit_code, 4);
    let att0 = r0.data.unwrap()["attempt_ref"].as_str().unwrap().to_owned();
    let ne = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::ResolveNotExecuted {
            attempt_ref: att0.clone(),
            reason: "verified absent".into(),
            close: false,
            confirm: true,
        },
        256 * 1024,
        Duration::from_secs(5),
        IpcCallKind::AdminStateChange,
    )
    .unwrap();
    assert_eq!(ne.exit_code, 0);

    let mut read_sock = UnixStream::connect(&canon.agent_socket).unwrap();
    let mut mut_sock = UnixStream::connect(&canon.agent_socket).unwrap();
    let mut rep_sock = UnixStream::connect(&canon.admin_socket).unwrap();
    for s in [&mut read_sock, &mut mut_sock, &mut rep_sock] {
        assert!(matches!(
            read_preface(s, Instant::now() + Duration::from_secs(3)),
            Ok(ServerPreface::Ready { .. })
        ));
    }

    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-TERM");
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl && canon.agent_socket.exists() {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(!canon.agent_socket.exists());

    let read_bytes = serde_json::to_vec(&AgentRequest::Call {
        route: "ping".into(),
        work_key: None,
        params_json: "{}".into(),
        wait_secs: 5,
    })
    .unwrap();
    let mut_bytes = serde_json::to_vec(&AgentRequest::Call {
        route: "create_issue".into(),
        work_key: Some("g19-new".into()),
        params_json: r#"{"title":"after-cutoff"}"#.into(),
        wait_secs: 5,
    })
    .unwrap();
    let rep_bytes = serde_json::to_vec(&AdminRequest::ResolveReplace {
        attempt_ref: att0,
        params_json: r#"{"title":"rev2"}"#.into(),
        confirm: true,
        wait_secs: 5,
    })
    .unwrap();

    for (s, payload) in [
        (&mut read_sock, &read_bytes),
        (&mut mut_sock, &mut_bytes),
        (&mut rep_sock, &rep_bytes),
    ] {
        write_request_frame(
            s,
            payload,
            256 * 1024,
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        let raw_reply = spent::ipc::read_frame(s, spent::ipc::MAX_IPC_REPLY_BYTES).unwrap();
        let resp: IpcResponse = serde_json::from_slice(&raw_reply).unwrap();
        assert_eq!(resp.exit_code, 2, "expected exit 2 shutting_down: {resp:?}");
        assert_eq!(resp.error_code(), Some("shutting_down"));
    }
    drop(read_sock);
    drop(mut_sock);
    drop(rep_sock);

    let st = wait_child_exit(child, Duration::from_secs(5));
    assert_eq!(st.code(), Some(0));
    guard.child = None;

    assert_eq!(mock.physical_mutations(), 1);
    assert_eq!(mock.physical_reads.load(Ordering::Acquire), 0);
    let db = Connection::open(root.join("effects.sqlite3")).unwrap();
    let rev: i64 = db
        .query_row(
            "SELECT current_revision FROM works WHERE work_key = 'g19-rep'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rev, 0);
}

#[test]
fn group_20_sigint_drains_active_read_and_positive_lookup_reconciliation() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let sock0 = canon.agent_socket.clone();
    let t0 = thread::spawn(move || {
        send_ipc_request(
            &sock0,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some("g20-wk".into()),
                params_json: r#"{"title":"g20"}"#.into(),
                wait_secs: 5,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
        .unwrap()
    });
    let ev0 = mock.events.recv_timeout(Duration::from_secs(5)).unwrap();
    let att_ref_wire = ev0.attempt_ref.clone().unwrap();
    ev0.release.send(WireReply::Disconnect).unwrap();
    let r0 = t0.join().unwrap();
    assert_eq!(r0.exit_code, 4);

    let read_sock = canon.agent_socket.clone();
    let read_t = thread::spawn(move || {
        send_ipc_request(
            &read_sock,
            &AgentRequest::Call {
                route: "ping".into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 10,
            },
            256 * 1024,
            Duration::from_secs(15),
            IpcCallKind::ReadOnly,
        )
        .unwrap()
    });
    let admin_sock = canon.admin_socket.clone();
    let att_for_lk = att_ref_wire.clone();
    let lk_t = thread::spawn(move || {
        send_ipc_request(
            &admin_sock,
            &AdminRequest::ResolveLookup {
                attempt_ref: att_for_lk,
            },
            256 * 1024,
            Duration::from_secs(15),
            IpcCallKind::AdminStateChange,
        )
        .unwrap()
    });

    let e1 = mock.events.recv_timeout(Duration::from_secs(5)).unwrap();
    let e2 = mock.events.recv_timeout(Duration::from_secs(5)).unwrap();
    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-INT");

    for ev in [e1, e2] {
        if ev.target.starts_with("/lookup/") {
            let body =
                format!(r#"{{"attempt_ref":"{att_ref_wire}","id":"acc-20","receipt":2020}}"#);
            ev.release
                .send(WireReply::Respond {
                    status: 200,
                    body: body.into_bytes(),
                })
                .unwrap();
        } else {
            ev.release
                .send(WireReply::Respond {
                    status: 200,
                    body: br#"{"pong":true}"#.to_vec(),
                })
                .unwrap();
        }
    }

    assert_eq!(read_t.join().unwrap().exit_code, 0);
    let lk_resp = lk_t.join().unwrap();
    assert_eq!(lk_resp.exit_code, 0);
    assert_eq!(
        lk_resp.data.as_ref().unwrap()["attempt"]["state"],
        serde_json::json!("execution_confirmed")
    );

    let st = wait_child_exit(child, Duration::from_secs(5));
    assert_eq!(st.code(), Some(0));
    guard.child = None;
    assert_eq!(mock.physical_lookups.load(Ordering::Acquire), 1);

    guard.child = Some(spawn_child_daemon(&root));
    let insp = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::InspectWork {
            work_key: "g20-wk".into(),
            cursor: None,
        },
        256 * 1024,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(
        insp.data.unwrap()["work"]["disposition"],
        "execution_confirmed"
    );
    let db = Connection::open(root.join("effects.sqlite3")).unwrap();
    let lk_cnt: i64 = db
        .query_row(
            "SELECT lookup_count FROM attempts WHERE attempt_ref = ?1",
            rusqlite::params![att_ref_wire],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(lk_cnt, 1);
}

#[test]
fn group_21_sigterm_grace_expiry_bounded_and_repeated_sigint_does_not_extend() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target_with_limits(
        mock.addr,
        "shutdown_grace_ms = 500\nmax_unresolved_attempts = 16\n",
    );
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    for i in 0..4 {
        let r = send_ipc_request(
            &canon.agent_socket,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some(format!("g21-wk-{i}")),
                params_json: format!(r#"{{"title":"g21-{i}"}}"#),
                wait_secs: 0,
            },
            256 * 1024,
            Duration::from_secs(5),
            IpcCallKind::WriteSubmission,
        )
        .unwrap();
        assert_eq!(r.exit_code, 2);
    }

    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(mock.events.recv_timeout(Duration::from_secs(5)).unwrap());
    }

    let child = guard.child.as_mut().unwrap();
    let t_sig = Instant::now();
    send_signal_to_child(child, "-TERM");
    thread::sleep(Duration::from_millis(120));
    let _ = Command::new("/bin/kill")
        .args(["-INT", &child.id().to_string()])
        .status();
    let st = wait_child_exit(child, Duration::from_secs(3));
    assert_eq!(st.code(), Some(0));
    assert!(
        t_sig.elapsed() < Duration::from_millis(2500),
        "grace expiry took too long: {:?}",
        t_sig.elapsed()
    );
    guard.child = None;
    drop(held);

    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let aborted: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM attempts WHERE state = 'aborted_local'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            aborted, 0,
            "grace expiry must never fabricate aborted_local"
        );
    }

    for _ in 0..2 {
        guard.child = Some(spawn_child_daemon(&root));
        for i in 0..4 {
            let r = send_ipc_request(
                &canon.agent_socket,
                &AgentRequest::Call {
                    route: "create_issue".into(),
                    work_key: Some(format!("g21-wk-{i}")),
                    params_json: format!(r#"{{"title":"g21-{i}"}}"#),
                    wait_secs: 5,
                },
                256 * 1024,
                Duration::from_secs(5),
                IpcCallKind::WriteSubmission,
            )
            .unwrap();
            assert_eq!(r.exit_code, 4);
            assert_eq!(r.error_code(), Some("outcome_unknown"));
        }
        let child = guard.child.as_mut().unwrap();
        send_signal_to_child(child, "-TERM");
        assert_eq!(
            wait_child_exit(child, Duration::from_secs(5)).code(),
            Some(0)
        );
        guard.child = None;
    }
    assert_eq!(mock.physical_mutations(), 4);
}

#[test]
fn group_22_sigkill_after_32_simultaneous_upstream_commits_zero_duplicates() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target_with_limits(
        mock.addr,
        "max_connections = 32\nmax_unresolved_attempts = 64\n",
    );
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    for i in 0..32 {
        let r = send_ipc_request(
            &canon.agent_socket,
            &AgentRequest::Call {
                route: "create_issue".into(),
                work_key: Some(format!("g22-wk-{i}")),
                params_json: format!(r#"{{"title":"g22-{i}"}}"#),
                wait_secs: 0,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::WriteSubmission,
        )
        .unwrap();
        assert_eq!(r.exit_code, 2);
    }

    let mut held = Vec::with_capacity(32);
    for _ in 0..32 {
        held.push(mock.events.recv_timeout(Duration::from_secs(10)).unwrap());
    }
    assert_eq!(mock.physical_mutations(), 32);

    guard.kill_now();
    drop(held);

    for _ in 0..2 {
        guard.child = Some(spawn_child_daemon(&root));
        let h = send_ipc_request(
            &canon.admin_socket,
            &AdminRequest::Health,
            256 * 1024,
            Duration::from_secs(5),
            IpcCallKind::ReadOnly,
        )
        .unwrap();
        assert_eq!(
            h.data.as_ref().unwrap()["health"],
            serde_json::json!("needs_operator")
        );
        assert_eq!(h.data.unwrap()["unresolved_attempts"], 32);

        for i in 0..32 {
            let r = send_ipc_request(
                &canon.agent_socket,
                &AgentRequest::Call {
                    route: "create_issue".into(),
                    work_key: Some(format!("g22-wk-{i}")),
                    params_json: format!(r#"{{"title":"g22-{i}"}}"#),
                    wait_secs: 5,
                },
                256 * 1024,
                Duration::from_secs(5),
                IpcCallKind::WriteSubmission,
            )
            .unwrap();
            assert_eq!(r.exit_code, 4);
            assert_eq!(r.error_code(), Some("outcome_unknown"));
        }
        let child = guard.child.as_mut().unwrap();
        send_signal_to_child(child, "-TERM");
        assert_eq!(
            wait_child_exit(child, Duration::from_secs(5)).code(),
            Some(0)
        );
        guard.child = None;
    }
    assert_eq!(mock.physical_mutations(), 32);
}

#[test]
fn group_23_sigterm_partial_16_settlement_then_sigkill_preserves_split() {
    let mock = ConcurrentUpstream::start();
    let (base, root, anchor_files) = make_child_target_with_limits(
        mock.addr,
        "max_connections = 32\nmax_unresolved_attempts = 64\n",
    );
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let mut callers = Vec::new();
    for i in 0..32 {
        let sock = canon.agent_socket.clone();
        callers.push(thread::spawn(move || {
            let res = send_ipc_request(
                &sock,
                &AgentRequest::Call {
                    route: "create_issue".into(),
                    work_key: Some(format!("g23-wk-{i}")),
                    params_json: format!(r#"{{"title":"g23-{i}"}}"#),
                    wait_secs: 20,
                },
                256 * 1024,
                Duration::from_secs(25),
                IpcCallKind::WriteSubmission,
            );
            (i, res)
        }));
    }

    let mut held_by_idx: std::collections::HashMap<usize, WireEvent> =
        std::collections::HashMap::new();
    for _ in 0..32 {
        let ev = mock.events.recv_timeout(Duration::from_secs(10)).unwrap();
        let body_val: Value = serde_json::from_slice(&ev.body).unwrap();
        let idx: usize = body_val["title"]
            .as_str()
            .unwrap()
            .strip_prefix("g23-")
            .unwrap()
            .parse()
            .unwrap();
        held_by_idx.insert(idx, ev);
    }
    assert_eq!(mock.physical_mutations(), 32);

    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-TERM");

    for i in 0..16 {
        let ev = held_by_idx.remove(&i).unwrap();
        ev.release
            .send(WireReply::Respond {
                status: 201,
                body: format!(r#"{{"id":{}}}"#, 2300 + i).into_bytes(),
            })
            .unwrap();
    }

    let settle_dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < settle_dl {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let settled: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM attempts WHERE state = 'http_success_validated'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if settled == 16 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    guard.kill_now();
    drop(held_by_idx);
    for c in callers {
        let _ = c.join();
    }

    for _ in 0..2 {
        guard.child = Some(spawn_child_daemon(&root));
        for i in 0..16 {
            let r = send_ipc_request(
                &canon.agent_socket,
                &AgentRequest::Call {
                    route: "create_issue".into(),
                    work_key: Some(format!("g23-wk-{i}")),
                    params_json: format!(r#"{{"title":"g23-{i}"}}"#),
                    wait_secs: 5,
                },
                256 * 1024,
                Duration::from_secs(5),
                IpcCallKind::WriteSubmission,
            )
            .unwrap();
            assert_eq!(r.exit_code, 0, "work {i} must replay settled: {r:?}");
            assert_eq!(
                r.data.as_ref().unwrap()["replayed"],
                serde_json::json!(true)
            );
        }
        for i in 16..32 {
            let r = send_ipc_request(
                &canon.agent_socket,
                &AgentRequest::Call {
                    route: "create_issue".into(),
                    work_key: Some(format!("g23-wk-{i}")),
                    params_json: format!(r#"{{"title":"g23-{i}"}}"#),
                    wait_secs: 5,
                },
                256 * 1024,
                Duration::from_secs(5),
                IpcCallKind::WriteSubmission,
            )
            .unwrap();
            assert_eq!(r.exit_code, 4, "work {i} must recover unknown: {r:?}");
            assert_eq!(r.error_code(), Some("outcome_unknown"));
        }
        let child = guard.child.as_mut().unwrap();
        send_signal_to_child(child, "-TERM");
        assert_eq!(
            wait_child_exit(child, Duration::from_secs(5)).code(),
            Some(0)
        );
        guard.child = None;
    }
    assert_eq!(mock.physical_mutations(), 32);
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ProviderJournalEntry {
    id: String,
    attempt_ref: String,
    receipt: Value,
    title: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ProviderJournal {
    physical_writes: usize,
    entries: Vec<ProviderJournalEntry>,
}

fn write_provider_journal_sync(path: &Path, journal: &ProviderJournal) {
    let bytes = serde_json::to_vec_pretty(journal).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    f.write_all(&bytes).unwrap();
    f.sync_all().unwrap();
}

fn read_provider_journal(path: &Path) -> ProviderJournal {
    let bytes = std::fs::read(path).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn run_spent_cli_json(root: &Path, args: &[&str]) -> (i32, Value) {
    let bin = env!("CARGO_BIN_EXE_spent");
    let out = Command::new(bin)
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "spent {:?} non-JSON stdout (exit={code}): {e}\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, val)
}

#[test]
fn prove_at_most_once_crash_and_recovery_journey() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LookupBehavior {
        Inconclusive,
        FromJournal,
    }

    let id = random_uuid_v4().unwrap();
    let journal_dir = std::env::temp_dir().join(format!("spent-prove-j-{}", &id[..8]));
    std::fs::create_dir_all(&journal_dir).unwrap();
    let journal_path = journal_dir.join("provider_journal.json");
    write_provider_journal_sync(
        &journal_path,
        &ProviderJournal {
            physical_writes: 0,
            entries: Vec::new(),
        },
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let lookup_mode = Arc::new(Mutex::new(LookupBehavior::Inconclusive));
    type HoldBarrier = (mpsc::Sender<()>, mpsc::Receiver<()>);
    let hold_first_write: Arc<Mutex<Option<HoldBarrier>>> = Arc::new(Mutex::new(None));

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    *hold_first_write.lock().unwrap() = Some((tx_entered, rx_release));

    let stop_s = Arc::clone(&stop);
    let mode_s = Arc::clone(&lookup_mode);
    let hold_s = Arc::clone(&hold_first_write);
    let jpath_s = journal_path.clone();
    let provider = thread::spawn(move || {
        while !stop_s.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                    let Some((first_line, head, body)) = read_complete_http_request(&mut sock)
                    else {
                        continue;
                    };
                    if first_line.starts_with("GET /user ") {
                        let b = r#"{"id":777}"#;
                        let r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        );
                        let _ = sock.write_all(r.as_bytes());
                        continue;
                    }
                    if first_line.starts_with("POST /repos/o/r/issues ") {
                        let corr = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("x-spent-attempt-ref")
                                    .then(|| v.trim().to_owned())
                            })
                            .expect("wire correlation header missing");
                        let payload: Value = serde_json::from_slice(&body).unwrap();
                        let title = payload["title"].as_str().unwrap_or("").to_owned();
                        let mut journal = read_provider_journal(&jpath_s);
                        journal.physical_writes += 1;
                        let effect_num = journal.entries.len() + 1;
                        let effect_id = format!("eff-{effect_num:04}");
                        let receipt = serde_json::json!(effect_num);
                        journal.entries.push(ProviderJournalEntry {
                            id: effect_id.clone(),
                            attempt_ref: corr,
                            receipt: receipt.clone(),
                            title,
                        });
                        write_provider_journal_sync(&jpath_s, &journal);

                        let held = hold_s.lock().unwrap().take();
                        if let Some((entered, release)) = held {
                            entered
                                .send(())
                                .expect("prove controller dropped hold barrier");
                            release
                                .recv_timeout(Duration::from_secs(10))
                                .expect("prove controller did not release barrier after SIGKILL");
                            drop(sock);
                            continue;
                        }
                        let resp_body = serde_json::json!({ "id": effect_num }).to_string();
                        let r = format!(
                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = sock.write_all(r.as_bytes());
                        continue;
                    }
                    if first_line.starts_with("GET /lookup/") {
                        let mode = *mode_s.lock().unwrap();
                        if mode == LookupBehavior::Inconclusive {
                            let b = r#"{"error":"not_indexed_yet"}"#;
                            let r = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            );
                            let _ = sock.write_all(r.as_bytes());
                            continue;
                        }
                        let path_part = first_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .strip_prefix("/lookup/")
                            .unwrap_or("");
                        let journal = read_provider_journal(&jpath_s);
                        if let Some(entry) =
                            journal.entries.iter().find(|e| e.attempt_ref == path_part)
                        {
                            let resp_body = serde_json::json!({
                                "attempt_ref": entry.attempt_ref,
                                "id": entry.id,
                                "receipt": entry.receipt,
                            })
                            .to_string();
                            let r = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = sock.write_all(r.as_bytes());
                        } else {
                            let b = r#"{"error":"not_found"}"#;
                            let r = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            );
                            let _ = sock.write_all(r.as_bytes());
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let (base, root, anchor_files) = make_child_target(addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base,
        anchor_files,
    };
    resume_child_daemon(&root);

    let root_c = root.clone();
    let caller = thread::spawn(move || {
        run_spent_cli_json(
            &root_c,
            &[
                "call",
                "create_issue",
                "--work-key",
                "demo-order-42",
                "--json",
                r#"{"title":"charge-42"}"#,
                "--wait",
                "10",
            ],
        )
    });
    rx_entered
        .recv_timeout(Duration::from_secs(5))
        .expect("provider never received committed write");
    let j1 = read_provider_journal(&journal_path);
    assert_eq!(j1.physical_writes, 1);
    assert_eq!(j1.entries.len(), 1);

    let journal_dups = |j: &ProviderJournal| -> usize {
        let unique_refs: std::collections::HashSet<&str> =
            j.entries.iter().map(|e| e.attempt_ref.as_str()).collect();
        assert_eq!(
            unique_refs.len(),
            j.entries.len(),
            "provider journal observed duplicate attempt_ref correlation"
        );
        j.physical_writes.saturating_sub(unique_refs.len())
    };

    guard.kill_now();
    tx_release
        .send(())
        .expect("provider exited hold barrier before SIGKILL release");
    let (killed_rc, v_killed) = caller.join().unwrap();
    assert_eq!(killed_rc, 4);
    let killed_status = v_killed["error"]["code"]
        .as_str()
        .unwrap_or("outcome_unknown")
        .to_owned();
    assert_eq!(killed_status, "uncertain_after_submission");

    let mut rows: Vec<(&'static str, usize, usize, usize, String)> = Vec::new();
    rows.push((
        "commit_before_daemon_kill",
        j1.physical_writes,
        j1.entries.len(),
        journal_dups(&j1),
        format!("{killed_status} (exit {killed_rc})"),
    ));

    guard.child = Some(spawn_child_daemon(&root));

    let (rc_restart, v_restart) = run_spent_cli_json(
        &root,
        &[
            "call",
            "create_issue",
            "--work-key",
            "demo-order-42",
            "--json",
            r#"{"title":"charge-42"}"#,
            "--wait",
            "5",
        ],
    );
    assert_eq!(rc_restart, 4);
    assert_eq!(v_restart["error"]["code"], "outcome_unknown");
    assert_eq!(v_restart["next"], "operator_required");
    let j2 = read_provider_journal(&journal_path);
    assert_eq!(j2.physical_writes, 1);
    assert_eq!(j2.entries.len(), 1);
    assert_eq!(journal_dups(&j2), 0);
    rows.push((
        "restart_same_request",
        j2.physical_writes,
        j2.entries.len(),
        journal_dups(&j2),
        format!(
            "{} (exit {rc_restart})",
            v_restart["error"]["code"].as_str().unwrap()
        ),
    ));

    let (rc_unres, v_unres) = run_spent_cli_json(&root, &["list", "--unresolved"]);
    assert_eq!(rc_unres, 0);
    assert_eq!(v_unres["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(v_unres["data"]["items"][0]["work_key"], "demo-order-42");

    let (rc_insp, v_insp) = run_spent_cli_json(&root, &["inspect", "demo-order-42", "--admin"]);
    assert_eq!(rc_insp, 0);
    let att_ref = v_insp["data"]["work"]["attempts"][0]["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(v_insp["data"]["work"]["attempts"][0]["lookup_remaining"], 2);
    let evidence_rows = v_insp["data"]["work"]["evidence"].as_array().unwrap();
    assert!(
        evidence_rows.iter().any(|e| {
            e["source"] == "startup_orphan_recovery"
                && e["provenance"] == "system"
                && e["kind"] == "uncertain"
        }),
        "expected startup_orphan_recovery evidence proving pre-persist SIGKILL: {evidence_rows:?}"
    );

    let (rc_conf, v_conf) = run_spent_cli_json(
        &root,
        &[
            "call",
            "create_issue",
            "--work-key",
            "demo-order-42",
            "--json",
            r#"{"title":"charge-99"}"#,
            "--wait",
            "5",
        ],
    );
    assert_eq!(rc_conf, 3);
    assert_eq!(v_conf["error"]["code"], "work_binding_conflict");
    let j3 = read_provider_journal(&journal_path);
    assert_eq!(j3.physical_writes, 1);
    assert_eq!(journal_dups(&j3), 0);
    rows.push((
        "payload_conflict_refused",
        j3.physical_writes,
        j3.entries.len(),
        journal_dups(&j3),
        format!(
            "{} (exit {rc_conf})",
            v_conf["error"]["code"].as_str().unwrap()
        ),
    ));

    let (rc_lk1, v_lk1) = run_spent_cli_json(&root, &["resolve", &att_ref, "--lookup"]);
    assert_eq!(rc_lk1, 4);
    assert_eq!(v_lk1["data"]["attempt"]["lookup_count"], 1);
    assert_eq!(v_lk1["data"]["attempt"]["lookup_remaining"], 1);
    let j4 = read_provider_journal(&journal_path);
    assert_eq!(j4.physical_writes, 1);
    assert_eq!(journal_dups(&j4), 0);
    rows.push((
        "inconclusive_lookup",
        j4.physical_writes,
        j4.entries.len(),
        journal_dups(&j4),
        format!(
            "{} (exit {rc_lk1})",
            v_lk1["error"]["code"].as_str().unwrap()
        ),
    ));

    *lookup_mode.lock().unwrap() = LookupBehavior::FromJournal;
    let (rc_lk2, v_lk2) = run_spent_cli_json(&root, &["resolve", &att_ref, "--lookup"]);
    assert_eq!(rc_lk2, 0);
    assert_eq!(v_lk2["data"]["attempt"]["state"], "execution_confirmed");
    assert_eq!(v_lk2["data"]["attempt"]["execution_id"], "eff-0001");
    assert_eq!(v_lk2["data"]["attempt"]["lookup_count"], 2);
    assert_eq!(v_lk2["data"]["attempt"]["lookup_remaining"], 0);
    let j5 = read_provider_journal(&journal_path);
    assert_eq!(j5.physical_writes, 1);
    assert_eq!(journal_dups(&j5), 0);
    rows.push((
        "positive_lookup",
        j5.physical_writes,
        j5.entries.len(),
        journal_dups(&j5),
        format!(
            "{} (exit {rc_lk2})",
            v_lk2["data"]["attempt"]["state"].as_str().unwrap()
        ),
    ));

    let (rc_unres2, v_unres2) = run_spent_cli_json(&root, &["list", "--unresolved"]);
    assert_eq!(rc_unres2, 0);
    assert!(v_unres2["data"]["items"].as_array().unwrap().is_empty());

    let (rc_replay, v_replay) = run_spent_cli_json(
        &root,
        &[
            "call",
            "create_issue",
            "--work-key",
            "demo-order-42",
            "--json",
            r#"{"title":"charge-42"}"#,
            "--wait",
            "5",
        ],
    );
    assert_eq!(rc_replay, 0);
    assert_eq!(v_replay["data"]["replayed"], true);
    let j6 = read_provider_journal(&journal_path);
    assert_eq!(j6.physical_writes, 1);
    assert_eq!(journal_dups(&j6), 0);
    rows.push((
        "replay_after_recovery",
        j6.physical_writes,
        j6.entries.len(),
        journal_dups(&j6),
        format!("replayed (exit {rc_replay})"),
    ));

    let (rc_distinct, v_distinct) = run_spent_cli_json(
        &root,
        &[
            "call",
            "create_issue",
            "--work-key",
            "demo-order-43",
            "--json",
            r#"{"title":"charge-42"}"#,
            "--wait",
            "5",
        ],
    );
    assert_eq!(rc_distinct, 0);
    assert_eq!(v_distinct["data"]["disposition"], "http_success_validated");
    assert_eq!(v_distinct["data"]["replayed"], false);
    let j7 = read_provider_journal(&journal_path);
    assert_eq!(j7.physical_writes, 2);
    assert_eq!(j7.entries.len(), 2);
    assert_eq!(journal_dups(&j7), 0);
    rows.push((
        "distinct_authorized_work",
        j7.physical_writes,
        j7.entries.len(),
        journal_dups(&j7),
        format!(
            "{} (exit {rc_distinct})",
            v_distinct["data"]["disposition"].as_str().unwrap()
        ),
    ));

    println!(
        "{:<28} {:>6} {:>7} {:>10}  result",
        "scenario", "writes", "effects", "duplicates"
    );
    for (name, w, e, d, res) in rows {
        println!("{name:<28} {w:>6} {e:>7} {d:>10}  {res}");
    }

    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-TERM");
    assert_eq!(
        wait_child_exit(child, Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;
    stop.store(true, Ordering::Release);
    provider.join().expect("provider thread panicked");
    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn group_24_real_stale_db_restore_and_killed_caller_process() {
    use std::os::unix::process::ExitStatusExt;

    let mock = CorpusUpstream::start();
    let (base, root, anchor_files) = make_child_target(mock.addr);
    let mut guard = ChildDaemonGuard {
        child: Some(spawn_child_daemon(&root)),
        base: base.clone(),
        anchor_files,
    };
    resume_child_daemon(&root);

    let (tx_entered, rx_entered) = mpsc::channel();
    let (tx_release, rx_release) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_entered,
        release: rx_release,
    });

    let bin = env!("CARGO_BIN_EXE_spent");
    let mut caller = Command::new(bin)
        .args([
            "--root",
            root.to_str().unwrap(),
            "call",
            "create_issue",
            "--work-key",
            "g24-caller-kill",
            "--json",
            r#"{"title":"caller-killed"}"#,
            "--wait",
            "15",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    rx_entered
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream never received write from caller subprocess");
    assert_eq!(mock.physical(), 1);
    caller.kill().expect("failed to SIGKILL caller subprocess");
    let caller_status = caller.wait().expect("failed to reap caller subprocess");
    assert_eq!(
        caller_status.signal(),
        Some(9),
        "expected caller terminated by SIGKILL, got {caller_status:?}"
    );

    let (rc_inflight, v_inflight) = run_spent_cli_json(
        &root,
        &[
            "call",
            "create_issue",
            "--work-key",
            "g24-caller-kill",
            "--json",
            r#"{"title":"caller-killed"}"#,
            "--wait",
            "1",
        ],
    );
    assert_eq!(rc_inflight, 2);
    assert_eq!(v_inflight["error"]["code"], "in_flight");
    assert_eq!(v_inflight["next"], "inspect");
    let inflight_ref = v_inflight["data"]["attempt_ref"]
        .as_str()
        .filter(|s| !s.is_empty())
        .expect("missing nonempty attempt_ref while in_flight")
        .to_owned();
    assert_eq!(mock.physical(), 1);

    tx_release
        .send(Some((201, r#"{"id":2401}"#.into())))
        .expect("provider release channel closed");

    let settle_dl = Instant::now() + Duration::from_secs(5);
    loop {
        let (rc, v) = run_spent_cli_json(&root, &["inspect", "g24-caller-kill"]);
        if rc == 0 && v["data"]["work"]["disposition"] == "http_success_validated" {
            break;
        }
        assert!(
            Instant::now() < settle_dl,
            "daemon did not settle after caller SIGKILL: rc={rc} v={v}"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let (rc_replay, v_replay) = run_spent_cli_json(
        &root,
        &[
            "call",
            "create_issue",
            "--work-key",
            "g24-caller-kill",
            "--json",
            r#"{"title":"caller-killed"}"#,
            "--wait",
            "5",
        ],
    );
    assert_eq!(rc_replay, 0);
    assert_eq!(v_replay["data"]["replayed"], true);
    assert_eq!(v_replay["data"]["attempt_ref"], inflight_ref);
    assert_eq!(mock.physical(), 1);

    let child = guard.child.as_mut().unwrap();
    send_signal_to_child(child, "-TERM");
    assert_eq!(
        wait_child_exit(child, Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let stale_backup = base.join("stale_effects.sqlite3");
    std::fs::copy(root.join("effects.sqlite3"), &stale_backup).unwrap();

    guard.child = Some(spawn_child_daemon(&root));
    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":2402}"#.into(),
    });
    let (rc_second, v_second) = run_spent_cli_json(
        &root,
        &[
            "call",
            "create_issue",
            "--work-key",
            "g24-seq2",
            "--json",
            r#"{"title":"seq-two"}"#,
            "--wait",
            "5",
        ],
    );
    assert_eq!(rc_second, 0);
    assert_eq!(v_second["data"]["disposition"], "http_success_validated");
    assert_eq!(mock.physical(), 2);

    let child2 = guard.child.as_mut().unwrap();
    send_signal_to_child(child2, "-TERM");
    assert_eq!(
        wait_child_exit(child2, Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let _ = std::fs::remove_file(root.join("effects.sqlite3-wal"));
    let _ = std::fs::remove_file(root.join("effects.sqlite3-shm"));
    std::fs::copy(&stale_backup, root.join("effects.sqlite3")).unwrap();

    let mut stale_child = Command::new(bin)
        .env_remove("NOTIFY_SOCKET")
        .args(["--root", root.to_str().unwrap(), "run"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stale_dl = Instant::now() + Duration::from_secs(5);
    let stale_status = loop {
        match stale_child.try_wait().unwrap() {
            Some(status) => break status,
            None if Instant::now() >= stale_dl => {
                let _ = stale_child.kill();
                let _ = stale_child.wait();
                panic!("stale DB daemon failed to refuse startup within 5s");
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    assert!(
        !stale_status.success(),
        "stale DB restore against newer surviving witness MUST refuse startup"
    );
    let mut out_buf = String::new();
    let mut err_buf = String::new();
    if let Some(mut s) = stale_child.stdout.take() {
        let _ = s.read_to_string(&mut out_buf);
    }
    if let Some(mut s) = stale_child.stderr.take() {
        let _ = s.read_to_string(&mut err_buf);
    }
    let combined = format!("{out_buf}\n{err_buf}");
    assert!(
        combined.contains("witness continuity mismatch"),
        "expected stale-DB witness continuity mismatch diagnosis, got: {combined}"
    );
    assert_eq!(mock.physical(), 2);
}

fn corpus_alt_gid() -> u32 {
    let out = Command::new("id").arg("-G").output().unwrap();
    assert!(out.status.success());
    let my_gid = spent::os::egid();
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("test user must belong to at least one supplementary group")
}

fn approval_corpus_toml(
    relay_addr: SocketAddr,
    op_uid: u32,
    adm_limit: i64,
    sum_limit: i64,
    above_val: i64,
    ttl_secs: u64,
) -> String {
    format!(
        r#"[target]
origin = "https://api.example.com"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{relay_addr}"
operator_uid = {op_uid}

[allowance.admissions]
limit = {adm_limit}

[allowance.sum]
field = "amount"
unit_field = "currency"
unit_value = "usd"
limit = {sum_limit}

[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
idempotency_key_header = "Idempotency-Key"
body_required = ["amount", "currency"]
body_allowed = ["amount", "currency"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.pay.body_bounds]
amount = {{ min_int = 0, max_int = 10000 }}
currency = {{ enum = ["usd"] }}

[routes.pay.approval]
above = {{ field = "amount", value = {above_val} }}
ttl_secs = {ttl_secs}
"#
    )
}

fn make_two_uid_child_target(toml: &str) -> (PathBuf, PathBuf, PathBuf, Vec<PathBuf>) {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-cc4-{}", &id[..8]));
    let root = base.join("r");
    std::fs::create_dir_all(&root).unwrap();
    spent::os::lchown_gid(&root, corpus_alt_gid()).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o710)).unwrap();
    std::fs::write(root.join("target.toml"), toml).unwrap();
    std::fs::set_permissions(
        root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let home = account_home_for_uid(euid()).unwrap();
    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let anchor_dir = home.join(".spent-targets");
    let witness_path = anchor_dir.join(format!("{prefix}.witness"));
    let anchor_files = vec![
        anchor_dir.join(format!("{prefix}.lock")),
        witness_path.clone(),
    ];

    let bin = env!("CARGO_BIN_EXE_spent");
    let chk = Command::new(bin)
        .args(["--root", canon.path.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(
        chk.status.code(),
        Some(0),
        "two-UID check failed: {}",
        String::from_utf8_lossy(&chk.stdout)
    );
    let init = Command::new(bin)
        .args(["--root", canon.path.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert_eq!(
        init.status.code(),
        Some(0),
        "two-UID init failed: {}",
        String::from_utf8_lossy(&init.stdout)
    );
    std::fs::set_permissions(
        canon.path.join("effects.sqlite3"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    (base, canon.path, witness_path, anchor_files)
}

#[test]
fn group_25_approval_creation_crash_and_idempotent_retry() {
    let mock = CorpusUpstream::start();
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let toml = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 1000, 600);
    let (base, root, witness_path, anchor_files) = make_two_uid_child_target(&toml);
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let (aref, exp1) = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        let witness_before_create = std::fs::read(&witness_path).unwrap();
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g25-wk".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        assert_eq!(r.error_code(), Some("approval_pending"));
        let aref = r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let exp1 = r.data.as_ref().unwrap()["expires_at_unix"]
            .as_i64()
            .unwrap();
        drop(d);
        std::fs::write(&witness_path, witness_before_create).unwrap();
        (aref, exp1)
    };
    assert_eq!(mock.physical(), 0);

    guard.child = Some(spawn_child_daemon(&root));
    let (rc_list, v_list) = run_spent_cli_json(&root, &["list", "--pending-approvals"]);
    assert_eq!(rc_list, 0);
    assert_eq!(v_list["data"]["items"][0]["approval_ref"], aref);

    guard.kill_now();
    guard.child = Some(spawn_child_daemon(&root));
    let (rc_insp, v_insp) = run_spent_cli_json(&root, &["inspect", "--approval-ref", &aref]);
    assert_eq!(rc_insp, 0);
    assert_eq!(v_insp["data"]["state"], "pending");
    assert_eq!(v_insp["data"]["expires_at_unix"], exp1);

    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    {
        let d = TargetDaemon::open(canon, None).unwrap();
        let retry = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g25-wk".into()),
                params_json: r#"{"currency":"usd","amount":3000}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(retry.exit_code, 2);
        assert_eq!(retry.error_code(), Some("approval_pending"));
        assert_eq!(retry.data.as_ref().unwrap()["approval_ref"], aref);
        assert_eq!(retry.data.as_ref().unwrap()["expires_at_unix"], exp1);
    }
    assert_eq!(mock.physical(), 0);

    guard.child = Some(spawn_child_daemon(&root));
    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":"g25-ok"}"#.into(),
    });
    let (rc_app, v_app) =
        run_spent_cli_json(&root, &["approve", &aref, "--confirm", "--wait", "5"]);
    assert_eq!(rc_app, 0, "approve failed: {v_app}");
    assert_eq!(v_app["data"]["approval_ref"], aref);
    assert_eq!(mock.physical(), 1);
}

#[test]
fn group_26_approval_denial_witness_rollback_refusal() {
    let mock = CorpusUpstream::start();
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let toml = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 1000, 600);
    let (base, root, _witness_path, anchor_files) = make_two_uid_child_target(&toml);
    let backup_db = base.join("pre_deny.sqlite3");
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let aref = {
        let d = TargetDaemon::open(canon, None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g26-wk".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    std::fs::copy(root.join("effects.sqlite3"), &backup_db).unwrap();

    guard.child = Some(spawn_child_daemon(&root));
    let (rc_deny, v_deny) =
        run_spent_cli_json(&root, &["deny", &aref, "--reason", "blocked-by-ops"]);
    assert_eq!(rc_deny, 0, "deny failed: {v_deny}");
    assert_eq!(v_deny["data"]["state"], "denied");

    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let _ = std::fs::remove_file(root.join("effects.sqlite3-wal"));
    let _ = std::fs::remove_file(root.join("effects.sqlite3-shm"));
    std::fs::copy(&backup_db, root.join("effects.sqlite3")).unwrap();
    std::fs::set_permissions(
        root.join("effects.sqlite3"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_spent");
    let out = Command::new(bin)
        .env_remove("NOTIFY_SOCKET")
        .args(["--root", root.to_str().unwrap(), "run"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("witness continuity mismatch"),
        "expected denial rollback refusal, got: {combined}"
    );
    assert_eq!(mock.physical(), 0);
}

#[test]
fn group_27_approval_commit_crash_before_witness_and_double_crash() {
    let mock = CorpusUpstream::start();
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let toml = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 1000, 600);
    let (base, root, witness_path, anchor_files) = make_two_uid_child_target(&toml);
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let aref = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g27-wk".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let (tx_in, rx_in) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_in,
        release: rx_rel,
    });
    guard.child = Some(spawn_child_daemon(&root));
    let root_c = root.clone();
    let aref_c = aref.clone();
    let app_thread = thread::spawn(move || {
        run_spent_cli_json(&root_c, &["approve", &aref_c, "--confirm", "--wait", "5"])
    });
    rx_in
        .recv_timeout(Duration::from_secs(5))
        .expect("approved write did not reach mock upstream");
    guard.kill_now();
    let _ = tx_rel.send(None);
    let (rc_lost, _) = app_thread.join().unwrap();
    assert_eq!(rc_lost, 4);
    assert_eq!(mock.physical(), 1);

    guard.child = Some(spawn_child_daemon(&root));
    let (rc_twice, v_twice) =
        run_spent_cli_json(&root, &["approve", &aref, "--confirm", "--wait", "5"]);
    assert_eq!(rc_twice, 3);
    assert_eq!(v_twice["error"]["code"], "approval_consumed");
    let (rc_insp, v_insp) = run_spent_cli_json(&root, &["inspect", "--approval-ref", &aref]);
    assert_eq!(rc_insp, 0);
    assert_eq!(v_insp["data"]["state"], "consumed");
    assert_eq!(v_insp["data"]["attempt"]["state"], "outcome_unknown");
    assert_eq!(mock.physical(), 1);
    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let aref2 = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g27-wk2".into()),
                params_json: r#"{"amount":2000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let witness_before_consume = std::fs::read(&witness_path).unwrap();
    let (tx_in2, rx_in2) = mpsc::channel();
    let (tx_rel2, rx_rel2) = mpsc::channel();
    mock.push(CorpusAction::CommitAndHold {
        entered: tx_in2,
        release: rx_rel2,
    });
    guard.child = Some(spawn_child_daemon(&root));
    let root_c2 = root.clone();
    let aref2_c = aref2.clone();
    let app_t2 = thread::spawn(move || {
        run_spent_cli_json(&root_c2, &["approve", &aref2_c, "--confirm", "--wait", "5"])
    });
    rx_in2
        .recv_timeout(Duration::from_secs(5))
        .expect("second approved write did not reach upstream");
    guard.kill_now();
    let _ = tx_rel2.send(None);
    let _ = app_t2.join().unwrap();
    std::fs::write(&witness_path, witness_before_consume).unwrap();

    let locker = Connection::open(root.join("effects.sqlite3")).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    assert!(AuthorityStore::open_existing(&canon.path, None).is_err());
    locker.execute_batch("ROLLBACK;").unwrap();
    drop(locker);

    let (store, orphans) = AuthorityStore::open_existing(&canon.path, None).unwrap();
    assert_eq!(orphans, 1);
    drop(store);
    assert_eq!(mock.physical(), 2);
}

#[test]
fn group_28_last_allowance_concurrent_approvals_admissions_and_sum() {
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);

    for (adm_lim, sum_lim, expected_err) in [
        (1, 50000, "admission_limit_exceeded"),
        (10, 5000, "sum_limit_exceeded"),
    ] {
        let mock = CorpusUpstream::start();
        let toml = approval_corpus_toml(mock.addr, op_uid, adm_lim, sum_lim, 1000, 600);
        let (base, root, _w, anchor_files) = make_two_uid_child_target(&toml);
        let mut guard = ChildDaemonGuard {
            child: None,
            base,
            anchor_files,
        };
        let canon = canonicalize_root_and_check_sockets(&root).unwrap();

        let (ref_a, ref_b) = {
            let d = TargetDaemon::open(canon, None).unwrap();
            assert_eq!(
                d.handle_admin_request(op_uid, AdminRequest::Resume)
                    .exit_code,
                0
            );
            let ra = d.handle_agent_request(
                agent_uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: Some("g28-a".into()),
                    params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                    wait_secs: 5,
                },
            );
            let rb = d.handle_agent_request(
                agent_uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: Some("g28-b".into()),
                    params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                    wait_secs: 5,
                },
            );
            assert_eq!(ra.exit_code, 2);
            assert_eq!(rb.exit_code, 2);
            (
                ra.data.as_ref().unwrap()["approval_ref"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                rb.data.as_ref().unwrap()["approval_ref"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };

        guard.child = Some(spawn_child_daemon(&root));
        mock.push(CorpusAction::Respond {
            status: 201,
            headers: vec![],
            body: r#"{"id":"g28-win"}"#.into(),
        });
        let r1 = root.clone();
        let r2 = root.clone();
        let a1 = ref_a.clone();
        let a2 = ref_b.clone();
        let t1 = thread::spawn(move || {
            run_spent_cli_json(&r1, &["approve", &a1, "--confirm", "--wait", "5"])
        });
        let t2 = thread::spawn(move || {
            run_spent_cli_json(&r2, &["approve", &a2, "--confirm", "--wait", "5"])
        });
        let res1 = t1.join().unwrap();
        let res2 = t2.join().unwrap();
        let results = [res1, res2];
        let winners: Vec<_> = results.iter().filter(|(rc, _)| *rc == 0).collect();
        let losers: Vec<_> = results.iter().filter(|(rc, _)| *rc == 3).collect();
        assert_eq!(winners.len(), 1, "expected 1 winner: {results:?}");
        assert_eq!(losers.len(), 1, "expected 1 loser: {results:?}");
        assert_eq!(losers[0].1["error"]["code"], expected_err);
        assert!(losers[0].1.get("retry_after").is_none());
        assert_eq!(mock.physical(), 1);

        let (rc_list, v_list) = run_spent_cli_json(&root, &["list", "--pending-approvals"]);
        assert_eq!(rc_list, 0);
        assert_eq!(
            v_list["data"]["items"].as_array().unwrap().len(),
            1,
            "losing approval row must remain intact pending"
        );
    }
}

#[test]
fn group_29_policy_operator_and_credential_drift_between_review_and_approve() {
    let mock = CorpusUpstream::start();
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let toml1 = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 1000, 600);
    let (base, root, _w, anchor_files) = make_two_uid_child_target(&toml1);
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let aref_policy = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g29-pol".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let toml_drift = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 1500, 600);
    std::fs::write(root.join("target.toml"), &toml_drift).unwrap();
    guard.child = Some(spawn_child_daemon(&root));
    let (rc_p, v_p) = run_spent_cli_json(&root, &["approve", &aref_policy, "--confirm"]);
    assert_eq!(rc_p, 3);
    assert_eq!(v_p["error"]["code"], "approval_invalidated");
    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let aref_op = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g29-op".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let toml_op_drift =
        approval_corpus_toml(mock.addr, op_uid.wrapping_add(1), 10, 50000, 1500, 600);
    std::fs::write(root.join("target.toml"), &toml_op_drift).unwrap();
    guard.child = Some(spawn_child_daemon(&root));
    let (rc_op_i, v_op_i) = run_spent_cli_json(&root, &["inspect", "--approval-ref", &aref_op]);
    assert_eq!(rc_op_i, 0);
    assert_eq!(v_op_i["data"]["state"], "invalidated");
    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let aref_cred = {
        std::fs::write(root.join("target.toml"), &toml1).unwrap();
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g29-cred".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    {
        let (mut store, _) = AuthorityStore::open_existing(&canon.path, None).unwrap();
        let auth = store.load_authority().unwrap();
        assert!(
            store
                .activate_rotated_credential(
                    &auth.authority_uuid,
                    &auth.target_origin,
                    auth.principal_id.as_deref().unwrap(),
                    auth.binding_fp.as_deref().unwrap(),
                    &auth.credential_fp,
                    &"f".repeat(64),
                )
                .unwrap()
        );
    }
    guard.child = Some(spawn_child_daemon(&root));
    let (rc_paused, v_paused) = run_spent_cli_json(&root, &["approve", &aref_cred, "--confirm"]);
    assert_eq!(rc_paused, 2);
    assert_eq!(v_paused["error"]["code"], "paused");
    let (rc_h, v_h) = run_spent_cli_json(&root, &["health"]);
    assert_eq!(rc_h, 0);
    assert_eq!(v_h["data"]["pause_reason"], "credential_drift_detected");
    assert_eq!(mock.physical(), 0);
}

#[test]
fn group_30_aborted_local_retry_with_approval_and_idempotency_parity() {
    let mock = CorpusUpstream::start();
    let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let toml_dead = approval_corpus_toml(dead_addr, op_uid, 10, 50000, 1000, 600);
    let (base, root, _w, anchor_files) = make_two_uid_child_target(&toml_dead);
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let toml_live = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 1000, 600);
    std::fs::write(root.join("target.toml"), &toml_live).unwrap();
    let aref1 = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g30-wk".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    std::fs::write(root.join("target.toml"), &toml_live).unwrap();
    let idem1 = {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let raw_frozen: String = db
            .query_row(
                "SELECT frozen_request_json FROM approvals WHERE approval_ref = ?1",
                rusqlite::params![aref1],
                |r| r.get(0),
            )
            .unwrap();
        let fv: Value = serde_json::from_str(&raw_frozen).unwrap();
        fv["projection"]["idempotency_key"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    guard.child = Some(spawn_child_daemon(&root));
    let (rc_pause, _) = run_spent_cli_json(&root, &["pause", "--reason", "hold"]);
    assert_eq!(rc_pause, 0);
    let (rc_res, _) = run_spent_cli_json(&root, &["resume"]);
    assert_eq!(rc_res, 0);
    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    std::fs::write(root.join("target.toml"), &toml_live).unwrap();
    let dead_mock = CorpusUpstream::start();
    let dead_port_addr = dead_mock.addr;
    drop(dead_mock);
    let toml_no_id_dead = approval_corpus_toml(dead_port_addr, op_uid, 10, 50000, 1000, 600)
        .replace(
            "identity_path = \"/user\"\nidentity_pointer = \"/id\"\n",
            "",
        );
    let toml_no_id_live = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 1000, 600).replace(
        "identity_path = \"/user\"\nidentity_pointer = \"/id\"\n",
        "",
    );
    let _ = idem1;
    drop(guard);

    let (base2, root2, _w2, anchor_files2) = make_two_uid_child_target(&toml_no_id_dead);
    let mut guard2 = ChildDaemonGuard {
        child: None,
        base: base2,
        anchor_files: anchor_files2,
    };
    let canon2 = canonicalize_root_and_check_sockets(&root2).unwrap();
    let aref_ab = {
        let d = TargetDaemon::open(canon2.clone(), None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g30-abort-wk".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    guard2.child = Some(spawn_child_daemon(&root2));
    let (rc_ab, v_ab) =
        run_spent_cli_json(&root2, &["approve", &aref_ab, "--confirm", "--wait", "5"]);
    assert_eq!(rc_ab, 2, "expected aborted_local: {v_ab}");
    assert_eq!(v_ab["error"]["code"], "aborted_local");
    let att1 = v_ab["data"]["attempt_ref"].as_str().unwrap().to_owned();
    send_signal_to_child(guard2.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard2.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard2.child = None;

    let first_idem: String = Connection::open(root2.join("effects.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT idempotency_key FROM attempts WHERE attempt_ref = ?1",
            rusqlite::params![att1],
            |r| r.get(0),
        )
        .unwrap();

    std::fs::write(root2.join("target.toml"), &toml_no_id_live).unwrap();
    let aref_retry = {
        let d = TargetDaemon::open(canon2, None).unwrap();
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g30-abort-wk".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2);
        assert_eq!(r.error_code(), Some("approval_pending"));
        r.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    guard2.child = Some(spawn_child_daemon(&root2));
    let (rc_ir, v_ir) = run_spent_cli_json(&root2, &["inspect", "--approval-ref", &aref_retry]);
    assert_eq!(rc_ir, 0);
    assert_eq!(v_ir["data"]["prior_attempt_ref"], att1);
    assert_eq!(v_ir["data"]["request"]["idempotency_key"], first_idem);

    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":"g30-ok"}"#.into(),
    });
    let (rc_ok, v_ok) = run_spent_cli_json(
        &root2,
        &["approve", &aref_retry, "--confirm", "--wait", "5"],
    );
    assert_eq!(rc_ok, 0, "retry approve failed: {v_ok}");
    assert_eq!(mock.physical(), 1);
    assert_eq!(
        mock.recorded.lock().unwrap()[0].idem_key.as_deref(),
        Some(first_idem.as_str())
    );
}

#[test]
fn group_31_allowance_limit_bump_restart_preserves_usage_and_approvals() {
    let mock = CorpusUpstream::start();
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let toml_hi = approval_corpus_toml(mock.addr, op_uid, 2, 6000, 2500, 600);
    let (base, root, _w, anchor_files) = make_two_uid_child_target(&toml_hi);
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let aref = {
        let d = TargetDaemon::open(canon, None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        mock.push(CorpusAction::Respond {
            status: 201,
            headers: vec![],
            body: r#"{"id":"g31-1"}"#.into(),
        });
        let r1 = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g31-ungated".into()),
                params_json: r#"{"amount":2000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r1.exit_code, 0);
        let r2 = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g31-gated".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r2.exit_code, 2);
        r2.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let cseq_before: i64 = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT continuity_seq FROM authority WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    let toml_low = approval_corpus_toml(mock.addr, op_uid, 2, 4000, 2500, 600);
    std::fs::write(root.join("target.toml"), &toml_low).unwrap();
    guard.child = Some(spawn_child_daemon(&root));
    let cseq_after_low: i64 = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT continuity_seq FROM authority WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cseq_before, cseq_after_low);

    let (rc_low, v_low) = run_spent_cli_json(&root, &["approve", &aref, "--confirm"]);
    assert_eq!(rc_low, 3);
    assert_eq!(v_low["error"]["code"], "sum_limit_exceeded");
    assert!(v_low.get("retry_after").is_none());
    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    std::fs::write(root.join("target.toml"), &toml_hi).unwrap();
    guard.child = Some(spawn_child_daemon(&root));
    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":"g31-2"}"#.into(),
    });
    let (rc_ok, v_ok) = run_spent_cli_json(&root, &["approve", &aref, "--confirm", "--wait", "5"]);
    assert_eq!(rc_ok, 0, "approve after limit bump failed: {v_ok}");
    let (rc_h, v_h) = run_spent_cli_json(&root, &["health"]);
    assert_eq!(rc_h, 0);
    assert_eq!(v_h["data"]["allowance"]["admissions"]["used"], 2);
    assert_eq!(v_h["data"]["allowance"]["sum"]["used"], 5000);
    assert_eq!(mock.physical(), 2);
}

#[test]
fn group_32_operator_gated_replacement_and_clock_rollback_invalidation() {
    let mock = CorpusUpstream::start();
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let toml = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 2500, 600);
    let (base, root, _w, anchor_files) = make_two_uid_child_target(&toml);
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let (unk_att, live_ref, exp_ref) = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );
        mock.push(CorpusAction::Respond {
            status: 500,
            headers: vec![],
            body: r#"{"error":"boom"}"#.into(),
        });
        let r_unk = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g32-rep".into()),
                params_json: r#"{"amount":500,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r_unk.exit_code, 4);
        let unk_att = r_unk.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let r_live = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g32-live".into()),
                params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r_live.exit_code, 2);
        let live_ref = r_live.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let r_exp = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g32-exp".into()),
                params_json: r#"{"amount":3100,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r_exp.exit_code, 2);
        let exp_ref = r_exp.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let (rc_nonexec, _) = {
            let resp = d.handle_admin_request(
                op_uid,
                AdminRequest::ResolveNotExecuted {
                    attempt_ref: unk_att.clone(),
                    reason: "verified-500".into(),
                    close: false,
                    confirm: true,
                },
            );
            (resp.exit_code, resp)
        };
        assert_eq!(rc_nonexec, 0);

        let non_op = d.handle_admin_request(
            op_uid.wrapping_add(50),
            AdminRequest::ResolveReplace {
                attempt_ref: unk_att.clone(),
                params_json: r#"{"amount":500,"currency":"usd"}"#.into(),
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(non_op.exit_code, 3);
        assert_eq!(non_op.error_code(), Some("replacement_requires_operator"));
        (unk_att, live_ref, exp_ref)
    };

    guard.child = Some(spawn_child_daemon(&root));
    mock.push(CorpusAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":"g32-rep-ok"}"#.into(),
    });
    let (rc_rep, v_rep) = run_spent_cli_json(
        &root,
        &[
            "resolve",
            &unk_att,
            "--replace",
            "--json",
            r#"{"amount":500,"currency":"usd"}"#,
            "--confirm",
            "--wait",
            "5",
        ],
    );
    assert_eq!(rc_rep, 0, "operator replacement failed: {v_rep}");
    assert_eq!(v_rep["data"]["revision"], 1);
    let rep_att = v_rep["data"]["attempt_ref"].as_str().unwrap().to_owned();
    let (rep_app_ref, rep_by): (Option<String>, Option<u32>) =
        Connection::open(root.join("effects.sqlite3"))
            .unwrap()
            .query_row(
                "SELECT approval_ref, approved_by_uid FROM attempts WHERE attempt_ref = ?1",
                rusqlite::params![rep_att],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert!(rep_app_ref.is_none());
    assert_eq!(rep_by, Some(op_uid));

    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let toml_short = approval_corpus_toml(mock.addr, op_uid, 10, 50000, 2500, 1);
    std::fs::write(root.join("target.toml"), &toml_short).unwrap();
    let short_ref = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        let r_s = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("g32-short-exp".into()),
                params_json: r#"{"amount":3200,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r_s.exit_code, 2);
        r_s.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    thread::sleep(Duration::from_millis(1200));

    {
        let mut store = AuthorityStore::open_existing(&canon.path, None).unwrap().0;
        store
            .latch_clock_discontinuity("simulated_clock_rollback")
            .unwrap();
    }

    guard.child = Some(spawn_child_daemon(&root));
    let (rc_clk, v_clk) = run_spent_cli_json(&root, &["approve", &short_ref, "--confirm"]);
    assert_eq!(rc_clk, 3);
    assert_eq!(v_clk["error"]["code"], "clock_discontinuity");

    let (rc_res, v_res) = run_spent_cli_json(&root, &["resume"]);
    assert_eq!(rc_res, 0, "resume clock reset failed: {v_res}");

    for aref in [live_ref, exp_ref, short_ref] {
        let (rc_i, v_i) = run_spent_cli_json(&root, &["inspect", "--approval-ref", &aref]);
        assert_eq!(rc_i, 0);
        assert_eq!(
            v_i["data"]["state"], "invalidated",
            "approval {aref} must be invalidated on resume clock reset, got: {v_i}"
        );
        let (rc_a, v_a) = run_spent_cli_json(&root, &["approve", &aref, "--confirm"]);
        assert_eq!(rc_a, 3);
        assert_eq!(v_a["error"]["code"], "approval_invalidated");
    }
    assert_eq!(mock.physical(), 2);
}

#[test]
fn group_33_phase2_refusal_tombstones_140_denials_closeout_and_needs_action_queue() {
    let mock = CorpusUpstream::start();
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let cfg = format!(
        "[target]\norigin = \"https://api.example.com\"\nloopback_relay = \"http://{}\"\noperator_uid = {op_uid}\n[target.limits]\nmax_revisions_per_work = 2\nmax_work_keys = 160\n[allowance.admissions]\nlimit = 50\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = 50000\n[routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\"]\nsuccess_statuses = [201]\nresponse = \"json\"\nreceipt_pointer = \"/id\"\n[routes.pay.body_bounds]\namount = {{ min_int = 1, max_int = 10000 }}\ncurrency = {{ enum = [\"usd\"] }}\n[routes.pay.approval]\nabove = {{ field = \"amount\", value = 500 }}\nttl_secs = 600\n",
        mock.addr
    );
    let (base, root, _w, anchor_files) = make_two_uid_child_target(&cfg);
    let mut guard = ChildDaemonGuard {
        child: None,
        base,
        anchor_files,
    };
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let (att0, att1) = {
        let d = TargetDaemon::open(canon.clone(), None).unwrap();
        assert_eq!(
            d.handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );

        mock.push(CorpusAction::Respond {
            status: 500,
            headers: vec![],
            body: r#"{"error":"boom0"}"#.into(),
        });
        let r0 = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("p2-3-wk".into()),
                params_json: r#"{"amount":200,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r0.exit_code, 4);
        let att0 = r0.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let ne0 = d.handle_admin_request(
            op_uid,
            AdminRequest::ResolveNotExecuted {
                attempt_ref: att0.clone(),
                reason: "p2-0-absent".into(),
                close: false,
                confirm: true,
            },
        );
        assert_eq!(ne0.exit_code, 0);

        let h0 = d.handle_admin_request(op_uid, AdminRequest::Health);
        assert_eq!(h0.data.as_ref().unwrap()["health"], "needs_operator");
        assert_eq!(
            h0.data.as_ref().unwrap()["actions"]["replacement_required"],
            1
        );
        let lu = d.handle_admin_request(
            op_uid,
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(50),
                cursor: None,
                scope: spent::ipc::AdminListScope::UnresolvedWorks,
            },
        );
        assert_eq!(
            lu.data.as_ref().unwrap()["items"].as_array().unwrap().len(),
            0
        );
        let lna = d.handle_admin_request(
            op_uid,
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(50),
                cursor: None,
                scope: spent::ipc::AdminListScope::NeedsAction,
            },
        );
        assert_eq!(
            lna.data.as_ref().unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            lna.data.as_ref().unwrap()["items"][0]["work_key"],
            "p2-3-wk"
        );

        mock.push(CorpusAction::Respond {
            status: 500,
            headers: vec![],
            body: r#"{"error":"boom1"}"#.into(),
        });
        let rep1 = d.handle_admin_request(
            op_uid,
            AdminRequest::ResolveReplace {
                attempt_ref: att0.clone(),
                params_json: r#"{"amount":300,"currency":"usd"}"#.into(),
                confirm: true,
                wait_secs: 5,
            },
        );
        assert_eq!(rep1.exit_code, 4);
        let att1 = rep1.data.as_ref().unwrap()["attempt_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let ne1 = d.handle_admin_request(
            op_uid,
            AdminRequest::ResolveNotExecuted {
                attempt_ref: att1.clone(),
                reason: "p2-3-absent-rev1".into(),
                close: false,
                confirm: true,
            },
        );
        assert_eq!(ne1.exit_code, 0);

        let h_blk = d.handle_admin_request(op_uid, AdminRequest::Health);
        assert_eq!(
            h_blk.data.as_ref().unwrap()["allowance"]["sum"]["used"],
            500
        );
        assert_eq!(h_blk.data.as_ref().unwrap()["actions"]["blocked_works"], 1);
        let insp_blk = d.handle_admin_request(
            op_uid,
            AdminRequest::InspectWork {
                work_key: "p2-3-wk".into(),
                cursor: None,
            },
        );
        assert_eq!(
            insp_blk.data.as_ref().unwrap()["work"]["disposition"],
            "blocked_capacity"
        );

        for i in 0..140usize {
            let p = d.handle_agent_request(
                agent_uid,
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: Some(format!("p2-2d-den-{i}")),
                    params_json: r#"{"amount":900,"currency":"usd"}"#.into(),
                    wait_secs: 5,
                },
            );
            assert_eq!(p.exit_code, 2, "denial {i} enqueue failed: {p:?}");
            let aref = p.data.as_ref().unwrap()["approval_ref"]
                .as_str()
                .unwrap()
                .to_owned();
            let dn = d.handle_admin_request(
                op_uid,
                AdminRequest::Deny {
                    approval_ref: aref,
                    reason: format!("deny-{i}"),
                },
            );
            assert_eq!(dn.exit_code, 0, "denial {i} failed: {dn:?}");
        }
        let h_after_140 = d.handle_admin_request(op_uid, AdminRequest::Health);
        assert_eq!(
            h_after_140.data.as_ref().unwrap()["approvals"]["retained"]["count"],
            0
        );
        assert_eq!(
            h_after_140.data.as_ref().unwrap()["capacity"]["work_keys"],
            141
        );
        (att0, att1)
    };
    let _ = att0;

    guard.child = Some(spawn_child_daemon(&root));
    let (rc_close, v_close) = run_spent_cli_json(
        &root,
        &[
            "resolve",
            &att1,
            "--close",
            "--reason",
            "p2-3-close-blocked-capacity",
            "--confirm",
        ],
    );
    assert_eq!(rc_close, 0, "standalone --close failed: {v_close}");
    assert_eq!(v_close["contract_version"], 1);
    assert_eq!(v_close["data"]["disposition"], "not_executed_closed");

    let (rc_h, v_h) = run_spent_cli_json(&root, &["health"]);
    assert_eq!(rc_h, 0);
    assert_eq!(v_h["contract_version"], 1);
    assert_eq!(v_h["data"]["health"], "ok");
    assert_eq!(v_h["data"]["actions"]["blocked_works"], 0);

    let (rc_na, v_na) = run_spent_cli_json(&root, &["list", "--admin", "--needs-action"]);
    assert_eq!(rc_na, 0);
    assert_eq!(v_na["data"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(v_na["data"]["has_more"], false);

    send_signal_to_child(guard.child.as_mut().unwrap(), "-TERM");
    assert_eq!(
        wait_child_exit(guard.child.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    guard.child = None;

    let d_reopen = TargetDaemon::open(canon, None).unwrap();
    let hits_before = mock.physical();
    let den0_resubmit = d_reopen.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("p2-2d-den-0".into()),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(den0_resubmit.exit_code, 3);
    assert_eq!(den0_resubmit.error_code(), Some("approval_denied"));
    assert_eq!(den0_resubmit.next, spent::ipc::NextAction::Done);
    assert_eq!(mock.physical(), hits_before);

    let closed_conflict = d_reopen.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("p2-3-wk".into()),
            params_json: r#"{"amount":200,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(closed_conflict.exit_code, 3);
    assert_eq!(closed_conflict.error_code(), Some("work_binding_conflict"));

    let closed_replay = d_reopen.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("p2-3-wk".into()),
            params_json: r#"{"amount":300,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(closed_replay.exit_code, 3);
    assert_eq!(closed_replay.error_code(), Some("work_closed"));
    assert_eq!(closed_replay.next, spent::ipc::NextAction::Done);
    assert_eq!(mock.physical(), hits_before);
}
