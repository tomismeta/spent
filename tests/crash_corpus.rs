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
        r#"schema = 1

[target]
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
acceptance_id_pointer = "/id"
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
    let store =
        AuthorityStore::init(&canon.path, "https://api.github.com", "none", Some(&anchor)).unwrap();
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
    partial.write_all(b"SPQ2\x00\x00\x00\x40{").unwrap();
    partial.flush().unwrap();
    thread::sleep(Duration::from_millis(30));
    guard.kill_now();
    drop(partial);
    assert_eq!(mock.physical(), 0);
    assert_eq!(mock.committed(), 0);
    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let seq: i64 = db
            .query_row("SELECT dispatch_seq FROM authority WHERE id = 1", [], |r| {
                r.get(0)
            })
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
    let before_w: Value = serde_json::from_slice(&std::fs::read(&witness_path).unwrap()).unwrap();
    assert_eq!(before_w["dispatch_seq"], 0);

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
    assert_eq!(failed_submit.status, "authority_error");
    assert_eq!(mock.physical(), 0);
    assert_eq!(mock.committed(), 0);

    // Live inspect and list must expose unknown / operator_required (never phantom in_flight) before restart.
    let live_insp = d1.handle_agent_request(
        euid(),
        AgentRequest::Inspect {
            work_key: "g2-wk".into(),
        },
    );
    assert_eq!(live_insp.exit_code, 0);
    assert_eq!(
        live_insp.data.as_ref().unwrap()["work"]["disposition"],
        "unknown"
    );
    assert_eq!(live_insp.next, spent::ipc::NextAction::OperatorRequired);
    let live_list = d1.handle_agent_request(
        euid(),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(10),
            unresolved: false,
        },
    );
    assert_eq!(live_list.exit_code, 0);
    assert_eq!(
        live_list.data.as_ref().unwrap()["works"][0]["disposition"],
        "unknown"
    );
    let live_unres = d1.handle_agent_request(
        euid(),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(10),
            unresolved: true,
        },
    );
    assert_eq!(live_unres.exit_code, 0);
    assert_eq!(
        live_unres.data.as_ref().unwrap()["works"][0]["disposition"],
        "unknown"
    );
    drop(d1);

    let (att_ref, db_seq, att_state): (String, i64, String) = {
        let db_chk = Connection::open(root.join("effects.sqlite3")).unwrap();
        let seq: i64 = db_chk
            .query_row("SELECT dispatch_seq FROM authority WHERE id = 1", [], |r| {
                r.get(0)
            })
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
    let still_zero: Value = serde_json::from_slice(&std::fs::read(&witness_path).unwrap()).unwrap();
    assert_eq!(still_zero["dispatch_seq"], 0);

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

    // Second crash window: witness repairs to seq 1, then orphan scan fails on SQLite write.
    {
        let saboteur = Connection::open(root.join("effects.sqlite3")).unwrap();
        saboteur
            .execute_batch(
                "CREATE TRIGGER fail_orphan_scan BEFORE INSERT ON evidence
                 BEGIN SELECT RAISE(ABORT, 'injected_orphan_crash'); END;",
            )
            .unwrap();
    }
    assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());
    let repaired_w: Value = serde_json::from_slice(&std::fs::read(&witness_path).unwrap()).unwrap();
    assert_eq!(repaired_w["dispatch_seq"], 1);
    {
        let fixer = Connection::open(root.join("effects.sqlite3")).unwrap();
        fixer
            .execute_batch("DROP TRIGGER fail_orphan_scan;")
            .unwrap();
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
    assert_eq!(replay.directive.as_deref(), Some(UNCERTAIN_DIRECTIVE));
    assert_eq!(mock.physical(), 0);
    assert_eq!(mock.committed(), 0);
    drop(d2);

    // Witness lag without a matching admitted attempt must still fail closed.
    let db3 = Connection::open(root.join("effects.sqlite3")).unwrap();
    db3.execute("UPDATE authority SET dispatch_seq = 2 WHERE id = 1", [])
        .unwrap();
    drop(db3);
    let lag_err = AuthorityStore::open_existing(&root, Some(&anchor))
        .err()
        .expect("witness lag without matching admitted attempt must fail closed");
    assert!(lag_err.contains("without matching crash-window orphan"));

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
    assert_eq!(replay.directive.as_deref(), Some(UNCERTAIN_DIRECTIVE));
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
    assert_eq!(r1.directive.as_deref(), Some(UNCERTAIN_DIRECTIVE));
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
    assert_eq!(r2.directive.as_deref(), Some(UNCERTAIN_DIRECTIVE));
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
    assert_eq!(replay.directive.as_deref(), Some(UNCERTAIN_DIRECTIVE));
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);
    println!(
        "group_05: restarted daemon returned exit={} status={} (physical={}, committed={}; zero duplicate write sent)",
        replay.exit_code,
        replay.status,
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
            &AgentRequest::Inspect {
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
                == Some("dispatched_unverified")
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
    assert_eq!(replay.replayed, Some(true));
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
    assert_eq!(conflict.status, "work_binding_conflict");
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
        AgentRequest::Inspect {
            work_key: "g8-wk".into(),
        },
    );
    let att_ref = insp.data.unwrap()["work"]["attempts"][0]["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let r_acc = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveAccepted {
            attempt_ref: att_ref.clone(),
            reason: "racing".into(),
            acceptance_id: None,
            confirm: true,
        },
    );
    assert_eq!(r_acc.exit_code, 3);
    assert_eq!(r_acc.status, "live_sender_active");

    let r_nonexec = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_ref.clone(),
            reason: "racing".into(),
            confirm: true,
        },
    );
    assert_eq!(r_nonexec.exit_code, 3);
    assert_eq!(r_nonexec.status, "live_sender_active");

    let r_lookup = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(r_lookup.exit_code, 3);
    assert_eq!(r_lookup.status, "live_sender_active");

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
    assert_eq!(r_retry.status, "live_sender_active");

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
    assert_eq!(r1.directive.as_deref(), Some(UNCERTAIN_DIRECTIVE));
    assert_eq!(mock.physical(), 1);
    assert_eq!(mock.committed(), 1);

    let health = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(health.status, "needs_operator");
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
    assert_eq!(blocked.status, "storage_fault");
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
    assert_eq!(replay.directive.as_deref(), Some(UNCERTAIN_DIRECTIVE));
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

    let mut bad_uuid: Value = serde_json::from_slice(&orig_witness).unwrap();
    bad_uuid["authority_uuid"] = Value::String("00000000-0000-4000-8000-000000000000".into());
    std::fs::write(&witness_path, serde_json::to_vec(&bad_uuid).unwrap()).unwrap();
    assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());

    let mut ahead: Value = serde_json::from_slice(&orig_witness).unwrap();
    ahead["dispatch_seq"] = Value::Number(99.into());
    std::fs::write(&witness_path, serde_json::to_vec(&ahead).unwrap()).unwrap();
    assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());

    std::fs::write(&witness_path, &orig_witness).unwrap();
    std::fs::set_permissions(&witness_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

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

    std::fs::write(&witness_path, &orig_witness).unwrap();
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
    assert_eq!(r1.status, "dispatched_unverified");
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
    assert_eq!(r2.replayed, Some(true));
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
    assert_eq!(replay.replayed, Some(true));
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
        assert_eq!(rep.replayed, Some(true));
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
        assert_eq!(r.status, "in_flight");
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
        assert_eq!(rep.replayed, Some(true));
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
        assert_eq!(resp.status, "shutting_down");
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
    assert_eq!(lk_resp.status, "accepted");

    let st = wait_child_exit(child, Duration::from_secs(5));
    assert_eq!(st.code(), Some(0));
    guard.child = None;
    assert_eq!(mock.physical_lookups.load(Ordering::Acquire), 1);

    guard.child = Some(spawn_child_daemon(&root));
    let insp = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::Inspect {
            work_key: "g20-wk".into(),
        },
        256 * 1024,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(insp.data.unwrap()["work"]["disposition"], "accepted");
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
            assert_eq!(r.status, "unknown");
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
        assert_eq!(h.status, "needs_operator");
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
            assert_eq!(r.status, "unknown");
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
                "SELECT COUNT(*) FROM attempts WHERE state = 'dispatched_unverified'",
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
            assert_eq!(r.replayed, Some(true));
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
            assert_eq!(r.status, "unknown");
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
    let killed_status = v_killed["status"].as_str().unwrap_or("unknown").to_owned();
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
    assert_eq!(v_restart["status"], "unknown");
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
            v_restart["status"].as_str().unwrap()
        ),
    ));

    let (rc_unres, v_unres) = run_spent_cli_json(&root, &["list", "--unresolved"]);
    assert_eq!(rc_unres, 0);
    assert_eq!(v_unres["data"]["works"].as_array().unwrap().len(), 1);
    assert_eq!(v_unres["data"]["works"][0]["work_key"], "demo-order-42");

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
    assert_eq!(v_conf["status"], "work_binding_conflict");
    let j3 = read_provider_journal(&journal_path);
    assert_eq!(j3.physical_writes, 1);
    assert_eq!(journal_dups(&j3), 0);
    rows.push((
        "payload_conflict_refused",
        j3.physical_writes,
        j3.entries.len(),
        journal_dups(&j3),
        format!("{} (exit {rc_conf})", v_conf["status"].as_str().unwrap()),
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
        format!("{} (exit {rc_lk1})", v_lk1["status"].as_str().unwrap()),
    ));

    *lookup_mode.lock().unwrap() = LookupBehavior::FromJournal;
    let (rc_lk2, v_lk2) = run_spent_cli_json(&root, &["resolve", &att_ref, "--lookup"]);
    assert_eq!(rc_lk2, 0);
    assert_eq!(v_lk2["status"], "accepted");
    assert_eq!(v_lk2["data"]["attempt"]["acceptance_id"], "eff-0001");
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
        format!("{} (exit {rc_lk2})", v_lk2["status"].as_str().unwrap()),
    ));

    let (rc_unres2, v_unres2) = run_spent_cli_json(&root, &["list", "--unresolved"]);
    assert_eq!(rc_unres2, 0);
    assert!(v_unres2["data"]["works"].as_array().unwrap().is_empty());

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
    assert_eq!(v_replay["replayed"], true);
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
    assert_eq!(v_distinct["status"], "dispatched_unverified");
    assert_ne!(v_distinct["replayed"], true);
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
            v_distinct["status"].as_str().unwrap()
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
    assert_eq!(v_inflight["status"], "in_flight");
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
        if rc == 0 && v["data"]["work"]["disposition"] == "dispatched_unverified" {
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
    assert_eq!(v_replay["replayed"], true);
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
    assert_eq!(v_second["status"], "dispatched_unverified");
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
        combined.contains("witness dispatch_seq (2) is ahead of database dispatch_seq (1); stale database restore detected"),
        "expected exact stale-DB witness diagnosis, got: {combined}"
    );
    assert_eq!(mock.physical(), 2);
}
