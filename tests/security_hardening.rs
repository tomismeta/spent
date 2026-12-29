use rusqlite::Connection;
use serde_json::Value;
use spent::daemon::{CustodyMode, TargetDaemon, inspect_custody_mode};
use spent::ipc::{
    AdminRequest, AdmissionCode, AgentRequest, IpcCallKind, IpcResponse, MAX_IPC_REPLY_BYTES,
    REQUEST_MAGIC, ServerPreface, encode_server_preface, read_frame, read_preface,
    send_ipc_request,
};
use spent::json_strict::sha256_hex;
use spent::os::{
    account_home_for_uid, canonicalize_root_and_check_sockets, euid, now_unix_secs, random_uuid_v4,
};
use spent::storage::AuthorityStore;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

enum SecAction {
    DropWithoutResponse,
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    CommitAndDrop {
        acceptance_id: String,
        receipt_id: u64,
    },
    CommitAndRespond {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
        acceptance_id: String,
        receipt_id: u64,
    },
    BlindLookup,
    BlindHoldLookup {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    },
    HoldAndRespond {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
        status: u16,
        body: String,
    },
}

struct SecUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    read_hits: Arc<AtomicUsize>,
    lookup_hits: Arc<AtomicUsize>,
    committed_by_corr: Arc<Mutex<HashMap<String, (String, u64)>>>,
    actions: Arc<Mutex<VecDeque<SecAction>>>,
    identity_body: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

fn read_req(sock: &mut TcpStream) -> Option<(String, Option<String>)> {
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
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let cl: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let corr = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("x-spent-attempt-ref")
            .then(|| v.trim().to_owned())
    });
    while raw.len() < header_end + cl {
        match sock.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some((head.lines().next().unwrap_or("").to_owned(), corr))
}

impl SecUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let read_hits = Arc::new(AtomicUsize::new(0));
        let lookup_hits = Arc::new(AtomicUsize::new(0));
        let committed_by_corr: Arc<Mutex<HashMap<String, (String, u64)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let actions: Arc<Mutex<VecDeque<SecAction>>> = Arc::new(Mutex::new(VecDeque::new()));
        let identity_body = Arc::new(Mutex::new(r#"{"id":42}"#.to_owned()));
        let stop = Arc::new(AtomicBool::new(false));

        let h = Arc::clone(&hits);
        let rh = Arc::clone(&read_hits);
        let lh = Arc::clone(&lookup_hits);
        let cbc = Arc::clone(&committed_by_corr);
        let acts = Arc::clone(&actions);
        let ib = Arc::clone(&identity_body);
        let st = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                        let Some((first, corr)) = read_req(&mut sock) else {
                            continue;
                        };
                        if first.starts_with("GET /user ") {
                            let body = ib.lock().unwrap().clone();
                            let raw = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(raw.as_bytes());
                            continue;
                        }
                        if first.starts_with("GET /lookup/") {
                            lh.fetch_add(1, Ordering::AcqRel);
                        } else if first.starts_with("GET ") {
                            rh.fetch_add(1, Ordering::AcqRel);
                        } else {
                            h.fetch_add(1, Ordering::AcqRel);
                        }
                        let act = acts
                            .lock()
                            .unwrap()
                            .pop_front()
                            .unwrap_or(SecAction::Respond {
                                status: 201,
                                headers: vec![],
                                body: r#"{"id":1}"#.into(),
                            });
                        let respond_blind = |sock: &mut TcpStream, first_line: &str| {
                            let token = first_line
                                .strip_prefix("GET /lookup/")
                                .and_then(|rest| rest.split_whitespace().next())
                                .unwrap_or("");
                            let found = cbc.lock().unwrap().get(token).cloned();
                            if let Some((acc_id, rec_id)) = found {
                                let body = format!(
                                    r#"{{"attempt_ref":"{token}","id":"{acc_id}","receipt":{rec_id}}}"#
                                );
                                let raw = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(raw.as_bytes());
                            } else {
                                let body = r#"{"error":"not_found"}"#;
                                let raw = format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(raw.as_bytes());
                            }
                        };
                        match act {
                            SecAction::DropWithoutResponse => {
                                drop(sock);
                            }
                            SecAction::Respond {
                                status,
                                headers,
                                body,
                            } => {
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
                            SecAction::CommitAndDrop {
                                acceptance_id,
                                receipt_id,
                            } => {
                                if let Some(tok) = corr {
                                    cbc.lock().unwrap().insert(tok, (acceptance_id, receipt_id));
                                }
                                drop(sock);
                            }
                            SecAction::CommitAndRespond {
                                status,
                                headers,
                                body,
                                acceptance_id,
                                receipt_id,
                            } => {
                                if let Some(tok) = corr {
                                    cbc.lock().unwrap().insert(tok, (acceptance_id, receipt_id));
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
                            SecAction::BlindLookup => {
                                respond_blind(&mut sock, &first);
                            }
                            SecAction::BlindHoldLookup { entered, release } => {
                                let _ = entered.send(());
                                let _ = release.recv_timeout(Duration::from_secs(5));
                                respond_blind(&mut sock, &first);
                            }
                            SecAction::HoldAndRespond {
                                entered,
                                release,
                                status,
                                body,
                            } => {
                                let _ = entered.send(());
                                let _ = release.recv_timeout(Duration::from_secs(5));
                                let raw = format!(
                                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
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
            hits,
            read_hits,
            lookup_hits,
            committed_by_corr,
            actions,
            identity_body,
            stop,
            handle: Some(handle),
        }
    }

    fn push(&self, a: SecAction) {
        self.actions.lock().unwrap().push_back(a);
    }
}

impl Drop for SecUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_sec_target(
    relay_addr: SocketAddr,
    extra_limits: &str,
    with_cred: Option<&str>,
) -> (PathBuf, PathBuf, PathBuf) {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-sec-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let auth_block = if let Some(secret) = with_cred {
        let cred_path = root.join("token.secret");
        std::fs::write(&cred_path, secret).unwrap();
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        "[target.auth]\nheader = \"Authorization\"\nprefix = \"Bearer \"\ncredential_file = \"token.secret\"\n"
    } else {
        ""
    };

    let toml = format!(
        r#"[target]
origin = "https://api.github.com"
traffic = "github"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{relay_addr}"

{auth_block}

[target.limits]
{extra_limits}

[routes.get_big]
kind = "read"
safe_read = true
method = "GET"
path = "/big"
success_statuses = [200]
response = "json"

[routes.fire_empty]
kind = "mutation"
method = "POST"
path = "/fire-empty"
success_statuses = [201]
response = "json"

[routes.fire]
kind = "mutation"
method = "POST"
path = "/fire"
body_required = ["x"]
body_allowed = ["x"]
success_statuses = [201]
response = "json"

[routes.fire.lookup]
path = "/lookup/{{attempt_ref}}"
correlation_header = "X-Spent-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/id"
max_lookups = 1

[routes.fire_strict]
kind = "mutation"
method = "POST"
path = "/fire-strict"
body_required = ["x"]
body_allowed = ["x"]
success_statuses = [201]
response = "json"
receipt_pointer = "/receipt"

[routes.fire_strict.lookup]
path = "/lookup/{{attempt_ref}}"
correlation_header = "X-Spent-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/id"
receipt_pointer = "/receipt"
max_lookups = 10
"#
    );
    std::fs::write(root.join("target.toml"), toml).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
    let fp = if let Some(secret) = with_cred {
        spent::json_strict::sha256_hex_parts(&[
            b"spent.credential.header.v1\0",
            b"authorization",
            b"\0",
            b"Bearer ",
            b"\0",
            secret.as_bytes(),
        ])
    } else {
        "none".into()
    };
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.github.com",
        &fp,
        &pd,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);
    (base, canon.path, anchor)
}

#[test]
fn socket_max_connections_oversized_request_and_oversized_response_bounds() {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(
        mock.addr,
        "max_connections = 2\nmax_frame_bytes = 4096\n",
        None,
    );
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    let srv_d = Arc::clone(&daemon);
    let srv = thread::spawn(move || srv_d.serve());
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !canon.agent_socket.exists() {
        thread::sleep(Duration::from_millis(15));
    }

    let c1 = UnixStream::connect(&canon.agent_socket).unwrap();
    let c2 = UnixStream::connect(&canon.agent_socket).unwrap();
    thread::sleep(Duration::from_millis(80));

    let third = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Capabilities,
        4096,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(third.exit_code, 2);
    assert_eq!(third.error_code(), Some("connection_limit"));
    drop(c1);
    drop(c2);
    thread::sleep(Duration::from_millis(60));

    let mut big_req_sock = UnixStream::connect(&canon.agent_socket).unwrap();
    big_req_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert_eq!(
        read_preface(&mut big_req_sock, Instant::now() + Duration::from_secs(3)).unwrap(),
        ServerPreface::Ready {
            max_request_bytes: 4096
        }
    );
    let mut bad_head = [0u8; 8];
    bad_head[0..4].copy_from_slice(&REQUEST_MAGIC);
    bad_head[4..8].copy_from_slice(&99_999u32.to_be_bytes());
    big_req_sock.write_all(&bad_head).unwrap();
    let frame = read_frame(&mut big_req_sock, MAX_IPC_REPLY_BYTES).unwrap();
    let parsed: IpcResponse = serde_json::from_slice(&frame).unwrap();
    assert_eq!(parsed.exit_code, 3);
    assert_eq!(parsed.error_code(), Some("frame_too_large"));
    drop(big_req_sock);

    let big_payload = format!(r#"{{"blob":"{}"}}"#, "A".repeat(6144));
    mock.push(SecAction::Respond {
        status: 200,
        headers: vec![],
        body: big_payload,
    });
    let large_read_resp = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Call {
            route: "get_big".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
        4096,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(large_read_resp.exit_code, 0);
    assert!(large_read_resp.error.is_none());
    assert_eq!(
        large_read_resp.data.unwrap()["body"]["blob"]
            .as_str()
            .unwrap()
            .len(),
        6144
    );

    let near_mib_payload = format!(r#"{{"blob":"{}"}}"#, "B".repeat(980_000));
    mock.push(SecAction::Respond {
        status: 200,
        headers: vec![],
        body: near_mib_payload,
    });
    let near_mib_resp = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::Call {
            route: "get_big".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
        4096,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(near_mib_resp.exit_code, 0);
    assert_eq!(
        near_mib_resp.data.unwrap()["body"]["blob"]
            .as_str()
            .unwrap()
            .len(),
        980_000
    );

    let agent_meta = std::fs::symlink_metadata(root.join("agent")).unwrap();
    let admin_meta = std::fs::symlink_metadata(root.join("admin")).unwrap();
    assert_eq!(agent_meta.mode() & 0o777, 0o700);
    assert_eq!(admin_meta.mode() & 0o777, 0o700);
    assert_eq!(
        std::fs::symlink_metadata(&canon.agent_socket)
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::symlink_metadata(&canon.admin_socket)
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );

    daemon.request_shutdown();
    srv.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn blind_wire_correlation_lookup_positive_negative_and_canonical_acceptance_ids() {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    d1.verify_binding_live(true).unwrap();
    assert_eq!(
        d1.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    mock.push(SecAction::CommitAndDrop {
        acceptance_id: "101".into(),
        receipt_id: 9001,
    });
    let r1 = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire_strict".into(),
            work_key: Some("blind-wk-1".into()),
            params_json: r#"{"x":7}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 4);
    assert_eq!(mock.hits.load(Ordering::Acquire), 1);
    let att_ref = r1.data.unwrap()["attempt_ref"].as_str().unwrap().to_owned();
    assert_eq!(mock.committed_by_corr.lock().unwrap().len(), 1);
    drop(d1);

    let d2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    let retry_unknown = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire_strict".into(),
            work_key: Some("blind-wk-1".into()),
            params_json: r#"{"x":7}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(retry_unknown.exit_code, 4);
    assert_eq!(mock.hits.load(Ordering::Acquire), 1);

    let negative_bodies: Vec<(u16, String)> = vec![
        (
            200,
            r#"{"attempt_ref":"att-wrong-token","id":"101","receipt":9001}"#.into(),
        ),
        (
            200,
            format!(r#"{{"attempt_ref":"{att_ref}","receipt":9001}}"#),
        ),
        (
            200,
            format!(r#"{{"attempt_ref":"{att_ref}","id":null,"receipt":9001}}"#),
        ),
        (
            200,
            format!(
                r#"{{"attempt_ref":"{att_ref}","attempt_\u0072ef":"{att_ref}","id":"101","receipt":9001}}"#
            ),
        ),
        (200, format!(r#"{{"attempt_ref":"{att_ref}","id":"101"}}"#)),
        (200, "{malformed-json".into()),
        (
            200,
            format!(r#"{{"attempt_ref":"{att_ref}","id":"101","receipt":9001}}{{"extra":1}}"#),
        ),
        (404, r#"{"error":"not_found"}"#.into()),
    ];

    for (status, body) in negative_bodies {
        mock.push(SecAction::Respond {
            status,
            headers: vec![],
            body,
        });
        let neg = d2.handle_admin_request(
            euid(),
            AdminRequest::ResolveLookup {
                attempt_ref: att_ref.clone(),
            },
        );
        assert_eq!(neg.exit_code, 4, "negative lookup must remain uncertain");
    }
    assert_eq!(mock.hits.load(Ordering::Acquire), 1);

    mock.push(SecAction::BlindLookup);
    let pos = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(pos.exit_code, 0);
    assert_eq!(
        pos.data.as_ref().unwrap()["attempt"]["state"],
        serde_json::json!("execution_confirmed")
    );

    let op_same_id = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref.clone(),
            reason: "operator confirms same upstream numeric/string id".into(),
            execution_id: Some("101".into()),
            confirm: true,
        },
    );
    assert_eq!(
        op_same_id.exit_code, 0,
        "canonical acceptance_id match must remain accepted, not disputed"
    );
    assert_eq!(
        op_same_id.data.as_ref().unwrap()["attempt"]["state"],
        serde_json::json!("execution_confirmed")
    );

    let replayed = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire_strict".into(),
            work_key: Some("blind-wk-1".into()),
            params_json: r#"{"x":7}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replayed.exit_code, 0);
    assert_eq!(
        replayed.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );
    assert_eq!(mock.hits.load(Ordering::Acquire), 1);

    let op_conflict_id = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref,
            reason: "contradictory id".into(),
            execution_id: Some("999".into()),
            confirm: true,
        },
    );
    assert_eq!(op_conflict_id.exit_code, 4);
    assert_eq!(op_conflict_id.error_code(), Some("disputed"));

    drop(d2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn per_work_reconcile_lock_blocks_concurrent_ops_and_crash_preserves_lookup_budget() {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    mock.push(SecAction::CommitAndDrop {
        acceptance_id: "lock-acc-1".into(),
        receipt_id: 4040,
    });
    let r1 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire_strict".into(),
            work_key: Some("reconcile-lock-wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 4);
    let att_ref = r1.data.unwrap()["attempt_ref"].as_str().unwrap().to_owned();

    let (tx_in, rx_in) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    mock.push(SecAction::BlindHoldLookup {
        entered: tx_in,
        release: rx_rel,
    });

    let d_lk = Arc::clone(&daemon);
    let att_lk = att_ref.clone();
    let lk_handle = thread::spawn(move || {
        d_lk.handle_admin_request(
            euid(),
            AdminRequest::ResolveLookup {
                attempt_ref: att_lk,
            },
        )
    });
    rx_in.recv_timeout(Duration::from_secs(5)).unwrap();

    let race_ne = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att_ref.clone(),
            reason: "racing not_executed".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(race_ne.exit_code, 3);
    assert_eq!(race_ne.error_code(), Some("reconciliation_in_progress"));

    let race_acc = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref.clone(),
            reason: "racing accepted".into(),
            execution_id: Some("other".into()),
            confirm: true,
        },
    );
    assert_eq!(race_acc.exit_code, 3);
    assert_eq!(race_acc.error_code(), Some("reconciliation_in_progress"));

    let race_retry = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: att_ref.clone(),
            params_json: r#"{"x":2}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(race_retry.exit_code, 3);
    assert_eq!(race_retry.error_code(), Some("reconciliation_in_progress"));

    let race_lk2 = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(race_lk2.exit_code, 3);
    assert_eq!(race_lk2.error_code(), Some("reconciliation_in_progress"));

    let unrelated_health = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(unrelated_health.exit_code, 0);

    let _ = tx_rel.send(());
    let lk_done = lk_handle.join().unwrap();
    assert_eq!(lk_done.exit_code, 0);
    assert_eq!(
        lk_done.data.as_ref().unwrap()["attempt"]["state"],
        serde_json::json!("execution_confirmed")
    );
    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);

    let id = random_uuid_v4().unwrap();
    let cbase = PathBuf::from(format!("/tmp/spent-lkr-{}", &id[..8]));
    let croot = cbase.join("r");
    std::fs::create_dir_all(&croot).unwrap();
    std::fs::set_permissions(&croot, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        croot.join("target.toml"),
        format!(
            "[target]\n\
             origin = \"https://api.github.com\"\n\
             identity_path = \"/user\"\n\
             identity_pointer = \"/id\"\n\
             loopback_relay = \"http://{}\"\n\
             [routes.fire]\n\
             kind = \"mutation\"\n\
             method = \"POST\"\n\
             path = \"/fire\"\n\
             body_required = [\"x\"]\n\
             body_allowed = [\"x\"]\n\
             success_statuses = [201]\n\
             response = \"json\"\n\
             [routes.fire.lookup]\n\
             path = \"/lookup/{{attempt_ref}}\"\n\
             correlation_header = \"X-Spent-Attempt-Ref\"\n\
             match_attempt_ref_pointer = \"/attempt_ref\"\n\
             execution_id_pointer = \"/id\"\n\
             max_lookups = 1\n",
            mock.addr
        ),
    )
    .unwrap();
    let ccanon = canonicalize_root_and_check_sockets(&croot).unwrap();
    let home = account_home_for_uid(euid()).unwrap();
    let prefix = sha256_hex(ccanon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let anchor_dir = home.join(".spent-targets");
    let bin = env!("CARGO_BIN_EXE_spent");
    assert_eq!(
        Command::new(bin)
            .args(["--root", ccanon.path.to_str().unwrap(), "init"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    let spawn_ready = || {
        let mut ch = Command::new(bin)
            .env_remove("NOTIFY_SOCKET")
            .args(["--root", ccanon.path.to_str().unwrap(), "run"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let dl = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl {
            if ccanon.admin_socket.exists()
                && send_ipc_request(
                    &ccanon.admin_socket,
                    &AdminRequest::Health,
                    256 * 1024,
                    Duration::from_secs(2),
                    IpcCallKind::ReadOnly,
                )
                .is_ok()
            {
                return ch;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = ch.kill();
        let _ = ch.wait();
        panic!("child daemon failed to start");
    };

    let mut child = spawn_ready();
    assert_eq!(
        send_ipc_request(
            &ccanon.admin_socket,
            &AdminRequest::Resume,
            256 * 1024,
            Duration::from_secs(5),
            IpcCallKind::AdminStateChange,
        )
        .unwrap()
        .exit_code,
        0
    );

    mock.push(SecAction::CommitAndDrop {
        acceptance_id: "crash-lk-acc".into(),
        receipt_id: 55,
    });
    let call_res = send_ipc_request(
        &ccanon.agent_socket,
        &AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("crash-budget-wk".into()),
            params_json: r#"{"x":9}"#.into(),
            wait_secs: 5,
        },
        256 * 1024,
        Duration::from_secs(10),
        IpcCallKind::WriteSubmission,
    )
    .unwrap();
    assert_eq!(call_res.exit_code, 4);
    let c_att = call_res.data.unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let (tx_lk_in, rx_lk_in) = mpsc::channel();
    let (tx_lk_rel, rx_lk_rel) = mpsc::channel();
    mock.push(SecAction::BlindHoldLookup {
        entered: tx_lk_in,
        release: rx_lk_rel,
    });
    let admin_sock = ccanon.admin_socket.clone();
    let att_for_t = c_att.clone();
    let lk_client = thread::spawn(move || {
        send_ipc_request(
            &admin_sock,
            &AdminRequest::ResolveLookup {
                attempt_ref: att_for_t,
            },
            256 * 1024,
            Duration::from_secs(10),
            IpcCallKind::AdminStateChange,
        )
    });
    rx_lk_in.recv_timeout(Duration::from_secs(5)).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let _ = tx_lk_rel.send(());
    let _ = lk_client.join();

    let mut child2 = spawn_ready();
    let after_crash = send_ipc_request(
        &ccanon.admin_socket,
        &AdminRequest::ResolveLookup { attempt_ref: c_att },
        256 * 1024,
        Duration::from_secs(5),
        IpcCallKind::AdminStateChange,
    )
    .unwrap();
    assert_eq!(after_crash.exit_code, 3);
    assert_eq!(after_crash.error_code(), Some("lookup_limit_reached"));

    let _ = child2.kill();
    let _ = child2.wait();
    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.lock")));
    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.witness")));
    let _ = std::fs::remove_dir_all(&cbase);
}

#[test]
fn symlink_subdir_credential_custody_drift_and_secret_echo_controls() {
    let mock = SecUpstream::start();
    let (relay_cred_base, relay_cred_root, relay_cred_anchor) =
        make_sec_target(mock.addr, "", Some("topsecret-token-xyz"));
    let relay_cred_canon = canonicalize_root_and_check_sockets(&relay_cred_root).unwrap();
    let relay_err = TargetDaemon::open(relay_cred_canon, Some(&relay_cred_anchor))
        .err()
        .expect("loopback_relay with credential_file must be rejected");
    assert!(relay_err.contains("forbids daemon-held credential_file"));
    let _ = std::fs::remove_dir_all(&relay_cred_base);

    let (base, root, anchor) = make_sec_target(mock.addr, "", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    let decoy = base.join("decoy");
    std::fs::create_dir_all(&decoy).unwrap();
    symlink(&decoy, root.join("agent")).unwrap();
    let d_sym = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let serve_err = d_sym.serve().unwrap_err();
    assert!(serve_err.contains("no symlink allowed"));
    std::fs::remove_file(root.join("agent")).unwrap();
    let _ = std::fs::remove_dir_all(&base);

    let id = random_uuid_v4().unwrap();
    let cred_base = PathBuf::from(format!("/tmp/spent-cred-{}", &id[..8]));
    let cred_root = cred_base.join("r");
    let cred_anchor = cred_base.join("a");
    std::fs::create_dir_all(&cred_root).unwrap();
    std::fs::set_permissions(&cred_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let secret = "topsecret-token-xyz";
    let cred_path = cred_root.join("token.secret");
    std::fs::write(&cred_path, secret).unwrap();
    std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cred_cfg = "[target]\norigin = \"https://api.github.com\"\n[target.auth]\nheader = \"Authorization\"\nprefix = \"Bearer \"\ncredential_file = \"token.secret\"\n[routes.fire]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/fire\"\nbody_required = [\"x\"]\nbody_allowed = [\"x\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n";
    let cred_pd = "0".repeat(64);
    std::fs::write(cred_root.join("target.toml"), cred_cfg).unwrap();
    let cred_canon = canonicalize_root_and_check_sockets(&cred_root).unwrap();
    let fp = spent::json_strict::sha256_hex_parts(&[
        b"spent.credential.header.v1\0",
        b"authorization",
        b"\0",
        b"Bearer ",
        b"\0",
        secret.as_bytes(),
    ]);
    let store = AuthorityStore::init(
        &cred_canon.path,
        "https://api.github.com",
        &fp,
        &cred_pd,
        None,
        Some(&cred_anchor),
    )
    .unwrap();
    drop(store);

    let daemon = TargetDaemon::open(cred_canon.clone(), Some(&cred_anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    assert!(
        spent::json_strict::decode_strict(
            br#"{"id":1,"msg":"leaked \u0074opsecret-token-xyz"}"#,
            Some(spent::json_strict::SecretGuard::raw_str(secret))
        )
        .is_err()
    );

    std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let bad_mode = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("bad-mode-wk".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(bad_mode.exit_code, 2);
    assert_eq!(bad_mode.error_code(), Some("paused"));

    std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    std::fs::write(&cred_path, "rotated-different-secret").unwrap();
    let drifted = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("drift-wk".into()),
            params_json: r#"{"x":3}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(drifted.exit_code, 2);
    assert_eq!(drifted.error_code(), Some("paused"));
    drop(daemon);

    let hardlink = cred_root.join("token.hardlink");
    std::fs::hard_link(&cred_path, &hardlink).unwrap();
    assert!(TargetDaemon::open(cred_canon, Some(&cred_anchor)).is_err());

    let _ = std::fs::remove_dir_all(&cred_base);
}

#[test]
fn two_uid_custody_detection_and_root_permission_bounds() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-cust-{}", &id[..8]));
    std::fs::create_dir_all(&base).unwrap();

    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r_world = inspect_custody_mode(&base, None, None);
    assert_eq!(r_world.mode, CustodyMode::SingleUid);
    assert!(!r_world.duplicate_fence);
    assert!(!r_world.credential_custody);
    assert!(!r_world.operator_separation);

    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let r_single = inspect_custody_mode(&base, None, None);
    assert_eq!(r_single.mode, CustodyMode::SingleUid);
    assert!(r_single.duplicate_fence);
    assert!(!r_single.credential_custody);
    assert_eq!(r_single.credential_custody_status, "not_isolated");
    assert_eq!(r_single.operator_separation_status, "not_isolated");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn atomic_lookup_deferral_preserves_budget_and_waiter_attempt_consistency() {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    mock.push(SecAction::CommitAndRespond {
        status: 429,
        headers: vec![("Retry-After".into(), "1".into())],
        body: "slow down".into(),
        acceptance_id: "acc-77".into(),
        receipt_id: 770,
    });
    let r1 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("lookup-budget-wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 4);
    let att_ref = r1.data.unwrap()["attempt_ref"].as_str().unwrap().to_owned();

    let deferred = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(deferred.exit_code, 2);
    assert_eq!(mock.lookup_hits.load(Ordering::Acquire), 0);

    thread::sleep(Duration::from_millis(2200));
    mock.push(SecAction::BlindLookup);
    let succeeded = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(succeeded.exit_code, 0);
    assert_eq!(mock.lookup_hits.load(Ordering::Acquire), 1);

    let exhausted = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref,
        },
    );
    assert_eq!(exhausted.exit_code, 3);
    assert_eq!(exhausted.error_code(), Some("lookup_limit_reached"));

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn pre_send_spacing_enforced_across_concurrent_callers_and_cli_init_readback() {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "min_spacing_ms = 1200\n", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    thread::sleep(Duration::from_millis(1300));
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    thread::sleep(Duration::from_millis(1300));

    let (tx1, rx1) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    mock.push(SecAction::HoldAndRespond {
        entered: tx1,
        release: rx_rel,
        status: 201,
        body: r#"{"id":10}"#.into(),
    });
    mock.push(SecAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":11}"#.into(),
    });

    let d1 = Arc::clone(&daemon);
    let t1 = thread::spawn(move || {
        d1.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "fire".into(),
                work_key: Some("sp-1".into()),
                params_json: r#"{"x":1}"#.into(),
                wait_secs: 5,
            },
        )
    });
    rx1.recv_timeout(Duration::from_secs(5)).unwrap();

    let r2 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("sp-2".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r2.exit_code, 2);
    let _ = tx_rel.send(());
    let r1 = t1.join().unwrap();
    assert_eq!(r1.exit_code, 0);
    assert_eq!(mock.hits.load(Ordering::Acquire), 1);
    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);

    let id = random_uuid_v4().unwrap();
    let init_base = PathBuf::from(format!("/tmp/spent-init-{}", &id[..8]));
    let init_root = init_base.join("r");
    std::fs::create_dir_all(&init_root).unwrap();
    std::fs::set_permissions(&init_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    *mock.identity_body.lock().unwrap() = r#"{"wrong_field":true}"#.into();
    std::fs::write(
        init_root.join("target.toml"),
        format!(
            "[target]\norigin = \"https://api.github.com\"\nidentity_path = \"/user\"\nidentity_pointer = \"/id\"\nloopback_relay = \"http://{}\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            mock.addr
        ),
    )
    .unwrap();

    let canon_init = canonicalize_root_and_check_sockets(&init_root).unwrap();
    let home = account_home_for_uid(euid()).unwrap();
    let prefix = sha256_hex(canon_init.path.to_string_lossy().as_bytes())[..32].to_owned();
    let anchor_dir = home.join(".spent-targets");

    let bin = env!("CARGO_BIN_EXE_spent");
    let out = Command::new(bin)
        .args(["--root", canon_init.path.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["exit_code"], 0);
    assert_eq!(j["next"], "operator_required");
    assert_eq!(j["data"]["lifecycle"], "unbound");
    assert_eq!(j["data"]["ready"], false);

    let eq_guard = Command::new(bin)
        .args([
            "--root",
            canon_init.path.to_str().unwrap(),
            "resolve",
            "att-1",
            "--not-executed",
            "--reason=--confirm",
            "--confirm",
        ])
        .output()
        .unwrap();
    assert_eq!(eq_guard.status.code(), Some(1));

    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.lock")));
    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.witness")));
    let _ = std::fs::remove_dir_all(&init_base);
}

#[test]
fn waiter_attempt_consistency_does_not_substitute_newer_attempt_on_aborted_local() {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    let now = now_unix_secs();
    let db = Connection::open(root.join("effects.sqlite3")).unwrap();
    let (bfp, pd): (String, String) = db
        .query_row(
            "SELECT binding_fp, policy_digest FROM authority WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let dummy_dig = "a".repeat(64);
    db.execute(
        "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix)
         VALUES ('w-cons', 'cons-wk', 'fire', ?1, ?2, ?2, 0, ?3, 'settled', 2, 1, ?4, ?4)",
        rusqlite::params![bfp, dummy_dig, i64::from(euid()), now],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix)
         VALUES ('att-old-abort', 'w-cons', 0, 1, 'aborted_local', '{}', '{\"x\":1}', '/fire', 'POST', ?1, 0, ?2, ?2)",
        rusqlite::params![pd, now],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, receipt_json, created_at_unix, updated_at_unix)
         VALUES ('att-new-ok', 'w-cons', 0, 2, 'http_success_validated', '{}', '{\"x\":1}', '/fire', 'POST', ?1, 0, '{\"id\":999}', ?2, ?2)",
        rusqlite::params![pd, now],
    )
    .unwrap();
    db.execute("UPDATE authority SET admission_seq = 2 WHERE id = 1", [])
        .unwrap();
    drop(db);

    let insp = daemon.handle_agent_request(
        euid(),
        AgentRequest::InspectWork {
            work_key: "cons-wk".into(),
        },
    );
    assert_eq!(insp.exit_code, 0);
    let data = insp.data.unwrap();
    assert_eq!(data["work"]["disposition"], "http_success_validated");
    assert_eq!(data["work"]["attempts"].as_array().unwrap().len(), 2);

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_rejects_malformed_json_flag_supports_512k_frame_and_latches_admin_faults() {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "max_frame_bytes = 524288\n", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let srv_d = Arc::clone(&daemon);
    let srv = thread::spawn(move || srv_d.serve());
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !canon.agent_socket.exists() {
        thread::sleep(Duration::from_millis(15));
    }

    let bin = env!("CARGO_BIN_EXE_spent");
    let bad_json = Command::new(bin)
        .args([
            "--root",
            canon.path.to_str().unwrap(),
            "call",
            "fire_empty",
            "--work-key",
            "w2-bad-json",
            "--json=--stdin",
            "--wait",
            "5",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_json.status.code(), Some(1));
    assert_eq!(mock.hits.load(Ordering::Acquire), 0);

    let big_300k = format!(r#"{{"blob":"{}"}}"#, "B".repeat(300 * 1024));
    mock.push(SecAction::Respond {
        status: 200,
        headers: vec![],
        body: big_300k,
    });
    let ok_300k = Command::new(bin)
        .args([
            "--root",
            canon.path.to_str().unwrap(),
            "call",
            "get_big",
            "--json",
            "{}",
        ])
        .output()
        .unwrap();
    assert_eq!(ok_300k.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&ok_300k.stdout).unwrap();
    assert_eq!(
        parsed["data"]["body"]["blob"].as_str().unwrap().len(),
        300 * 1024
    );

    let missing_att = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: "att-does-not-exist".into(),
            reason: "check".into(),
            execution_id: None,
            confirm: true,
        },
    );
    assert_eq!(missing_att.exit_code, 3);
    assert_eq!(missing_att.error_code(), Some("not_found"));
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Health)
            .data
            .as_ref()
            .unwrap()["health"],
        "ok"
    );

    let db = Connection::open(root.join("effects.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_pause BEFORE UPDATE ON authority
         BEGIN SELECT RAISE(ABORT, 'injected_pause_fail'); END;",
    )
    .unwrap();
    drop(db);
    let pause_fail = daemon.handle_admin_request(
        euid(),
        AdminRequest::Pause {
            reason: Some("test".into()),
        },
    );
    assert_eq!(pause_fail.exit_code, 4);
    let h_after = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_after.data.as_ref().unwrap()["health"],
        serde_json::json!("needs_operator")
    );
    assert!(h_after.data.unwrap()["storage_fault"].as_str().is_some());

    daemon.request_shutdown();
    srv.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn systemd_credential_init_check_hides_fingerprint_and_operator_uid_admin_socket_mode() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-sysd-{}", &id[..8]));
    let root = base.join("r");
    let cred_dir = base.join("creds");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&cred_dir).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let sentinel = "SYSTEMD_SENTINEL_987654321";
    let cred_file = cred_dir.join("gh-token");
    std::fs::write(&cred_file, format!("{sentinel}\n")).unwrap();
    std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o400)).unwrap();

    let op_uid = euid().saturating_add(777);
    std::fs::write(
        root.join("target.toml"),
        format!(
            "[target]\n\
             origin = \"https://api.github.com\"\n\
             operator_uid = {op_uid}\n\
             [target.auth]\n\
             systemd_credential = \"gh-token\"\n\
             [routes.r]\n\
             kind = \"read\"\n\
             safe_read = true\n\
             method = \"GET\"\n\
             path = \"/r\"\n\
             success_statuses = [200]\n\
             response = \"json\"\n"
        ),
    )
    .unwrap();

    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let home = account_home_for_uid(euid()).unwrap();
    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let anchor_dir = home.join(".spent-targets");
    let bin = env!("CARGO_BIN_EXE_spent");

    let init_out = Command::new(bin)
        .env_remove("CREDENTIALS_DIRECTORY")
        .args(["--root", canon.path.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "init must succeed unbound without touching systemd credentials: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let check_no_env = Command::new(bin)
        .env_remove("CREDENTIALS_DIRECTORY")
        .args(["--root", canon.path.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(check_no_env.status.code(), Some(0));
    let j_no_env: Value = serde_json::from_slice(&check_no_env.stdout).unwrap();
    assert_eq!(
        j_no_env["data"]["credential"]["status"],
        "unavailable_outside_service"
    );

    let check_with_env = Command::new(bin)
        .env("CREDENTIALS_DIRECTORY", &cred_dir)
        .args(["--root", canon.path.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(check_with_env.status.code(), Some(0));
    let out_str = String::from_utf8_lossy(&check_with_env.stdout);
    assert!(!out_str.contains(sentinel));
    assert!(!out_str.contains("fingerprint"));
    let j_env: Value = serde_json::from_slice(&check_with_env.stdout).unwrap();
    assert_eq!(j_env["data"]["credential"]["present"], true);
    assert_eq!(j_env["data"]["credential"]["source"], "systemd_credential");

    let check_rel_env = Command::new(bin)
        .env("CREDENTIALS_DIRECTORY", "relative/path")
        .args(["--root", canon.path.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(check_rel_env.status.code(), Some(1));

    let sym_dir = base.join("sym-creds");
    symlink(&cred_dir, &sym_dir).unwrap();
    let check_sym_env = Command::new(bin)
        .env("CREDENTIALS_DIRECTORY", &sym_dir)
        .args(["--root", canon.path.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(check_sym_env.status.code(), Some(1));

    {
        let mut child = Command::new(bin)
            .env_remove("NOTIFY_SOCKET")
            .env("CREDENTIALS_DIRECTORY", &cred_dir)
            .args(["--root", canon.path.to_str().unwrap(), "run"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let dl = Instant::now() + Duration::from_secs(5);
        let h = loop {
            if canon.admin_socket.exists()
                && let Ok(resp) = send_ipc_request(
                    &canon.admin_socket,
                    &AdminRequest::Health,
                    256 * 1024,
                    Duration::from_secs(5),
                    IpcCallKind::ReadOnly,
                )
            {
                break resp;
            }
            assert!(Instant::now() < dl, "admin socket did not become ready");
            thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            std::fs::symlink_metadata(root.join("admin"))
                .unwrap()
                .mode()
                & 0o777,
            0o710
        );
        assert_eq!(
            std::fs::symlink_metadata(&canon.admin_socket)
                .unwrap()
                .mode()
                & 0o777,
            0o660
        );
        assert_eq!(h.exit_code, 0);
        let hdata = h.data.unwrap();
        assert_eq!(hdata["credential_source"], "systemd_credential");
        assert_eq!(hdata["custody"]["operator_uid"], op_uid);
        let _ = child.kill();
        let _ = child.wait();
    }

    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.lock")));
    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.witness")));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_contract_capabilities_projections_isolation_and_non_starvation() {
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    let bin = env!("CARGO_BIN_EXE_spent");
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "max_connections = 1\n", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();

    // 1. Strict CLI parser: per-command help, unknown/dup flags, out-of-range wait/limit,
    //    bounded stdin, and uniform single-line compact JSON on local exit 1 and daemon exit 2.
    let help_out = Command::new(bin)
        .args(["resolve", "--help"])
        .output()
        .unwrap();
    assert_eq!(help_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help_out.stdout).contains("--replace"));

    for bad_args in [
        vec!["capabilities", "--bogus"],
        vec!["call", "fire", "--wait", "121"],
        vec!["list", "--limit", "0"],
        vec!["list", "--limit", "201"],
        vec!["resolve", "att-1", "--retry", "--confirm"],
        vec![
            "--root",
            canon.path.to_str().unwrap(),
            "health",
            "--root",
            "/tmp",
        ],
    ] {
        let out = Command::new(bin)
            .env("SPENT_ROOT", canon.path.to_str().unwrap())
            .args(&bad_args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {bad_args:?}"
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            stdout.lines().count(),
            1,
            "expected compact single-line JSON"
        );
        let j: Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(j["exit_code"], 1);
        assert_eq!(j["contract_version"], 1);
        assert_eq!(j["next"], "fix_input");
    }

    // Bounded stdin > MAX_PROTOCOL_FRAME_BYTES rejected before IPC with exit 1 compact JSON.
    let mut stdin_child = Command::new(bin)
        .args([
            "call",
            "fire",
            "--root",
            canon.path.to_str().unwrap(),
            "--work-key",
            "wk-big-stdin",
            "--stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let big_payload = vec![b'a'; 1024 * 1024 + 64];
    let _ = stdin_child.stdin.as_mut().unwrap().write_all(&big_payload);
    let stdin_out = stdin_child.wait_with_output().unwrap();
    assert_eq!(stdin_out.status.code(), Some(1));
    let j_stdin: Value = serde_json::from_slice(&stdin_out.stdout).unwrap();
    assert_eq!(j_stdin["error"]["code"], "invalid_input");
    assert_eq!(j_stdin["next"], "fix_input");

    // Daemon-unavailable on both agent.sock and admin.sock returns exit 2 compact JSON.
    for cmd_args in [
        vec!["capabilities", "--root", canon.path.to_str().unwrap()],
        vec!["health", "--root", canon.path.to_str().unwrap()],
    ] {
        let out = Command::new(bin).args(&cmd_args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "cmd {cmd_args:?}");
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["exit_code"], 2);
        assert_eq!(j["error"]["code"], "daemon_unavailable");
        assert_eq!(j["next"], "retry_same_request");
    }

    // Read-only, state-changing admin, and write-submission dropped IPC replies classify distinctly.
    let drop_sock = base.join("drop.sock");
    let drop_listener = UnixListener::bind(&drop_sock).unwrap();
    let drop_srv = thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut s, _)) = drop_listener.accept() {
                let preface = encode_server_preface(AdmissionCode::Ready, 4096);
                let _ = s.write_all(&preface);
                let mut hdr = [0u8; 8];
                let _ = std::io::Read::read_exact(&mut s, &mut hdr);
                assert_eq!(&hdr[0..4], &REQUEST_MAGIC);
                let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                let mut body = vec![0u8; len];
                let _ = std::io::Read::read_exact(&mut s, &mut body);
            }
        }
    });
    match send_ipc_request(
        &drop_sock,
        &AgentRequest::Capabilities,
        4096,
        Duration::from_secs(2),
        IpcCallKind::ReadOnly,
    ) {
        Err(spent::ipc::ClientCallError::DaemonUnavailable(_)) => {}
        other => panic!("expected DaemonUnavailable for dropped read-only IPC, got {other:?}"),
    }
    match send_ipc_request(
        &drop_sock,
        &AdminRequest::ResolveLookup {
            attempt_ref: "att-1".into(),
        },
        4096,
        Duration::from_secs(2),
        IpcCallKind::AdminStateChange,
    ) {
        Err(spent::ipc::ClientCallError::AdminReplyLost(_)) => {}
        other => panic!("expected AdminReplyLost for dropped admin state change, got {other:?}"),
    }
    match send_ipc_request(
        &drop_sock,
        &AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
        4096,
        Duration::from_secs(2),
        IpcCallKind::WriteSubmission,
    ) {
        Err(spent::ipc::ClientCallError::PostSubmissionUncertain(_)) => {}
        other => panic!("expected PostSubmissionUncertain for dropped mutation IPC, got {other:?}"),
    }
    let _ = drop_srv.join();

    // 2. Live daemon checks: capabilities, narrow projections, inspect isolation & --admin,
    //    admin.sock non-starvation when agent.sock is full, and independent sender_limit.
    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let srv_d = Arc::clone(&daemon);
    let srv = thread::spawn(move || srv_d.serve());
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl && !canon.agent_socket.exists() {
        thread::sleep(Duration::from_millis(15));
    }

    // --root after subcommand works and capabilities is self-describing with compact JSON.
    let cap_out = Command::new(bin)
        .args(["capabilities", "--root", canon.path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(cap_out.status.code(), Some(0));
    let cap_str = String::from_utf8(cap_out.stdout).unwrap();
    assert_eq!(cap_str.lines().count(), 1);
    let cap: Value = serde_json::from_str(cap_str.trim()).unwrap();
    assert_eq!(cap["next"], "done");
    assert!(cap["data"].get("protocol_schema").is_none());
    assert_eq!(cap["data"]["cli"]["max_reply_bytes"], MAX_IPC_REPLY_BYTES);
    assert_eq!(cap["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(cap["data"]["ready"], true);
    assert_eq!(cap["data"]["cli"]["default_wait_secs"], 30);
    assert_eq!(cap["data"]["cli"]["max_wait_secs"], 120);
    assert_eq!(cap["data"]["cli"]["list_limit_max"], 200);
    let fire_route = cap["data"]["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["route"] == "fire")
        .unwrap();
    assert_eq!(fire_route["body_required"], serde_json::json!(["x"]));
    assert_eq!(fire_route["lookup_enabled"], true);

    // Execute one mutation to verify narrow projections & inspect isolation.
    mock.push(SecAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":777}"#.into(),
    });
    let ok_call = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("proj-wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(ok_call.exit_code, 0);
    assert_eq!(ok_call.next, spent::ipc::NextAction::Done);

    // Non-admin caller with different UID cannot inspect controller's work via agent.sock.
    let other_uid = euid().saturating_add(4242);
    let hidden = daemon.handle_agent_request(
        other_uid,
        AgentRequest::InspectWork {
            work_key: "proj-wk".into(),
        },
    );
    assert_eq!(hidden.exit_code, 3);
    assert_eq!(hidden.error_code(), Some("not_found"));

    // Agent inspect & admin inspect emit narrow views without raw internal storage fields.
    let agent_insp = daemon.handle_agent_request(
        euid(),
        AgentRequest::InspectWork {
            work_key: "proj-wk".into(),
        },
    );
    assert_eq!(agent_insp.exit_code, 0);
    let agent_insp_json = serde_json::to_string(&agent_insp).unwrap();
    for forbidden in [
        "work_id",
        "route_snapshot_json",
        "request_canonical_json",
        "receipt_fp",
        "idempotency_key",
    ] {
        assert!(
            !agent_insp_json.contains(forbidden),
            "agent inspect leaked internal field {forbidden}: {agent_insp_json}"
        );
    }
    assert!(
        agent_insp.data.as_ref().unwrap()["work"]
            .get("evidence")
            .is_none()
    );

    let admin_insp_out = Command::new(bin)
        .args([
            "inspect",
            "proj-wk",
            "--admin",
            "--root",
            canon.path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(admin_insp_out.status.code(), Some(0));
    let admin_insp_str = String::from_utf8(admin_insp_out.stdout).unwrap();
    let admin_insp: Value = serde_json::from_str(admin_insp_str.trim()).unwrap();
    assert!(
        !admin_insp["data"]["work"]["evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for forbidden in [
        "work_id",
        "route_snapshot_json",
        "request_canonical_json",
        "receipt_fp",
        "idempotency_key",
    ] {
        assert!(
            !admin_insp_str.contains(forbidden),
            "admin inspect leaked internal field {forbidden}"
        );
    }

    // List summary query works and rejects invalid limit via IPC.
    let bad_list = daemon.handle_agent_request(
        euid(),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(201),
            cursor: None,
            scope: spent::ipc::AgentListScope::Works,
        },
    );
    assert_eq!(bad_list.exit_code, 3);
    assert_eq!(bad_list.error_code(), Some("invalid_request"));

    // Fill agent.sock to max_connections (1): agent.sock returns connection_limit,
    // while admin.sock STILL serves operator health and list --admin immediately (zero starvation).
    let mut _held_agent = UnixStream::connect(&canon.agent_socket).unwrap();
    let held_preface = read_preface(&mut _held_agent, Instant::now() + Duration::from_secs(2))
        .expect("held agent socket never received ready preface");
    assert!(matches!(held_preface, ServerPreface::Ready { .. }));
    let agent_full = send_ipc_request(
        &canon.agent_socket,
        &AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(50),
            cursor: None,
            scope: spent::ipc::AgentListScope::Works,
        },
        4096,
        Duration::from_secs(2),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(agent_full.exit_code, 2);
    assert_eq!(agent_full.error_code(), Some("connection_limit"));

    let admin_ok = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::Health,
        4096,
        Duration::from_secs(2),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(admin_ok.exit_code, 0);
    assert_eq!(
        admin_ok.data.as_ref().unwrap()["health"],
        serde_json::json!("ok")
    );

    let admin_list = send_ipc_request(
        &canon.admin_socket,
        &AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(50),
            cursor: None,
            scope: spent::ipc::AdminListScope::Works,
        },
        4096,
        Duration::from_secs(2),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(admin_list.exit_code, 0);
    assert!(
        !admin_list.data.unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    drop(_held_agent);

    let other_agent_list = daemon.handle_agent_request(
        euid().wrapping_add(1),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(50),
            cursor: None,
            scope: spent::ipc::AgentListScope::Works,
        },
    );
    assert_eq!(other_agent_list.exit_code, 0);
    assert!(
        other_agent_list.data.unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Independent active sender bound: 1 held sender blocks a new mutation with sender_limit (exit 2),
    // while replaying the already-settled work still returns exit 0 replayed: true!
    let (tx_in, rx_in) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    mock.push(SecAction::HoldAndRespond {
        entered: tx_in,
        release: rx_rel,
        status: 201,
        body: r#"{"id":888}"#.into(),
    });
    let d_bg = Arc::clone(&daemon);
    let inflight = thread::spawn(move || {
        d_bg.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "fire".into(),
                work_key: Some("sender-cap-1".into()),
                params_json: r#"{"x":2}"#.into(),
                wait_secs: 5,
            },
        )
    });
    rx_in.recv_timeout(Duration::from_secs(5)).unwrap();

    let sender_capped = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("sender-cap-2".into()),
            params_json: r#"{"x":3}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(sender_capped.exit_code, 2);
    assert_eq!(sender_capped.error_code(), Some("sender_limit"));
    assert_eq!(sender_capped.next, spent::ipc::NextAction::RetrySameRequest);

    let settled_replay = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("proj-wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(settled_replay.exit_code, 0);
    assert_eq!(
        settled_replay.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );

    let _ = tx_rel.send(());
    assert_eq!(inflight.join().unwrap().exit_code, 0);

    daemon.request_shutdown();
    srv.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_binary_credential_sentinel_never_leaks_to_stdout_stderr_or_storage() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-bin-sent-{}", &id[..8]));
    let root = base.join("r");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let sentinel = "CLI_LEAK_SENTINEL_9a4c71e8";
    let cred_path = root.join("credential");
    std::fs::write(&cred_path, format!("{sentinel}\n")).unwrap();
    std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::write(
        root.join("target.toml"),
        "[target]\n\
         origin = \"https://invalid.test\"\n\
         identity_path = \"/user\"\n\
         identity_pointer = \"/id\"\n\
         [target.auth]\n\
         credential_file = \"credential\"\n\
         [routes.fire]\n\
         kind = \"mutation\"\n\
         method = \"POST\"\n\
         path = \"/fire\"\n\
         body_required = [\"x\"]\n\
         body_allowed = [\"x\"]\n\
         success_statuses = [201]\n\
         response = \"json\"\n",
    )
    .unwrap();

    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let home = account_home_for_uid(euid()).unwrap();
    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let anchor_dir = home.join(".spent-targets");
    let bin = env!("CARGO_BIN_EXE_spent");
    let sentinel_lower = sentinel.to_ascii_lowercase();

    let assert_clean = |label: &str, bytes: &[u8]| {
        let s = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        assert!(!s.contains(&sentinel_lower), "sentinel leaked in {label}");
    };

    let init_out = Command::new(bin)
        .args(["init", "--root", canon.path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));
    assert_clean("init stdout", &init_out.stdout);
    assert_clean("init stderr", &init_out.stderr);

    let check_out = Command::new(bin)
        .args(["check", "--root", canon.path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(check_out.status.code(), Some(0));
    assert_clean("check stdout", &check_out.stdout);
    assert_clean("check stderr", &check_out.stderr);

    let mut child = Command::new(bin)
        .env_remove("NOTIFY_SOCKET")
        .args(["run", "--root", canon.path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && !canon.admin_socket.exists() {
        thread::sleep(Duration::from_millis(20));
    }

    for args in [
        vec!["health", "--root", canon.path.to_str().unwrap()],
        vec!["capabilities", "--root", canon.path.to_str().unwrap()],
        vec!["resume", "--root", canon.path.to_str().unwrap()],
        vec![
            "call",
            "fire",
            "--root",
            canon.path.to_str().unwrap(),
            "--work-key",
            "cli-sent-wk",
            "--json",
            r#"{"x":1}"#,
            "--wait",
            "2",
        ],
    ] {
        let out = Command::new(bin).args(&args).output().unwrap();
        assert_clean(&format!("cmd {args:?} stdout"), &out.stdout);
        assert_clean(&format!("cmd {args:?} stderr"), &out.stderr);
    }

    let _ = child.kill();
    let child_out = child.wait_with_output().unwrap();
    assert_clean("daemon stdout", &child_out.stdout);
    assert_clean("daemon stderr", &child_out.stderr);

    for p in [
        root.join("effects.sqlite3"),
        root.join("effects.sqlite3-wal"),
        anchor_dir.join(format!("{prefix}.witness")),
    ] {
        if let Ok(bytes) = std::fs::read(&p) {
            assert_clean(&p.display().to_string(), &bytes);
        }
    }

    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.lock")));
    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.witness")));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn security_regressions_replace_kind_reconcile_race_unknown_reboot_unattested_strengthen_and_fault_views()
 {
    let mock = SecUpstream::start();
    let (base, root, anchor) = make_sec_target(mock.addr, "", None);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    // Operator accepted without --acceptance-id + subsequent honest lookup strengthens without Disputed.
    mock.push(SecAction::CommitAndDrop {
        acceptance_id: "real-upstream-id-55".into(),
        receipt_id: 550,
    });
    let r_unatt = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire_strict".into(),
            work_key: Some("r1-05-wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_unatt.exit_code, 4);
    let att_05 = r_unatt.data.unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let op_acc = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_05.clone(),
            reason: "confirmed manually".into(),
            execution_id: None,
            confirm: true,
        },
    );
    assert_eq!(op_acc.exit_code, 0);
    assert_eq!(
        op_acc.data.as_ref().unwrap()["attempt"]["state"],
        serde_json::json!("execution_confirmed")
    );

    mock.push(SecAction::BlindLookup);
    let strengthened = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_05,
        },
    );
    assert_eq!(strengthened.exit_code, 0);
    assert_eq!(
        strengthened.data.as_ref().unwrap()["attempt"]["state"],
        serde_json::json!("execution_confirmed")
    );
    assert_eq!(
        strengthened.data.unwrap()["attempt"]["execution_id"],
        "real-upstream-id-55"
    );

    // ValidResponse evidence stores receipt_fp:..., not duplicated full receipt JSON.
    mock.push(SecAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"receipt":{"blob":"not-duplicated-in-evidence-value-id"}}"#.into(),
    });
    let r_17 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire_strict".into(),
            work_key: Some("r1-17-wk".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_17.exit_code, 0);
    let adm_17 = daemon.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "r1-17-wk".into(),
            cursor: None,
        },
    );
    let evs = adm_17.data.unwrap()["work"]["evidence"]
        .as_array()
        .unwrap()
        .clone();
    assert!(evs.iter().filter_map(|e| e["value_id"].as_str()).all(|v| {
        !v.contains("not-duplicated-in-evidence-value-id") && v.starts_with("receipt_fp:")
    }));

    // Ordinary retry on aborted_local work is blocked while lookup holds per-work reconcile lock.
    let now = now_unix_secs();
    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let (bfp, pd): (String, String) = db
            .query_row(
                "SELECT binding_fp, policy_digest FROM authority WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let snap: String = db
            .query_row(
                "SELECT route_snapshot_json FROM attempts WHERE work_id = (SELECT work_id FROM works WHERE work_key = 'r1-17-wk') LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let (idig, pdig): (String, String) = db
            .query_row(
                "SELECT intent_digest, params_digest FROM works WHERE work_key = 'r1-17-wk'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        db.execute(
            "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix)
             VALUES ('w-r103', 'r1-03-wk', 'fire_strict', ?1, ?2, ?3, 0, ?4, 'after_local_abort', 1, 1, ?5, ?5)",
            rusqlite::params![bfp, idig, pdig, i64::from(euid()), now],
        )
        .unwrap();
        db.execute(
            "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix)
             VALUES ('att-r103', 'w-r103', 0, 99, 'aborted_local', ?1, '{\"x\":2}', '/fire-strict', 'POST', ?2, 0, ?3, ?3)",
            rusqlite::params![snap, pd, now],
        )
        .unwrap();
    }
    let (tx_in, rx_in) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    mock.push(SecAction::BlindHoldLookup {
        entered: tx_in,
        release: rx_rel,
    });
    let d_lk = Arc::clone(&daemon);
    let h_lk = thread::spawn(move || {
        d_lk.handle_admin_request(
            euid(),
            AdminRequest::ResolveLookup {
                attempt_ref: "att-r103".into(),
            },
        )
    });
    rx_in.recv_timeout(Duration::from_secs(5)).unwrap();
    let blocked_call = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire_strict".into(),
            work_key: Some("r1-03-wk".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 0,
        },
    );
    assert_eq!(blocked_call.exit_code, 2);
    assert_eq!(
        blocked_call.error_code(),
        Some("reconciliation_in_progress")
    );
    assert_eq!(blocked_call.next, spent::ipc::NextAction::Inspect);
    let _ = tx_rel.send(());
    let _ = h_lk.join().unwrap();
    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        db.execute("DELETE FROM evidence WHERE attempt_ref = 'att-r103'", [])
            .unwrap();
        db.execute("DELETE FROM attempts WHERE attempt_ref = 'att-r103'", [])
            .unwrap();
        db.execute("DELETE FROM works WHERE work_id = 'w-r103'", [])
            .unwrap();
    }

    // Repeated call for unknown work after restart during 429 Retry-After returns exit 4 (not exit 2).
    mock.push(SecAction::Respond {
        status: 429,
        headers: vec![("Retry-After".into(), "60".into())],
        body: "slow down".into(),
    });
    let r_429 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("r1-04-wk".into()),
            params_json: r#"{"x":4}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_429.exit_code, 4);
    let att_04 = r_429.data.unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    drop(daemon);

    let d2 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let repeat_429 = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("r1-04-wk".into()),
            params_json: r#"{"x":4}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(
        repeat_429.exit_code, 4,
        "unknown work repeated during restricted restart must return exit 4, got {repeat_429:?}"
    );
    assert_eq!(repeat_429.error_code(), Some("outcome_unknown"));

    // Changing a mutation route to a read route and attempting resolve --replace must refuse.
    assert_eq!(
        d2.handle_admin_request(
            euid(),
            AdminRequest::ResolveNotExecuted {
                attempt_ref: att_04.clone(),
                reason: "proven not executed".into(),
                close: false,
                confirm: true,
            },
        )
        .exit_code,
        0
    );
    drop(d2);
    let mutated_toml = format!(
        "[target]\n\
         origin = \"https://api.github.com\"\n\
         traffic = \"github\"\n\
         identity_path = \"/user\"\n\
         identity_pointer = \"/id\"\n\
         loopback_relay = \"http://{}\"\n\
         [routes.fire]\n\
         kind = \"read\"\n\
         safe_read = true\n\
         method = \"GET\"\n\
         path = \"/fire\"\n\
         success_statuses = [200]\n\
         response = \"json\"\n",
        mock.addr
    );
    std::fs::write(root.join("target.toml"), mutated_toml).unwrap();
    let d3 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let hits_before_r101 = mock.hits.load(Ordering::Acquire);
    let bad_replace = d3.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: att_04,
            params_json: "{}".into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(bad_replace.exit_code, 3);
    assert_eq!(bad_replace.error_code(), Some("invalid_route_kind"));
    assert_eq!(mock.hits.load(Ordering::Acquire), hits_before_r101);
    drop(d3);

    // When evidence persistence fails, inspect & list report unknown / operator_required (not in_flight).
    let (base7, root7, anchor7) = make_sec_target(mock.addr, "", None);
    let canon7 = canonicalize_root_and_check_sockets(&root7).unwrap();
    let d7 = TargetDaemon::open(canon7, Some(&anchor7)).unwrap();
    d7.verify_binding_live(true).unwrap();
    assert_eq!(
        d7.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    let (tx7_in, rx7_in) = mpsc::channel();
    let (tx7_rel, rx7_rel) = mpsc::channel();
    mock.push(SecAction::HoldAndRespond {
        entered: tx7_in,
        release: rx7_rel,
        status: 201,
        body: r#"{"id":70}"#.into(),
    });
    let r7_admit = d7.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("r1-07-wk".into()),
            params_json: r#"{"x":7}"#.into(),
            wait_secs: 0,
        },
    );
    assert_eq!(r7_admit.exit_code, 2);
    rx7_in.recv_timeout(Duration::from_secs(5)).unwrap();
    {
        let db = Connection::open(root7.join("effects.sqlite3")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_r107 BEFORE INSERT ON evidence
             BEGIN SELECT RAISE(ABORT, 'disk_full_r107'); END;",
        )
        .unwrap();
    }
    let _ = tx7_rel.send(());
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        let h = d7.handle_admin_request(euid(), AdminRequest::Health);
        if h.data
            .as_ref()
            .and_then(|d| d["storage_fault"].as_str())
            .is_some()
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let insp7 = d7.handle_agent_request(
        euid(),
        AgentRequest::InspectWork {
            work_key: "r1-07-wk".into(),
        },
    );
    assert_eq!(insp7.exit_code, 0);
    assert_eq!(insp7.next, spent::ipc::NextAction::OperatorRequired);
    assert_eq!(
        insp7.data.unwrap()["work"]["disposition"],
        "outcome_unknown"
    );
    let list7 = d7.handle_agent_request(
        euid(),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(10),
            cursor: None,
            scope: spent::ipc::AgentListScope::Works,
        },
    );
    assert_eq!(
        list7.data.unwrap()["items"][0]["disposition"],
        "outcome_unknown"
    );
    let list7_unres = d7.handle_agent_request(
        euid(),
        AgentRequest::List {
            route: None,
            since_unix: None,
            limit: Some(10),
            cursor: None,
            scope: spent::ipc::AgentListScope::UnresolvedWorks,
        },
    );
    assert_eq!(
        list7_unres.data.unwrap()["items"][0]["disposition"],
        "outcome_unknown"
    );
    drop(d7);

    // `spent service --systemd` uses /var/lib/spent/.spent-targets matching User=spent.
    let bin = env!("CARGO_BIN_EXE_spent");
    let svc_out = Command::new(bin)
        .args([
            "service",
            "--systemd",
            "--root",
            canon.path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(svc_out.status.code(), Some(0));
    let svc_str = String::from_utf8_lossy(&svc_out.stdout);
    assert!(svc_str.contains("/var/lib/spent/.spent-targets"));
    assert!(svc_str.contains("Type=notify"));

    let svc_user = Command::new(bin)
        .args([
            "service",
            "--systemd-user",
            "--root",
            canon.path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(svc_user.status.code(), Some(0));
    let svc_user_str = String::from_utf8_lossy(&svc_user.stdout);
    assert!(svc_user_str.contains("Type=notify"));
    assert!(svc_user_str.contains("WantedBy=default.target"));
    assert!(!svc_user_str.contains("User=spent"));

    let svc_both = Command::new(bin)
        .args([
            "service",
            "--systemd",
            "--systemd-user",
            "--root",
            canon.path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(svc_both.status.code(), Some(1));

    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&base7);
}

#[test]
fn read_lifecycle_error_semantics_and_oversized_breaker_separation() {
    let mock = SecUpstream::start();
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-s1-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let toml = format!(
        "[target]\n\
         origin = \"https://api.example.com\"\n\
         loopback_relay = \"http://{}\"\n\
         identity_path = \"/user\"\n\
         identity_pointer = \"/id\"\n\
         [routes.read_ok]\n\
         kind = \"read\"\n\
         safe_read = true\n\
         method = \"GET\"\n\
         path = \"/read\"\n\
         success_statuses = [200]\n\
         response = \"json\"\n\
         assert_json = {{ \"/ok\" = true }}\n",
        mock.addr
    );
    let pd = "0".repeat(64);
    std::fs::write(root.join("target.toml"), toml).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            "unbound",
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );

    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();

    // Unbound target refuses ordinary read with 0 wire hits, exit 2, operator_required, no retry_after.
    let caps_unb = daemon.handle_agent_request(euid(), AgentRequest::Capabilities);
    assert_eq!(caps_unb.data.as_ref().unwrap()["ready"], false);
    assert_eq!(
        caps_unb.data.as_ref().unwrap()["binding_verified_this_boot"],
        false
    );
    let r_unb = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_unb.exit_code, 2);
    assert_eq!(r_unb.error_code(), Some("unbound"));
    assert_eq!(r_unb.next, spent::ipc::NextAction::OperatorRequired);
    assert!(r_unb.retry_after.is_none());
    assert_eq!(mock.read_hits.load(Ordering::Acquire), 0);

    // Resume binds live; capabilities.ready and health become ok.
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    let caps_ok = daemon.handle_agent_request(euid(), AgentRequest::Capabilities);
    assert_eq!(caps_ok.data.as_ref().unwrap()["ready"], true);
    assert_eq!(
        caps_ok.data.as_ref().unwrap()["binding_verified_this_boot"],
        true
    );
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Health)
            .data
            .as_ref()
            .unwrap()["health"],
        "ok"
    );

    // Manual pause blocks ordinary reads with 0 wire hits, exit 2, operator_required, no retry_after.
    assert_eq!(
        daemon
            .handle_admin_request(
                euid(),
                AdminRequest::Pause {
                    reason: Some("maint".into())
                }
            )
            .exit_code,
        0
    );
    let caps_paused = daemon.handle_agent_request(euid(), AgentRequest::Capabilities);
    assert_eq!(caps_paused.data.as_ref().unwrap()["ready"], false);
    let r_paused = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_paused.exit_code, 2);
    assert_eq!(r_paused.error_code(), Some("paused"));
    assert_eq!(r_paused.next, spent::ipc::NextAction::OperatorRequired);
    assert!(r_paused.retry_after.is_none());
    assert_eq!(mock.read_hits.load(Ordering::Acquire), 0);
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    // Transient disconnect on safe_read -> exit 2, retry_same_request, retry_after=1 (never exit 4).
    mock.push(SecAction::DropWithoutResponse);
    let r_drop = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_drop.exit_code, 2);
    assert_eq!(r_drop.error_code(), Some("connection_lost"));
    assert_eq!(r_drop.next, spent::ipc::NextAction::RetrySameRequest);
    assert_eq!(r_drop.retry_after, Some(1));

    // Invalid JSON / assertion failure -> exit 3, read_contract_violation, usable count unchanged.
    mock.push(SecAction::Respond {
        status: 200,
        headers: vec![],
        body: r#"{"ok":false}"#.into(),
    });
    let r_bad_assert = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_bad_assert.exit_code, 3);
    assert_eq!(r_bad_assert.error_code(), Some("read_contract_violation"));
    assert_eq!(r_bad_assert.next, spent::ipc::NextAction::OperatorRequired);
    let read_usable = |h: &IpcResponse| -> u64 {
        h.data.as_ref().unwrap()["request_activity"]["categories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["category"] == "read")
            .unwrap()["usable"]
            .as_u64()
            .unwrap()
    };
    let h_usable0 = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(read_usable(&h_usable0), 0);

    // Valid read increments usable count and clears the single suspect strike from DropWithoutResponse.
    mock.push(SecAction::Respond {
        status: 200,
        headers: vec![],
        body: r#"{"ok":true}"#.into(),
    });
    let r_good = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_good.exit_code, 0);
    let h_usable1 = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(read_usable(&h_usable1), 1);

    // 5 repeated oversized (> 1 MiB) 200 responses -> exit 3, fix_input, ZERO breaker strikes!
    let huge = format!(r#"{{"ok":true,"pad":"{}"}}"#, "X".repeat(1_100_000));
    for _ in 0..5 {
        mock.push(SecAction::Respond {
            status: 200,
            headers: vec![],
            body: huge.clone(),
        });
        let r_big = daemon.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "read_ok".into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r_big.exit_code, 3);
        assert_eq!(r_big.error_code(), Some("response_too_large"));
        assert_eq!(r_big.next, spent::ipc::NextAction::FixInput);
    }
    let h_after_huge = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_after_huge.data.as_ref().unwrap()["health"],
        serde_json::json!("ok")
    );

    // Oversized 429 preserves Retry-After restriction across restart without tripping outage breaker!
    mock.push(SecAction::Respond {
        status: 429,
        headers: vec![("Retry-After".into(), "45".into())],
        body: huge,
    });
    let r_big_429 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_big_429.exit_code, 3);
    assert_eq!(r_big_429.error_code(), Some("response_too_large"));
    assert_eq!(r_big_429.data.as_ref().unwrap()["http_status"], 429);
    drop(daemon);

    // Restart while 429 restriction active: boot verify deferred -> health waiting, capabilities ready=false!
    let daemon2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    let caps_wait = daemon2.handle_agent_request(euid(), AgentRequest::Capabilities);
    assert_eq!(caps_wait.data.as_ref().unwrap()["ready"], false);
    assert_eq!(
        caps_wait.data.as_ref().unwrap()["binding_verified_this_boot"],
        false
    );
    let h_wait = daemon2.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_wait.data.as_ref().unwrap()["health"],
        serde_json::json!("waiting")
    );
    assert_eq!(
        h_wait.data.as_ref().unwrap()["binding_verified_this_boot"],
        false
    );
    let r_restr = daemon2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_restr.exit_code, 2);
    assert_eq!(r_restr.error_code(), Some("traffic_restricted"));
    drop(daemon2);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn oversubscribed_cli_and_ipc_zero_false_exit4_and_zero_broken_pipe() {
    let mock = SecUpstream::start();
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-s2-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let toml = format!(
        "[target]\n\
         origin = \"https://api.example.com\"\n\
         loopback_relay = \"http://{}\"\n\
         identity_path = \"/user\"\n\
         identity_pointer = \"/id\"\n\
         [target.limits]\n\
         max_connections = 8\n\
         [routes.fire]\n\
         kind = \"mutation\"\n\
         method = \"POST\"\n\
         path = \"/fire\"\n\
         body_required = [\"x\"]\n\
         body_allowed = [\"x\"]\n\
         success_statuses = [201]\n\
         response = \"json\"\n\
         receipt_pointer = \"/id\"\n",
        mock.addr
    );
    let pd = "0".repeat(64);
    std::fs::write(root.join("target.toml"), toml).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            "unbound",
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let srv_d = Arc::clone(&daemon);
    let srv = thread::spawn(move || srv_d.serve());
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !canon.agent_socket.exists() {
        thread::sleep(Duration::from_millis(15));
    }

    let (tx_in, rx_in) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    mock.push(SecAction::HoldAndRespond {
        entered: tx_in,
        release: rx_rel,
        status: 201,
        body: r#"{"id":777}"#.into(),
    });

    let barrier = Arc::new(std::sync::Barrier::new(24));
    let mut handles = Vec::new();
    for _ in 0..24 {
        let sock = canon.agent_socket.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            send_ipc_request(
                &sock,
                &AgentRequest::Call {
                    route: "fire".into(),
                    work_key: Some("s2-storm".into()),
                    params_json: r#"{"x":1}"#.into(),
                    wait_secs: 10,
                },
                256 * 1024,
                Duration::from_secs(15),
                IpcCallKind::WriteSubmission,
            )
        }));
    }

    rx_in.recv_timeout(Duration::from_secs(5)).unwrap();
    let sat_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let h = send_ipc_request(
            &canon.admin_socket,
            &AdminRequest::Health,
            256 * 1024,
            Duration::from_secs(5),
            IpcCallKind::ReadOnly,
        )
        .unwrap();
        assert_eq!(h.exit_code, 0);
        let active = h
            .data
            .as_ref()
            .and_then(|d| d["active_agent_connections"].as_u64())
            .unwrap_or(0);
        if active >= 8 || Instant::now() >= sat_deadline {
            assert_eq!(active, 8, "agent socket should reach configured saturation");
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(50));
    let _ = tx_rel.send(());

    let mut ok_count = 0usize;
    let mut limit_count = 0usize;
    for h in handles {
        let resp = h.join().unwrap().expect("oversubscribed client must get clean structured response, never BrokenPipe or Uncertain");
        match resp.exit_code {
            0 => ok_count += 1,
            2 => {
                assert_eq!(resp.error_code(), Some("connection_limit"));
                assert_eq!(resp.next, spent::ipc::NextAction::RetrySameRequest);
                limit_count += 1;
            }
            other => panic!("unexpected exit code {other} under saturation: {resp:?}"),
        }
    }
    assert_eq!(mock.hits.load(Ordering::Acquire), 1);
    assert!((1..=8).contains(&ok_count));
    assert!(limit_count >= 16);
    assert_eq!(ok_count + limit_count, 24);

    let (tx_in2, rx_in2) = mpsc::channel();
    let (tx_rel2, rx_rel2) = mpsc::channel();
    mock.push(SecAction::HoldAndRespond {
        entered: tx_in2,
        release: rx_rel2,
        status: 201,
        body: r#"{"id":778}"#.into(),
    });
    let bin = env!("CARGO_BIN_EXE_spent");
    let cli_barrier = Arc::new(std::sync::Barrier::new(24));
    let mut cli_handles = Vec::new();
    for _ in 0..24 {
        let root_str = canon.path.to_str().unwrap().to_owned();
        let b = Arc::clone(&cli_barrier);
        cli_handles.push(thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args([
                    "call",
                    "fire",
                    "--root",
                    &root_str,
                    "--work-key",
                    "s2-cli-storm",
                    "--json",
                    r#"{"x":2}"#,
                    "--wait",
                    "10",
                ])
                .output()
                .unwrap()
        }));
    }
    rx_in2.recv_timeout(Duration::from_secs(5)).unwrap();
    let cli_sat_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let h = send_ipc_request(
            &canon.admin_socket,
            &AdminRequest::Health,
            256 * 1024,
            Duration::from_secs(5),
            IpcCallKind::ReadOnly,
        )
        .unwrap();
        assert_eq!(h.exit_code, 0);
        let active = h
            .data
            .as_ref()
            .and_then(|d| d["active_agent_connections"].as_u64())
            .unwrap_or(0);
        if active >= 8 || Instant::now() >= cli_sat_deadline {
            assert_eq!(
                active, 8,
                "CLI storm should saturate configured agent connection slots"
            );
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(250));
    let _ = tx_rel2.send(());

    let mut cli_ok = 0usize;
    let mut cli_lim = 0usize;
    for ch in cli_handles {
        let out = ch.join().unwrap();
        let code = out.status.code().unwrap();
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        match code {
            0 => cli_ok += 1,
            2 => {
                assert_eq!(j["error"]["code"], "connection_limit");
                assert_eq!(j["next"], "retry_same_request");
                cli_lim += 1;
            }
            other => panic!("spurious CLI exit {other} under saturation: {j}"),
        }
    }
    assert_eq!(mock.hits.load(Ordering::Acquire), 2);
    assert_eq!(cli_ok + cli_lim, 24);
    assert!(
        cli_lim >= 8,
        "expected sustained CLI saturation, got cli_lim={cli_lim}"
    );

    daemon.request_shutdown();
    srv.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_check_reports_candid_query_param_transport_warning() {
    let bin = env!("CARGO_BIN_EXE_spent");
    let id = random_uuid_v4().unwrap();
    let root = std::env::temp_dir().join(format!("spent-s5-check-{}", &id[..8]));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cred = root.join("credential");
    std::fs::write(&cred, "QUERY_CHECK_SENTINEL_42\n").unwrap();
    std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::write(
        root.join("target.toml"),
        r#"[target]
origin = "https://api.example.com"
[target.auth]
scheme = "query_param"
credential_file = "credential"
query_param_name = "api_key"
allow_query_secret = true
[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"
"#,
    )
    .unwrap();

    let out = Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("QUERY_CHECK_SENTINEL_42"));
    let j: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(j["data"]["credential_source"], "private_file");
    assert_eq!(j["data"]["credential_transport"], "query_param_url_exposed");
    assert_eq!(j["data"]["rotation_mode"], "pause");
    assert!(
        j["data"]["credential_transport_note"]
            .as_str()
            .unwrap()
            .contains("HTTPS request URL")
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cli_check_health_next_recovery_and_lifecycle_stderr_contract() {
    use serde_json::json;
    use std::io::Write;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let st_c = Arc::clone(&stop);
    let hits_c = Arc::clone(&post_hits);
    let srv = thread::spawn(move || {
        while !st_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let (status, body) = if line.starts_with("GET /user ") {
                        ("200 OK", r#"{"id":77}"#)
                    } else if line.starts_with("GET /ping ") {
                        ("200 OK", r#"{"ok":true}"#)
                    } else if line.starts_with("POST /fire ") {
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        ("500 Internal Server Error", r#"{"err":"boom"}"#)
                    } else {
                        ("404 Not Found", r#"{}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let bin = env!("CARGO_BIN_EXE_spent");
    let id = spent::os::random_uuid_v4().unwrap();
    let root = PathBuf::from(format!("/tmp/spent-axox-{}", &id[..8]));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = format!(
        r#"[target]
origin = "https://api.axox.example"
loopback_relay = "http://{addr}"
identity_path = "/user"
identity_pointer = "/id"

[target.limits]
max_connections = 12
max_unresolved_attempts = 4

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"

[routes.fire]
kind = "mutation"
method = "POST"
path = "/fire"
body_required = ["x"]
body_allowed = ["x"]
success_statuses = [201]
response = "json"
"#
    );
    std::fs::write(root.join("target.toml"), &cfg).unwrap();
    std::fs::set_permissions(
        root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let run_cli = |args: &[&str]| -> (i32, Value) {
        let out = Command::new(bin)
            .args(["--root", root.to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        let code = out.status.code().unwrap_or(-1);
        let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "non-JSON stdout for {:?}: {e}; stdout={:?} stderr={:?}",
                args,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (code, val)
    };

    let (c755, j755) = run_cli(&["check"]);
    assert_eq!(c755, 1);
    assert_eq!(j755["contract_version"], json!(1));
    assert_eq!(j755["error"]["code"], json!("invalid_root"));
    assert_eq!(j755["next"], json!("fix_input"));
    assert_eq!(j755["data"]["guarantees"]["duplicate_fence"], json!(false));
    assert_eq!(j755["data"]["origin"], json!("https://api.axox.example"));
    let notes_755 = j755["data"]["notes"].to_string();
    assert!(!notes_755.contains("enforces duplicate-write fence"));

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (c700, j700) = run_cli(&["check"]);
    assert_eq!(c700, 0);
    assert_eq!(j700["contract_version"], json!(1));
    assert!(j700.get("error").is_none());
    assert_eq!(j700["data"]["guarantees"]["duplicate_fence"], json!(true));

    let (ci1, ji1) = run_cli(&["init"]);
    assert_eq!(ci1, 0);
    assert_eq!(ji1["data"]["lifecycle"], json!("unbound"));
    assert_eq!(ji1["next"], json!("operator_required"));

    let (ci2, ji2) = run_cli(&["init"]);
    assert_eq!(ci2, 1);
    let err_i2 = ji2["error"]["message"].as_str().unwrap();
    assert!(err_i2.contains("spent health") && err_i2.contains("spent run"));

    let (cadm_down, jadm_down) = run_cli(&["pause", "--reason", "offline"]);
    assert_eq!(cadm_down, 2);
    assert!(
        jadm_down["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no operator command was sent")
    );

    let canon = spent::os::canonicalize_root_and_check_sockets(&root).unwrap();
    let child = Command::new(bin)
        .env_remove("NOTIFY_SOCKET")
        .args(["--root", root.to_str().unwrap(), "run"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && !canon.admin_socket.exists() {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(canon.admin_socket.exists());

    let (ch_unb, jh_unb) = run_cli(&["health"]);
    assert_eq!(ch_unb, 0);
    assert_eq!(jh_unb["data"]["health"], json!("needs_operator"));
    assert_eq!(jh_unb["next"], json!("operator_required"));
    assert!(
        jh_unb["data"]["note"]
            .as_str()
            .unwrap()
            .contains("spent resume")
    );
    assert_eq!(jh_unb["data"]["active_agent_connections"], json!(0));
    assert!(jh_unb["data"]["active_admin_connections"].as_u64().unwrap() >= 1);
    assert_eq!(jh_unb["data"]["capacity"]["max_connections"], json!(12));
    assert_eq!(
        jh_unb["data"]["capacity"]["max_admin_connections"],
        json!(8)
    );

    let (cm_unb, jm_unb) = run_cli(&[
        "call",
        "fire",
        "--work-key",
        "wk-unbound-secret-1",
        "--json",
        r#"{"x":1}"#,
    ]);
    assert_eq!(cm_unb, 2);
    assert_eq!(jm_unb["error"]["code"], json!("unbound"));
    assert_eq!(jm_unb["next"], json!("operator_required"));
    assert!(jm_unb.get("retry_after").is_none());

    let (cr1, _) = run_cli(&["resume"]);
    assert_eq!(cr1, 0);
    let (cr2, _) = run_cli(&["resume"]);
    assert_eq!(cr2, 0);

    let (ch_ok, jh_ok) = run_cli(&["health"]);
    assert_eq!(ch_ok, 0);
    assert_eq!(jh_ok["data"]["health"], json!("ok"));
    assert_eq!(jh_ok["next"], json!("done"));
    assert!(jh_ok["data"].get("note").is_none());

    let (cp, _) = run_cli(&["pause", "--reason", "PRIVATE_PAUSE_REASON_8841"]);
    assert_eq!(cp, 0);

    let (cm_paused, jm_paused) = run_cli(&[
        "call",
        "fire",
        "--work-key",
        "wk-paused-1",
        "--json",
        r#"{"x":1}"#,
    ]);
    assert_eq!(cm_paused, 2);
    assert_eq!(jm_paused["error"]["code"], json!("paused"));
    assert_eq!(jm_paused["next"], json!("operator_required"));
    assert!(jm_paused.get("retry_after").is_none());

    let (ch_paused, jh_paused) = run_cli(&["health"]);
    assert_eq!(ch_paused, 0);
    assert_eq!(jh_paused["data"]["health"], json!("needs_operator"));
    assert!(
        jh_paused["data"]["note"]
            .as_str()
            .unwrap()
            .contains("pause_reason")
    );

    let (cr3, _) = run_cli(&["resume"]);
    assert_eq!(cr3, 0);

    let (ch_flag, jh_flag) = run_cli(&["call", "fire", "--work-key", "-h", "--json", r#"{"x":1}"#]);
    assert_eq!(ch_flag, 1);
    assert_eq!(jh_flag["error"]["code"], json!("invalid_arguments"));
    assert_eq!(jh_flag["next"], json!("fix_input"));
    assert_eq!(post_hits.load(Ordering::SeqCst), 0);

    let (c_bad_route, j_bad_route) = run_cli(&["call", "nope"]);
    assert_eq!(c_bad_route, 3);
    assert!(
        j_bad_route["error"]["message"]
            .as_str()
            .unwrap()
            .contains("spent capabilities")
    );

    let (c_bad_param, j_bad_param) = run_cli(&[
        "call",
        "fire",
        "--work-key",
        "wk-badparam",
        "--json",
        r#"{"wrong":1}"#,
    ]);
    assert_eq!(c_bad_param, 3);
    assert!(
        j_bad_param["error"]["message"]
            .as_str()
            .unwrap()
            .contains("spent capabilities")
    );

    let (c_unk, j_unk) = run_cli(&[
        "call",
        "fire",
        "--work-key",
        "wk-unk-500",
        "--json",
        r#"{"x":1}"#,
    ]);
    assert_eq!(c_unk, 4);
    assert_eq!(j_unk["error"]["code"], json!("outcome_unknown"));
    assert!(
        j_unk["error"]["message"]
            .as_str()
            .unwrap()
            .contains(spent::ipc::UNCERTAIN_DIRECTIVE)
    );
    let att_ref = j_unk["data"]["attempt_ref"].as_str().unwrap().to_owned();

    let (ch_unk, jh_unk) = run_cli(&["health"]);
    assert_eq!(ch_unk, 0);
    assert_eq!(jh_unk["data"]["health"], json!("needs_operator"));
    assert!(
        jh_unk["data"]["note"]
            .as_str()
            .unwrap()
            .contains("1 unresolved attempt; run `spent list --admin --unresolved`.")
    );
    let (cl_unk, jl_unk) = run_cli(&["list", "--admin", "--unresolved"]);
    assert_eq!(cl_unk, 0);
    assert_eq!(jl_unk["data"]["items"][0]["work_key"], json!("wk-unk-500"));

    let (c_ne, j_ne) = run_cli(&[
        "resolve",
        &att_ref,
        "--not-executed",
        "--reason",
        "checked_provider_logs",
        "--confirm",
    ]);
    assert_eq!(c_ne, 0);
    let ne_note = j_ne["data"]["note"].as_str().unwrap();
    assert!(ne_note.contains("Non-execution recorded. No write sent."));
    assert!(!ne_note.contains("Replacement authorized"));
    assert_eq!(post_hits.load(Ordering::SeqCst), 1);

    let (c_rep_req, j_rep_req) = run_cli(&[
        "call",
        "fire",
        "--work-key",
        "wk-unk-500",
        "--json",
        r#"{"x":1}"#,
    ]);
    assert_eq!(c_rep_req, 3);
    assert_eq!(j_rep_req["error"]["code"], json!("replacement_required"));
    assert!(
        j_rep_req["error"]["message"]
            .as_str()
            .unwrap()
            .contains("spent resolve --replace")
    );

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (ch_755, jh_755) = run_cli(&["health"]);
    assert_eq!(ch_755, 0);
    assert_eq!(jh_755["data"]["health"], json!("needs_operator"));
    assert!(
        jh_755["data"]["note"]
            .as_str()
            .unwrap()
            .contains("fails custody checks")
    );
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    // SAFETY: child.id() is our live child process; sending SIGTERM tests graceful drain logging.
    let rc1 = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc1, 0);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let events: Vec<&str> = stderr_str.lines().collect();
    assert!(
        events.contains(&"spent event=starting"),
        "stderr: {stderr_str}"
    );
    assert!(
        events.contains(&"spent event=listening lifecycle=unbound ready=false"),
        "stderr: {stderr_str}"
    );
    let lifecycle_events: Vec<&str> = events
        .iter()
        .copied()
        .filter(|l| l.starts_with("spent event=lifecycle "))
        .collect();
    assert_eq!(
        lifecycle_events,
        vec![
            "spent event=lifecycle state=running",
            "spent event=lifecycle state=paused",
            "spent event=lifecycle state=running",
        ],
        "stderr: {stderr_str}"
    );
    let drain_idx = events
        .iter()
        .position(|l| l.starts_with("spent event=draining signal=SIGTERM grace_ms="))
        .unwrap_or_else(|| panic!("missing draining event in stderr: {stderr_str}"));
    let stop_idx = events
        .iter()
        .position(|l| *l == "spent event=stopped drain=complete")
        .unwrap_or_else(|| panic!("missing stopped event in stderr: {stderr_str}"));
    assert!(
        drain_idx < stop_idx,
        "draining must precede stopped: {stderr_str}"
    );
    assert!(
        !stderr_str.contains("canonical_root="),
        "stderr: {stderr_str}"
    );
    assert!(
        !stderr_str.contains("PRIVATE_PAUSE_REASON_8841"),
        "stderr: {stderr_str}"
    );
    assert!(!stderr_str.contains("wk-"), "stderr: {stderr_str}");
    assert!(!stderr_str.contains("127.0.0.1"), "stderr: {stderr_str}");

    let home = account_home_for_uid(euid()).unwrap();
    let anchor_dir = home.join(".spent-targets");
    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let witness_raw = std::fs::read(anchor_dir.join(format!("{prefix}.witness"))).unwrap();
    let witness_json_str = std::str::from_utf8(&witness_raw[b"SPENT-WITNESS-3\n".len()..])
        .unwrap()
        .trim_end();
    let prev_witness_digest =
        spent::json_strict::sha256_hex_parts(&[b"spent.witness.v2\0", witness_json_str.as_bytes()]);

    let db = rusqlite::Connection::open(root.join("effects.sqlite3")).unwrap();
    let now_u = spent::os::now_unix_secs();
    let (bfp, pd, cur_adm, cur_cont): (String, String, i64, i64) = db
        .query_row(
            "SELECT binding_fp, policy_digest, admission_seq, continuity_seq FROM authority WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    let dummy_dig = "a".repeat(64);
    db.execute(
        "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix)
         VALUES ('w-orph', 'wk-orph-rec', 'fire', ?1, ?2, ?2, 0, ?3, 'admitted', 1, 0, ?4, ?4)",
        rusqlite::params![bfp, dummy_dig, i64::from(spent::os::euid()), now_u],
    )
    .unwrap();
    db.execute(
        "UPDATE authority SET admission_seq = ?1, continuity_seq = ?2, prev_witness_digest = ?3 WHERE id = 1",
        rusqlite::params![cur_adm + 1, cur_cont + 1, prev_witness_digest],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix)
         VALUES ('att-orph-1', 'w-orph', 0, ?1, 'admitted', '{}', '{\"x\":1}', '/fire', 'POST', ?2, 0, ?3, ?3)",
        rusqlite::params![cur_adm + 1, pd, now_u],
    )
    .unwrap();
    drop(db);

    let child2 = Command::new(bin)
        .env_remove("NOTIFY_SOCKET")
        .args(["--root", root.to_str().unwrap(), "run"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let dl2 = Instant::now() + Duration::from_secs(5);
    let mut ready2 = false;
    while Instant::now() < dl2 {
        if let Ok(resp) = send_ipc_request(
            &canon.admin_socket,
            &AdminRequest::Health,
            spent::ipc::MAX_IPC_REQUEST_BYTES,
            Duration::from_secs(2),
            IpcCallKind::ReadOnly,
        ) && resp.exit_code == 0
        {
            ready2 = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready2, "daemon2 did not become ready on admin.sock");
    // SAFETY: child2.id() is our live child process; sending SIGINT tests recovery + SIGINT logging.
    let rc2 = unsafe { libc::kill(child2.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(rc2, 0);
    let out2 = child2.wait_with_output().unwrap();
    assert_eq!(out2.status.code(), Some(0));
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("spent event=recovered marked_unknown=1"),
        "stderr2: {stderr2}"
    );
    assert!(
        stderr2.contains("spent event=listening lifecycle=running ready=true"),
        "stderr2: {stderr2}"
    );
    assert!(
        stderr2.contains("spent event=draining signal=SIGINT grace_ms="),
        "stderr2: {stderr2}"
    );
    assert!(
        stderr2.contains("spent event=stopped drain=complete"),
        "stderr2: {stderr2}"
    );

    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let home = account_home_for_uid(euid()).unwrap();
    let anchor_dir = home.join(".spent-targets");
    let prefix = &sha256_hex(canon.path.to_string_lossy().as_bytes())[..32];
    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.lock")));
    let _ = std::fs::remove_file(anchor_dir.join(format!("{prefix}.witness")));
    let _ = std::fs::remove_dir_all(&root);
}

fn wait_child_bounded(
    child: &mut std::process::Child,
    timeout: Duration,
) -> std::process::ExitStatus {
    let dl = Instant::now() + timeout;
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return st;
        }
        assert!(
            Instant::now() < dl,
            "child process did not exit within {timeout:?}"
        );
        thread::sleep(Duration::from_millis(15));
    }
}

struct ChildDropGuard(Option<std::process::Child>);

impl Drop for ChildDropGuard {
    fn drop(&mut self) {
        if let Some(mut ch) = self.0.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }
}

#[test]
fn preview_offline_parity_config_guards_and_error_contracts() {
    let bin = env!("CARGO_BIN_EXE_spent");
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-prev-{}", &id[..8]));
    std::fs::create_dir_all(&base).unwrap();
    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _base_guard = DirGuard(base.clone());

    let run_prev =
        |root: &std::path::Path, args: &[&str], stdin_bytes: Option<&[u8]>| -> (i32, Value) {
            let mut cmd = Command::new(bin);
            cmd.env_remove("SPENT_ROOT")
                .env_remove("CREDENTIALS_DIRECTORY")
                .arg("--root")
                .arg(root)
                .arg("preview")
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(if stdin_bytes.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                });
            let mut child = ChildDropGuard(Some(cmd.spawn().unwrap()));
            if let Some(bytes) = stdin_bytes {
                let mut stdin = child.0.as_mut().unwrap().stdin.take().unwrap();
                let owned = bytes.to_vec();
                thread::spawn(move || {
                    let _ = stdin.write_all(&owned);
                });
            }
            let st = wait_child_bounded(child.0.as_mut().unwrap(), Duration::from_secs(5));
            let mut stdout = Vec::new();
            child
                .0
                .as_mut()
                .unwrap()
                .stdout
                .take()
                .unwrap()
                .read_to_end(&mut stdout)
                .unwrap();
            let _ = child.0.take();
            let v: Value = serde_json::from_slice(&stdout).unwrap_or_else(|e| {
                panic!(
                    "non-JSON preview output ({e}): {:?}",
                    String::from_utf8_lossy(&stdout)
                )
            });
            (st.code().unwrap_or(-1), v)
        };
    let write_root = |name: &str, toml: &str| -> PathBuf {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("target.toml"), toml).unwrap();
        dir
    };

    let gh_root = write_root("gh", include_str!("../examples/github.toml"));
    std::fs::write(gh_root.join("credential"), "ghp_never_read_secret\n").unwrap();
    std::fs::set_permissions(
        gh_root.join("credential"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    let (rc, v) = run_prev(
        &gh_root,
        &["post_comment", "--json", r#"{"number":42,"body":"ok"}"#],
        None,
    );
    assert_eq!(rc, 0);
    assert_eq!(v["data"]["dry_run"], true);
    assert_eq!(v["data"]["method"], "POST");
    assert_eq!(
        v["data"]["url"],
        "https://api.github.com/repos/OWNER/REPO/issues/42/comments"
    );
    assert_eq!(v["data"]["headers"]["Authorization"], "Bearer <redacted>");
    assert_eq!(v["data"]["headers"]["Content-Type"], "application/json");
    assert_eq!(v["data"]["body_encoding"], "json");
    assert_eq!(v["data"]["body"], r#"{"body":"ok"}"#);
    assert!(v["data"].get("guarantee").is_none() && v["data"].get("receipt_pointer").is_none());
    assert!(!v.to_string().contains("ghp_never_read_secret"));

    let (rc_r, v_r) = run_prev(&gh_root, &["get_issue", "--json", r#"{"number":7}"#], None);
    assert_eq!(rc_r, 0);
    assert_eq!(v_r["data"]["body"], Value::Null);
    assert!(v_r["data"]["headers"].get("Content-Type").is_none());

    let (rc_dw, v_dw) = run_prev(
        &gh_root,
        &[
            "dispatch_workflow",
            "--json",
            r#"{"workflow_id":9,"ref":"main","inputs":{"env":"prod"}}"#,
        ],
        None,
    );
    assert_eq!(rc_dw, 0);
    assert_eq!(
        v_dw["data"]["body"],
        r#"{"inputs":{"env":"prod"},"ref":"main"}"#
    );

    let (rc_unk, v_unk) = run_prev(&gh_root, &["missing_route"], None);
    assert_eq!(
        (rc_unk, v_unk["error"]["code"].as_str()),
        (1, Some("unknown_route"))
    );
    let (rc_badp, v_badp) = run_prev(
        &gh_root,
        &["get_issue", "--json", r#"{"number":1,"extra":2}"#],
        None,
    );
    assert_eq!(
        (rc_badp, v_badp["error"]["code"].as_str()),
        (1, Some("invalid_request"))
    );
    let err_txt = v_badp["error"]["message"].as_str().unwrap();
    assert!(err_txt.contains("target.toml") && !err_txt.contains("spent capabilities"));
    assert_eq!(
        run_prev(&gh_root, &["post_comment", "--work-key", "k1"], None).0,
        1
    );
    assert_eq!(run_prev(&gh_root, &["post_comment", "--wait=0"], None).0, 1);

    let st_root = write_root("stripe", include_str!("../examples/stripe.toml"));
    let (rc_st, v_st) = run_prev(
        &st_root,
        &["create_payment_intent", "--stdin"],
        Some(br#"{"amount":2500,"currency":"usd","metadata[order_id]":"order-42"}"#),
    );
    assert_eq!(rc_st, 0);
    assert_eq!(v_st["data"]["headers"]["Authorization"], "Basic <redacted>");
    assert_eq!(
        v_st["data"]["headers"]["Content-Type"],
        "application/x-www-form-urlencoded"
    );
    assert_eq!(
        v_st["data"]["headers"]["Idempotency-Key"],
        "<derived-at-dispatch>"
    );
    assert_eq!(
        v_st["data"]["body"],
        "amount=2500&currency=usd&metadata%5Border_id%5D=order-42"
    );

    let mut exact_1m = b"{\"limit\":5}".to_vec();
    exact_1m.resize(1024 * 1024, b' ');
    let (rc_1m, v_1m) = run_prev(
        &st_root,
        &["list_payment_intents", "--stdin"],
        Some(&exact_1m),
    );
    assert_eq!(rc_1m, 0);
    assert_eq!(
        v_1m["data"]["url"],
        "https://api.stripe.com/v1/payment_intents?limit=5"
    );
    let too_big = vec![b' '; 1024 * 1024 + 1];
    assert_eq!(
        run_prev(
            &st_root,
            &["list_payment_intents", "--stdin"],
            Some(&too_big)
        )
        .1["error"]["code"],
        "invalid_input"
    );
    assert_eq!(
        run_prev(
            &st_root,
            &["list_payment_intents", "--stdin"],
            Some(&[0xff, 0xfe])
        )
        .1["error"]["code"],
        "invalid_input"
    );

    let qp_root = write_root(
        "qp",
        "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\nsystemd_credential = \"tok\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n[routes.del]\nkind = \"mutation\"\nmethod = \"DELETE\"\npath = \"/items/{id}\"\npath_params = { id = \"positive_integer\" }\nbody_encoding = \"none\"\nsuccess_statuses = [204]\nresponse = \"empty\"\n[routes.del.query_params]\nforce = \"boolean\"\n[routes.del.lookup]\npath = \"/events\"\ncorrelation_header = \"X-Corr\"\nmatch_attempt_ref_pointer = \"/ref\"\nexecution_id_pointer = \"/id\"\n",
    );
    let (rc_qp1, v_qp1) = run_prev(&qp_root, &["del", "--json", r#"{"id":5}"#], None);
    assert_eq!(rc_qp1, 0);
    assert_eq!(
        v_qp1["data"]["url"],
        "https://api.example.com/items/5?api_key=<redacted>"
    );
    assert_eq!(
        v_qp1["data"]["headers"]["X-Corr"],
        "<attempt-ref-at-dispatch>"
    );
    assert!(
        v_qp1["data"]["headers"].get("Content-Type").is_none()
            && v_qp1["data"]["headers"].get("Authorization").is_none()
    );
    assert!(
        v_qp1["data"]["credential_transport_note"]
            .as_str()
            .is_some()
    );
    assert_eq!(
        run_prev(
            &qp_root,
            &["del", "--json", r#"{"id":5,"force":true}"#],
            None
        )
        .1["data"]["url"],
        "https://api.example.com/items/5?force=true&api_key=<redacted>"
    );

    let relay_name = "a".repeat(95);
    let relay_root = write_root(
        &relay_name,
        "[target]\norigin = \"https://api.example.com\"\nloopback_relay = \"http://127.0.0.1:18080\"\n[routes.ping]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
    );
    let (rc_rel, v_rel) = run_prev(&relay_root, &["ping"], None);
    assert_eq!(rc_rel, 0);
    assert_eq!(v_rel["data"]["url"], "http://127.0.0.1:18080/ping");
    assert!(v_rel["data"]["headers"].get("Authorization").is_none());

    let hdr_root = write_root(
        "hdr",
        "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"header\"\nheader = \"X-Api-Key\"\nprefix = \"\"\ncredential_file = \"credential\"\n[routes.ping]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
    );
    assert_eq!(
        run_prev(&hdr_root, &["ping"], None).1["data"]["headers"]["X-Api-Key"],
        "<redacted>"
    );

    let sym_root = base.join("sym");
    std::fs::create_dir_all(&sym_root).unwrap();
    symlink(hdr_root.join("target.toml"), sym_root.join("target.toml")).unwrap();
    assert_eq!(
        run_prev(&sym_root, &["ping"], None).1["error"]["code"],
        "config_error"
    );

    let fifo_root = base.join("fifo");
    std::fs::create_dir_all(&fifo_root).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(fifo_root.join("target.toml"))
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        run_prev(&fifo_root, &["ping"], None).1["error"]["code"],
        "config_error"
    );

    let big_root = base.join("big");
    std::fs::create_dir_all(&big_root).unwrap();
    std::fs::write(big_root.join("target.toml"), vec![b'#'; 1024 * 1024 + 10]).unwrap();
    assert_eq!(
        run_prev(&big_root, &["ping"], None).1["error"]["code"],
        "config_error"
    );

    for bad_root in [&sym_root, &fifo_root, &big_root] {
        for sub in ["init", "check"] {
            let out = Command::new(bin)
                .args(["--root", bad_root.to_str().unwrap(), sub])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(1), "{sub} on {bad_root:?}");
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(v["error"]["code"], "config_error", "{sub} on {bad_root:?}");
        }
        let canon = canonicalize_root_and_check_sockets(bad_root).unwrap();
        assert!(
            spent::daemon::TargetDaemon::open_local(canon, None).is_err(),
            "open_local must reject {bad_root:?}"
        );
    }

    let empty_root = base.join("empty");
    std::fs::create_dir_all(&empty_root).unwrap();
    assert_eq!(
        run_prev(&empty_root, &["ping"], None).1["error"]["code"],
        "config_error"
    );
    let _ = std::fs::set_permissions(
        gh_root.join("credential"),
        std::fs::Permissions::from_mode(0o600),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_notify_socket_readiness_stopping_and_failure_cleanup() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram};

    let bin = env!("CARGO_BIN_EXE_spent");
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-ntf-{}", &id[..8]));
    let root = base.join("r");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        root.join("target.toml"),
        "[target]\norigin = \"https://api.example.com\"\nloopback_relay = \"http://127.0.0.1:1\"\n[routes.ping]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
    )
    .unwrap();
    std::fs::set_permissions(
        root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let home = account_home_for_uid(euid()).unwrap();
    let anchor_dir = home.join(".spent-targets");
    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    struct NotifyCleanup(PathBuf, PathBuf, String);
    impl Drop for NotifyCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.1.join(format!("{}.lock", self.2)));
            let _ = std::fs::remove_file(self.1.join(format!("{}.witness", self.2)));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = NotifyCleanup(base.clone(), anchor_dir, prefix);

    assert_eq!(
        Command::new(bin)
            .args(["--root", root.to_str().unwrap(), "init"])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );

    let check_unbound_health = |deadline: Instant| -> bool {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        let mut hguard = ChildDropGuard(Some(
            Command::new(bin)
                .args(["--root", root.to_str().unwrap(), "health"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        let st = wait_child_bounded(hguard.0.as_mut().unwrap(), rem);
        let mut stdout = Vec::new();
        hguard
            .0
            .as_mut()
            .unwrap()
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        let _ = hguard.0.take();
        if st.code() != Some(0) {
            return false;
        }
        let hv: Value = serde_json::from_slice(&stdout).unwrap();
        hv["data"]["health"] == "needs_operator" && hv["data"]["lifecycle"] == "unbound"
    };

    let check_notify_cycle = |sock: &UnixDatagram, notify_val: &str| {
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut guard = ChildDropGuard(Some(
            Command::new(bin)
                .env("NOTIFY_SOCKET", notify_val)
                .args(["--root", root.to_str().unwrap(), "run"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        let mut buf = [0u8; 64];
        let n = sock
            .recv(&mut buf)
            .expect("did not receive READY=1 datagram");
        assert_eq!(&buf[..n], b"READY=1\n");
        assert!(
            check_unbound_health(Instant::now() + Duration::from_secs(5)),
            "immediate zero-sleep health failed after READY=1"
        );

        let pid = guard.0.as_ref().unwrap().id().to_string();
        assert!(
            Command::new("/bin/kill")
                .args(["-TERM", &pid])
                .status()
                .unwrap()
                .success()
        );
        let n2 = sock
            .recv(&mut buf)
            .expect("did not receive STOPPING=1 datagram");
        assert_eq!(&buf[..n2], b"STOPPING=1\n");
        assert_eq!(
            wait_child_bounded(guard.0.as_mut().unwrap(), Duration::from_secs(5)).code(),
            Some(0)
        );
        let _ = guard.0.take();
    };

    let fs_notify = base.join("notify.sock");
    let fs_sock = UnixDatagram::bind(&fs_notify).unwrap();
    check_notify_cycle(&fs_sock, fs_notify.to_str().unwrap());
    drop(fs_sock);

    let abs_name = format!("spent-notify-{}-{}", std::process::id(), &id[..8]);
    let abs_addr = UnixSocketAddr::from_abstract_name(abs_name.as_bytes()).unwrap();
    let abs_sock = UnixDatagram::bind_addr(&abs_addr).unwrap();
    check_notify_cycle(&abs_sock, &format!("@{abs_name}"));
    drop(abs_sock);

    let missing = base.join("missing-notify.sock");
    for bad in ["", "relative/sock", "@", missing.to_str().unwrap()] {
        let mut g = ChildDropGuard(Some(
            Command::new(bin)
                .env("NOTIFY_SOCKET", bad)
                .args(["--root", root.to_str().unwrap(), "run"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        assert_eq!(
            wait_child_bounded(g.0.as_mut().unwrap(), Duration::from_secs(5)).code(),
            Some(1)
        );
        let _ = g.0.take();
        assert!(!canon.agent_socket.exists() && !canon.admin_socket.exists());
    }

    let mut ok_guard = ChildDropGuard(Some(
        Command::new(bin)
            .env_remove("NOTIFY_SOCKET")
            .args(["--root", root.to_str().unwrap(), "run"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    ));
    let dl = Instant::now() + Duration::from_secs(5);
    let mut recovered = false;
    while Instant::now() < dl {
        if check_unbound_health(dl) {
            recovered = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        recovered,
        "restarted daemon did not serve healthy unbound status"
    );
    let pid = ok_guard.0.as_ref().unwrap().id().to_string();
    assert!(
        Command::new("/bin/kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        wait_child_bounded(ok_guard.0.as_mut().unwrap(), Duration::from_secs(5)).code(),
        Some(0)
    );
    let _ = ok_guard.0.take();
}

#[test]
fn approval_custody_cli_privacy_stderr_hygiene_and_capacity() {
    use spent::ipc::AdminListScope;
    use spent::os::{egid, lchown_gid};

    let groups_out = Command::new("id").arg("-G").output().unwrap();
    let my_gid = egid();
    let alt_gid = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("need supplementary group");

    let bin = env!("CARGO_BIN_EXE_spent");
    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let mock = SecUpstream::start();
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-app-sec-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&anchor).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();

    let cfg_app = format!(
        r#"[target]
origin = "https://api.example.com"
loopback_relay = "http://{addr}"
operator_uid = {op_uid}

[allowance.admissions]
limit = 100

[allowance.sum]
field = "amount"
unit_field = "currency"
unit_value = "usd"
limit = 500000

[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_required = ["amount", "currency", "order_id"]
body_allowed = ["amount", "currency", "order_id"]
work_key_template = "pay:{{order_id}}"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.pay.body_bounds]
amount = {{ min_int = 1, max_int = 10000 }}
currency = {{ enum = ["usd"] }}
order_id = {{ max_bytes = 64 }}

[routes.pay.approval]
above = {{ field = "amount", value = 500 }}
ttl_secs = 600
"#,
        addr = mock.addr
    );
    std::fs::write(root.join("target.toml"), &cfg_app).unwrap();
    std::fs::set_permissions(
        root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let out_chk_0700 = Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(out_chk_0700.status.code(), Some(1));
    let v_chk: Value = serde_json::from_slice(&out_chk_0700.stdout).unwrap();
    assert_eq!(v_chk["error"]["code"], "config_error");
    assert_eq!(
        v_chk["data"]["reason"],
        "approval_requires_distinct_agent_uid"
    );

    let out_init_0700 = Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert_eq!(out_init_0700.status.code(), Some(1));
    assert!(
        !root.join("effects.sqlite3").exists(),
        "failed init must create zero durable files"
    );

    let out_prev = Command::new(bin)
        .args([
            "--root",
            root.to_str().unwrap(),
            "preview",
            "pay",
            "--work-key",
            "pay:ord-1",
            "--json",
            r#"{"amount":800,"currency":"usd","order_id":"ord-1"}"#,
        ])
        .output()
        .unwrap();
    assert_eq!(out_prev.status.code(), Some(0));
    let v_prev: Value = serde_json::from_slice(&out_prev.stdout).unwrap();
    assert_eq!(v_prev["data"]["work_key_validation"], "matched");
    assert_eq!(v_prev["data"]["approval"]["required"], true);
    assert_eq!(v_prev["data"]["approval"]["ttl_secs"], 600);
    assert_eq!(v_prev["data"]["allowance"]["sum"]["debit"], 800);

    let out_prev_bad = Command::new(bin)
        .args([
            "--root",
            root.to_str().unwrap(),
            "preview",
            "pay",
            "--work-key",
            "pay:wrong",
            "--json",
            r#"{"amount":800,"currency":"usd","order_id":"ord-1"}"#,
        ])
        .output()
        .unwrap();
    assert_eq!(out_prev_bad.status.code(), Some(1));
    let v_prev_bad: Value = serde_json::from_slice(&out_prev_bad.stdout).unwrap();
    assert_eq!(v_prev_bad["error"]["code"], "work_key_mismatch");

    lchown_gid(&root, alt_gid).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o710)).unwrap();

    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            "unbound",
            &pd,
            Some(spent::storage::SumDomainSpec::BodyField {
                field: "amount",
                unit_field: "currency",
                unit_value: "usd",
            }),
            Some(&anchor),
        )
        .unwrap(),
    );
    std::fs::set_permissions(
        root.join("effects.sqlite3"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        TargetDaemon::open(canon.clone(), Some(&anchor))
            .err()
            .is_some_and(|e| e.contains("approval_requires_distinct_agent_uid"))
    );
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();

    let d = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );

    let mut refs = Vec::new();
    for i in 0..64usize {
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some(format!("pay:cap-{i}")),
                params_json: format!(r#"{{"amount":600,"currency":"usd","order_id":"cap-{i}"}}"#),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 2, "slot {i} failed: {r:?}");
        refs.push(
            r.data.as_ref().unwrap()["approval_ref"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let h_sat = d.handle_admin_request(op_uid, AdminRequest::Health);
    assert_eq!(
        h_sat.data.as_ref().unwrap()["health"],
        serde_json::json!("needs_operator")
    );
    assert_eq!(
        h_sat.data.as_ref().unwrap()["approvals"]["pending"]["count"],
        64
    );

    let over = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:cap-64".into()),
            params_json: r#"{"amount":600,"currency":"usd","order_id":"cap-64"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(over.exit_code, 3);
    assert_eq!(over.error_code(), Some("approval_capacity_exceeded"));

    let denied_ref = refs.pop().unwrap();
    let d_resp = d.handle_admin_request(
        op_uid,
        AdminRequest::Deny {
            approval_ref: denied_ref,
            reason: "secret-operator-note".into(),
        },
    );
    assert_eq!(d_resp.exit_code, 0);

    let after_deny = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:cap-64".into()),
            params_json: r#"{"amount":600,"currency":"usd","order_id":"cap-64"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(after_deny.exit_code, 2);
    assert_eq!(after_deny.error_code(), Some("approval_pending"));

    let list_p = d.handle_admin_request(
        op_uid,
        AdminRequest::List {
            route: Some("pay".into()),
            since_unix: None,
            limit: Some(200),
            cursor: None,
            scope: AdminListScope::PendingApprovals,
        },
    );
    assert_eq!(list_p.exit_code, 0);
    assert_eq!(
        list_p.data.as_ref().unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        64
    );

    drop(d);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn clean_break_negative_matrix_and_tamper_defenses() {
    use spent::ipc::{
        AdmissionCode, FrameError, decode_admin_request, decode_agent_request,
        decode_server_preface, encode_server_preface,
    };

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-cb-neg-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let legacy_toml = "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
    std::fs::write(root.join("target.toml"), legacy_toml).unwrap();
    let bin = env!("CARGO_BIN_EXE_spent");
    let leg_chk = Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(leg_chk.status.code(), Some(1));
    let leg_v: Value = serde_json::from_slice(&leg_chk.stdout).unwrap();
    assert_eq!(leg_v["error"]["code"], "config_error");

    let mut v3_preface = encode_server_preface(AdmissionCode::Ready, 4096);
    v3_preface[4] = 3;
    assert!(matches!(
        decode_server_preface(v3_preface),
        Err(FrameError::UnsupportedProtocolVersion {
            found: 3,
            expected: 4
        })
    ));

    assert!(decode_agent_request(br#"{"op":"capabilities","bogus":1}"#).is_err());
    assert!(decode_admin_request(br#"{"op":"health","bogus":1}"#).is_err());

    let cfg_str = "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
    let pd = "0".repeat(64);
    std::fs::write(root.join("target.toml"), cfg_str).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            "none",
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );

    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let witness_path = anchor.join(format!("{prefix}.witness"));
    let orig_witness = std::fs::read(&witness_path).unwrap();

    for bad_witness in [
        b"{\"authority_uuid\":\"old\"}\n".as_slice(),
        b"SPENT-WITNESS-1\n{}\n".as_slice(),
        b"SPENT-WITNESS-2\n{}\n".as_slice(),
        b"SPENT-WITNESS-3".as_slice(),
    ] {
        std::fs::write(&witness_path, bad_witness).unwrap();
        let err = AuthorityStore::open_existing(&canon.path, Some(&anchor))
            .err()
            .expect("bad witness must fail");
        assert!(
            err.contains("witness") || err.contains("header"),
            "unexpected error for bad witness: {err}"
        );
    }

    std::fs::write(&witness_path, &orig_witness).unwrap();
    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let bad_prev = "1".repeat(64);
        db.execute(
            "UPDATE authority SET continuity_seq = 1, prev_witness_digest = ?1 WHERE id = 1",
            rusqlite::params![bad_prev],
        )
        .unwrap();
    }
    let forged_err = AuthorityStore::open_existing(&canon.path, Some(&anchor))
        .err()
        .expect("forged witness must fail");
    assert!(
        forged_err.contains("witness continuity mismatch"),
        "forged 1-step witness must fail: {forged_err}"
    );

    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        db.execute(
            "UPDATE authority SET continuity_seq = 0, prev_witness_digest = NULL WHERE id = 1",
            [],
        )
        .unwrap();
        let dummy_hex = "a".repeat(64);
        db.execute(
            "INSERT INTO approvals (approval_ref, work_key, route, caller_uid, params_digest, policy_digest, frozen_request_digest, frozen_request_json, state, created_at_unix, expires_at_unix)
             VALUES ('apr-tamper', 'wk-t', 'r', 1000, ?1, ?1, ?1, '{}', 'pending', 100, 200)",
            rusqlite::params![dummy_hex],
        )
        .unwrap();
    }
    let tamper_err = AuthorityStore::open_existing(&canon.path, Some(&anchor))
        .err()
        .expect("tampered approval must fail");
    assert!(
        tamper_err.contains("invariant") || tamper_err.contains("FrozenRequest"),
        "tampered approval row must fail startup verification: {tamper_err}"
    );

    let mock = SecUpstream::start();
    let (b2, r2, a2) = make_sec_target(mock.addr, "", None);
    let c2 = canonicalize_root_and_check_sockets(&r2).unwrap();
    let d2 = TargetDaemon::open(c2.clone(), Some(&a2)).unwrap();
    let d2_srv = Arc::clone(&d2);
    let srv_h = thread::spawn(move || {
        let _ = d2_srv.serve();
    });
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && !c2.agent_socket.exists() {
        thread::sleep(Duration::from_millis(15));
    }
    let mut sock = UnixStream::connect(&c2.agent_socket).unwrap();
    let pref =
        spent::ipc::read_preface(&mut sock, Instant::now() + Duration::from_secs(3)).unwrap();
    assert!(matches!(pref, spent::ipc::ServerPreface::Ready { .. }));
    let payload = br#"{"op":"capabilities"}"#;
    let mut bad_frame = Vec::new();
    bad_frame.extend_from_slice(b"SPQ2");
    bad_frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bad_frame.extend_from_slice(payload);
    sock.write_all(&bad_frame).unwrap();
    let mut reply_buf = [0u8; 64];
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let n = sock.read(&mut reply_buf).unwrap_or(0);
    assert_eq!(
        n, 0,
        "legacy SPQ2 request magic must fail closed without reply"
    );
    assert_eq!(mock.hits.load(Ordering::Acquire), 0);
    d2.request_shutdown();
    let _ = srv_h.join();

    let _ = std::fs::remove_dir_all(&b2);
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn real_distinct_uid_so_peercred_approval_flow() {
    if !Command::new("sudo")
        .args(["-n", "setpriv", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return;
    }
    let nobody_uid: u32 = String::from_utf8_lossy(
        &Command::new("id")
            .args(["-u", "nobody"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .parse()
    .unwrap();
    let op_uid = euid();
    let my_gid = spent::os::egid();
    let groups_out = Command::new("id").arg("-G").output().unwrap();
    let Some(agent_gid) = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid && g != 0)
    else {
        return;
    };
    if op_uid == 0 || op_uid == nobody_uid {
        return;
    }

    let mock = SecUpstream::start();
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-linux-uid-{}", &id[..8]));
    let root = base.join("r");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();

    let toml = format!(
        r#"[target]
origin = "https://api.example.com"
loopback_relay = "http://{addr}"
operator_uid = {op_uid}

[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_required = ["amount"]
body_allowed = ["amount"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.pay.body_bounds]
amount = {{ min_int = 1, max_int = 10000 }}

[routes.pay.approval]
above = {{ field = "amount", value = 500 }}
ttl_secs = 600
"#,
        addr = mock.addr
    );
    std::fs::write(root.join("target.toml"), &toml).unwrap();
    std::fs::set_permissions(
        root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    spent::os::lchown_gid(&root, agent_gid).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o710)).unwrap();

    let bin = env!("CARGO_BIN_EXE_spent");
    let agent_bin = base.join("spent");
    std::fs::copy(bin, &agent_bin).unwrap();
    std::fs::set_permissions(&agent_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let chk = Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(chk.status.code(), Some(0));
    let init = Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let mut daemon = ChildDropGuard(Some(
        Command::new(bin)
            .env_remove("NOTIFY_SOCKET")
            .args(["--root", root.to_str().unwrap(), "run"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        if send_ipc_request(
            &canon.admin_socket,
            &AdminRequest::Health,
            spent::ipc::MAX_IPC_REQUEST_BYTES,
            Duration::from_secs(1),
            IpcCallKind::ReadOnly,
        )
        .is_ok()
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let res = Command::new(bin)
        .args(["--root", root.to_str().unwrap(), "resume"])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0));

    let reuid_flag = format!("--reuid={nobody_uid}");
    let regid_flag = format!("--regid={agent_gid}");
    let agent_out = Command::new("sudo")
        .args([
            "-n",
            "setpriv",
            &reuid_flag,
            &regid_flag,
            "--clear-groups",
            agent_bin.to_str().unwrap(),
            "--root",
            root.to_str().unwrap(),
            "call",
            "pay",
            "--work-key",
            "linux-uid-wk-1",
            "--json",
            r#"{"amount":900}"#,
        ])
        .output()
        .unwrap();
    assert_eq!(
        agent_out.status.code(),
        Some(2),
        "nobody call failed: stdout={} stderr={}",
        String::from_utf8_lossy(&agent_out.stdout),
        String::from_utf8_lossy(&agent_out.stderr)
    );
    let av: Value = serde_json::from_slice(&agent_out.stdout).unwrap();
    assert_eq!(av["error"]["code"], "approval_pending");
    let aref = av["data"]["approval_ref"].as_str().unwrap().to_owned();

    let nobody_admin = Command::new("sudo")
        .args([
            "-n",
            "setpriv",
            &reuid_flag,
            &regid_flag,
            "--clear-groups",
            agent_bin.to_str().unwrap(),
            "--root",
            root.to_str().unwrap(),
            "approve",
            &aref,
            "--confirm",
        ])
        .output()
        .unwrap();
    assert_ne!(nobody_admin.status.code(), Some(0));

    mock.push(SecAction::CommitAndRespond {
        status: 201,
        headers: vec![],
        body: r#"{"id":9001}"#.into(),
        acceptance_id: "acc-9001".into(),
        receipt_id: 9001,
    });
    let op_app = Command::new(bin)
        .args([
            "--root",
            root.to_str().unwrap(),
            "approve",
            &aref,
            "--confirm",
            "--wait",
            "5",
        ])
        .output()
        .unwrap();
    assert_eq!(
        op_app.status.code(),
        Some(0),
        "operator approve failed: {}",
        String::from_utf8_lossy(&op_app.stdout)
    );
    assert_eq!(mock.hits.load(Ordering::Acquire), 1);

    let pid = daemon.0.as_ref().unwrap().id().to_string();
    let _ = Command::new("/bin/kill").args(["-TERM", &pid]).status();
    let out_d = daemon.0.take().unwrap().wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out_d.stderr);
    assert!(stderr.contains(&format!(
        "spent event=approval_pending approval_ref={aref} route=pay"
    )));
    assert!(!stderr.contains("linux-uid-wk-1"));

    let home = spent::os::account_home_for_uid(op_uid).unwrap();
    let prefix = sha256_hex(canon.path.to_string_lossy().as_bytes())[..32].to_owned();
    let _ = std::fs::remove_file(home.join(".spent-targets").join(format!("{prefix}.lock")));
    let _ = std::fs::remove_file(
        home.join(".spent-targets")
            .join(format!("{prefix}.witness")),
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn hostile_wire_refusal_strictness_and_witness_fault() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut_hits = Arc::new(AtomicUsize::new(0));
    let raw_replies: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let stop_c = Arc::clone(&stop);
    let hits_c = Arc::clone(&mut_hits);
    let replies_c = Arc::clone(&raw_replies);
    listener.set_nonblocking(true).unwrap();
    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let hits_t = Arc::clone(&hits_c);
                    let replies_t = Arc::clone(&replies_c);
                    thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                        let Some((first_line, _)) = read_req(&mut sock) else {
                            return;
                        };
                        if first_line.starts_with("GET /user ") {
                            let body = r#"{"id":"acct-w4"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
                            return;
                        }
                        hits_t.fetch_add(1, Ordering::AcqRel);
                        if let Some(raw) = replies_t.lock().unwrap().pop_front() {
                            let _ = sock.write_all(&raw);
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

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-hostile-wire-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let cfg_str = format!(
        r#"[target]
origin = "https://api.example.test"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{addr}"

[target.limits]
max_unresolved_attempts = 32

[routes.pay]
kind = "mutation"
method = "POST"
path = "/v1/pay"
body_allowed = ["amount"]
body_required = ["amount"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.pay.refusal]
statuses = [402]
[routes.pay.refusal.assert_json]
"/error/type" = "card_error"
"/error/payment_intent/status" = "requires_payment_method"
"/error/payment_intent/amount_received" = 0
"#
    );
    std::fs::write(root.join("target.toml"), &cfg_str).unwrap();
    std::fs::set_permissions(
        root.join("target.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let pd = "0".repeat(64);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.test",
            "none",
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );

    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let resume = daemon.handle_admin_request(euid(), AdminRequest::Resume);
    assert_eq!(resume.exit_code, 0, "resume failed: {resume:?}");

    let hostile_cases: [(&str, Vec<u8>); 6] = [
        (
            "wk-307",
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://evil.example.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ),
        (
            "wk-308",
            b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://evil.example.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ),
        (
            "wk-gzip",
            b"HTTP/1.1 201 Created\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"id\":\"x\"}".to_vec(),
        ),
        (
            "wk-402-partial",
            b"HTTP/1.1 402 Payment Required\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"error\":{\"type\":\"card_error\"}}".to_vec(),
        ),
        (
            "wk-402-dupkey",
            {
                let b = br#"{"error":{"type":"card_error","payment_intent":{"status":"requires_payment_method","amount_received":50,"amount_received":0}}}"#;
                format!(
                    "HTTP/1.1 402 Payment Required\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    b.len()
                )
                .into_bytes()
                .into_iter()
                .chain(b.iter().copied())
                .collect()
            },
        ),
        (
            "wk-402-trunc-rst",
            b"HTTP/1.1 402 Payment Required\r\nContent-Length: 200\r\nConnection: close\r\n\r\n{\"error\":{\"type\":\"card_error\"".to_vec(),
        ),
    ];
    for (wk, raw) in hostile_cases {
        raw_replies.lock().unwrap().push_back(raw);
        let r = daemon.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some(wk.into()),
                params_json: r#"{"amount":100}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(
            r.exit_code, 4,
            "hostile wire case '{wk}' must settle outcome_unknown (exit 4): {r:?}"
        );
    }

    let valid_402 = br#"{"error":{"type":"card_error","payment_intent":{"status":"requires_payment_method","amount_received":0}}}"#;
    raw_replies.lock().unwrap().push_back(
        format!(
            "HTTP/1.1 402 Payment Required\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            valid_402.len()
        )
        .into_bytes()
        .into_iter()
        .chain(valid_402.iter().copied())
        .collect(),
    );
    let hits_before_402 = mut_hits.load(Ordering::Acquire);
    let ref_first = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-402-valid".into()),
            params_json: r#"{"amount":100}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(ref_first.exit_code, 3);
    assert_eq!(ref_first.error_code(), Some("upstream_refused"));
    assert_eq!(
        ref_first.data.as_ref().unwrap()["replayed"],
        serde_json::json!(false)
    );
    let ref_replay = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-402-valid".into()),
            params_json: r#"{"amount":100}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(ref_replay.exit_code, 3);
    assert_eq!(ref_replay.error_code(), Some("upstream_refused"));
    assert_eq!(
        ref_replay.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );
    assert_eq!(mut_hits.load(Ordering::Acquire), hits_before_402 + 1);

    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o500)).unwrap();
    let hits_before_ro = mut_hits.load(Ordering::Acquire);
    let ro_resp = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-witness-ro".into()),
            params_json: r#"{"amount":100}"#.into(),
            wait_secs: 2,
        },
    );
    assert_eq!(
        ro_resp.exit_code, 4,
        "witness publication failure must fail closed with exit 4: {ro_resp:?}"
    );
    assert_eq!(mut_hits.load(Ordering::Acquire), hits_before_ro);
    let h_fault = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_fault.data.as_ref().unwrap()["health"],
        serde_json::json!("needs_operator")
    );
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();

    drop(daemon);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = std::fs::remove_dir_all(&base);
}
