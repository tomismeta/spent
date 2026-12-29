use spent::daemon::TargetDaemon;
use spent::ipc::{AdminRequest, AgentRequest, IpcCallKind, UNCERTAIN_DIRECTIVE, send_ipc_request};
use spent::os::{canonicalize_root_and_check_sockets, euid, now_unix_secs, random_uuid_v4};
use spent::storage::AuthorityStore;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

enum MockAction {
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    DropAfterRead,
}

struct RecordedRequest {
    first_line: String,
    headers: String,
    body: Vec<u8>,
    idem_key: Option<String>,
}

struct MockUpstream {
    addr: SocketAddr,
    physical_requests: Arc<AtomicUsize>,
    committed_effects: Arc<AtomicUsize>,
    recorded_mutations: Arc<Mutex<Vec<RecordedRequest>>>,
    recorded_all: Arc<Mutex<Vec<RecordedRequest>>>,
    identity_hits: Arc<AtomicUsize>,
    actions: Arc<Mutex<VecDeque<MockAction>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

fn read_full_http_request(sock: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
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

impl MockUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let physical_requests = Arc::new(AtomicUsize::new(0));
        let committed_effects = Arc::new(AtomicUsize::new(0));
        let recorded_mutations = Arc::new(Mutex::new(Vec::new()));
        let recorded_all = Arc::new(Mutex::new(Vec::new()));
        let identity_hits = Arc::new(AtomicUsize::new(0));
        let actions: Arc<Mutex<VecDeque<MockAction>>> = Arc::new(Mutex::new(VecDeque::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let pr = Arc::clone(&physical_requests);
        let ce = Arc::clone(&committed_effects);
        let rm = Arc::clone(&recorded_mutations);
        let ra = Arc::clone(&recorded_all);
        let ih = Arc::clone(&identity_hits);
        let acts = Arc::clone(&actions);
        let st = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let Some((first_line, head, body)) = read_full_http_request(&mut sock)
                        else {
                            continue;
                        };
                        let idem_key = head.lines().find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("idempotency-key")
                                .then(|| v.trim().to_owned())
                        });
                        if !first_line.starts_with("GET /user ") {
                            ra.lock().unwrap().push(RecordedRequest {
                                first_line: first_line.clone(),
                                headers: head.clone(),
                                body: body.clone(),
                                idem_key: idem_key.clone(),
                            });
                        }
                        let is_mut = first_line.starts_with("POST ")
                            || first_line.starts_with("PUT ")
                            || first_line.starts_with("PATCH ")
                            || first_line.starts_with("DELETE ");
                        if is_mut {
                            pr.fetch_add(1, Ordering::AcqRel);
                            rm.lock().unwrap().push(RecordedRequest {
                                first_line: first_line.clone(),
                                headers: head.clone(),
                                body: body.clone(),
                                idem_key,
                            });
                        }

                        if first_line.starts_with("GET /user ") {
                            ih.fetch_add(1, Ordering::AcqRel);
                            let body = r#"{"id":777}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes());
                            continue;
                        }

                        let action =
                            acts.lock()
                                .unwrap()
                                .pop_front()
                                .unwrap_or(MockAction::Respond {
                                    status: 201,
                                    headers: vec![],
                                    body: r#"{"id":101}"#.into(),
                                });

                        match action {
                            MockAction::DropAfterRead => {
                                if is_mut {
                                    ce.fetch_add(1, Ordering::AcqRel);
                                }
                                drop(sock);
                            }
                            MockAction::Respond {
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
            recorded_mutations,
            recorded_all,
            identity_hits,
            actions,
            stop,
            handle: Some(handle),
        }
    }

    fn push(&self, action: MockAction) {
        self.actions.lock().unwrap().push_back(action);
    }

    fn mutations(&self) -> usize {
        self.physical_requests.load(Ordering::Acquire)
    }

    fn committed(&self) -> usize {
        self.committed_effects.load(Ordering::Acquire)
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_target_custom(relay_addr: SocketAddr, extra_limits: &str) -> (PathBuf, PathBuf, PathBuf) {
    let id = random_uuid_v4().unwrap();
    let base = std::env::temp_dir().join(format!("spent-fix-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    let toml = format!(
        r#"[target]
origin = "https://api.github.com"
traffic = "github"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{relay_addr}"

[target.headers]
Accept = "application/vnd.github+json"
User-Agent = "spent"
X-GitHub-Api-Version = "2022-11-28"

[target.limits]
{extra_limits}

[routes.get_issue]
kind = "read"
safe_read = true
method = "GET"
path = "/repos/o/r/issues/{{number}}"
path_params = {{ number = "positive_integer" }}
success_statuses = [200]
response = "json"

[routes.ready_check]
kind = "read"
safe_read = true
method = "GET"
path = "/ready"
success_statuses = [200]
response = "json"
assert_json = {{ "/ready" = true }}

[routes.create_issue]
kind = "mutation"
method = "POST"
path = "/repos/o/r/issues"
body_required = ["title"]
body_allowed = ["title", "body"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
idempotency_key_header = "Idempotency-Key"
example = '{{"title":"Sample"}}'

[routes.create_with_lookup]
kind = "mutation"
method = "POST"
path = "/repos/o/r/items"
body_required = ["title"]
body_allowed = ["title"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.create_with_lookup.lookup]
path = "/lookup/{{attempt_ref}}"
correlation_header = "X-Spent-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/execution_id"
receipt_pointer = "/id"
max_lookups = 1

[routes.delete_item]
kind = "mutation"
method = "DELETE"
path = "/repos/o/r/items/{{id}}"
path_params = {{ id = "positive_integer" }}
body_required = ["revision"]
body_allowed = ["revision"]
success_statuses = [200]
response = "json"
receipt_pointer = "/deleted"

[routes.merge_pr]
kind = "mutation"
method = "PUT"
path = "/repos/o/r/pulls/{{number}}/merge"
path_params = {{ number = "positive_integer" }}
body_required = ["sha"]
body_allowed = ["sha"]
success_statuses = [200]
response = "json"
assert_json = {{ "/merged" = true }}
receipt_pointer = "/sha"

[routes.dispatch_workflow]
kind = "mutation"
method = "POST"
path = "/repos/o/r/actions/workflows/{{workflow_id}}/dispatches"
path_params = {{ workflow_id = "positive_integer" }}
body_required = ["ref"]
body_allowed = ["ref"]
success_statuses = [204]
response = "empty"
"#
    );
    std::fs::write(root.join("target.toml"), toml).unwrap();
    let canonical = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
    let store = AuthorityStore::init(
        &canonical.path,
        "https://api.github.com",
        "none",
        &pd,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);
    (base, canonical.path, anchor)
}

fn make_target(relay_addr: SocketAddr) -> (PathBuf, PathBuf, PathBuf) {
    make_target_custom(relay_addr, "")
}

#[test]
fn lost_response_prevents_duplicate_across_restart_and_reconciles() {
    let mock = MockUpstream::start();
    let (base, root, anchor) = make_target(mock.addr);
    let canonical = canonicalize_root_and_check_sockets(&root).unwrap();

    let daemon = TargetDaemon::open(canonical.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    mock.push(MockAction::DropAfterRead);
    let resp1 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("ticket-001".into()),
            params_json: r#"{"title":"Ship v0.8.0"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(resp1.exit_code, 4);
    assert!(
        resp1
            .error_message()
            .is_some_and(|m| m.contains(UNCERTAIN_DIRECTIVE))
    );
    assert_eq!(mock.mutations(), 1);
    assert_eq!(mock.committed(), 1);
    let att_ref = resp1.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let resp2 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("ticket-001".into()),
            params_json: r#"{"title":"Ship v0.8.0"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(resp2.exit_code, 4);
    assert_eq!(mock.mutations(), 1);

    let conflict = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("ticket-001".into()),
            params_json: r#"{"title":"Different title"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(conflict.exit_code, 3);
    assert_eq!(conflict.error_code(), Some("work_binding_conflict"));
    assert_eq!(mock.mutations(), 1);

    drop(daemon);
    let daemon2 = TargetDaemon::open(canonical, Some(&anchor)).unwrap();
    let after_restart = daemon2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("ticket-001".into()),
            params_json: r#"{"title":"Ship v0.8.0"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(after_restart.exit_code, 4);
    assert_eq!(mock.mutations(), 1);

    let resolved = daemon2.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref,
            reason: "verified issue #101 exists on upstream".into(),
            execution_id: Some("101".into()),
            confirm: true,
        },
    );
    assert_eq!(resolved.exit_code, 0);

    let replayed = daemon2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("ticket-001".into()),
            params_json: r#"{"title":"Ship v0.8.0"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replayed.exit_code, 0);
    assert_eq!(
        replayed.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );
    assert_eq!(mock.mutations(), 1);

    drop(daemon2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn redirects_204_empty_github_403_and_operator_retry_contract() {
    let mock = MockUpstream::start();
    let (base, root, anchor) = make_target(mock.addr);
    let canonical = canonicalize_root_and_check_sockets(&root).unwrap();

    let daemon = TargetDaemon::open(canonical.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    mock.push(MockAction::Respond {
        status: 307,
        headers: vec![("Location".into(), format!("http://{}/other", mock.addr))],
        body: String::new(),
    });
    let r307 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "merge_pr".into(),
            work_key: Some("pr-12".into()),
            params_json: r#"{"number":12,"sha":"deadbeef"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r307.exit_code, 4);
    assert_eq!(mock.mutations(), 1);

    mock.push(MockAction::Respond {
        status: 204,
        headers: vec![],
        body: String::new(),
    });
    let r204 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "dispatch_workflow".into(),
            work_key: Some("wf-1".into()),
            params_json: r#"{"workflow_id":9,"ref":"main"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r204.exit_code, 0);
    assert_eq!(
        r204.data.as_ref().unwrap()["disposition"],
        serde_json::json!("http_success_validated")
    );
    assert_eq!(mock.mutations(), 2);

    let r204_replay = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "dispatch_workflow".into(),
            work_key: Some("wf-1".into()),
            params_json: r#"{"workflow_id":9,"ref":"main"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r204_replay.exit_code, 0);
    assert_eq!(
        r204_replay.data.as_ref().unwrap()["replayed"],
        serde_json::json!(true)
    );
    assert_eq!(mock.mutations(), 2);

    mock.push(MockAction::Respond {
        status: 500,
        headers: vec![],
        body: r#"{"error":"boom"}"#.into(),
    });
    let failed = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("retry-key".into()),
            params_json: r#"{"title":"Attempt 1"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(failed.exit_code, 4);
    let att1 = failed.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let ne = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveNotExecuted {
            attempt_ref: att1.clone(),
            reason: "upstream 500 before DB commit".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(ne.exit_code, 0);

    // Regression: retry A -> B fails -> confirm B not_executed -> stale retry A must refuse.
    let retry_a = || {
        daemon.handle_admin_request(
            euid(),
            AdminRequest::ResolveReplace {
                attempt_ref: att1.clone(),
                params_json: r#"{"title":"Replacement B"}"#.into(),
                confirm: true,
                wait_secs: 5,
            },
        )
    };
    mock.push(MockAction::Respond {
        status: 500,
        headers: vec![],
        body: "{}".into(),
    });
    let b = retry_a();
    assert_eq!(b.exit_code, 4);
    let b_ref = b.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let ne_b = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveNotExecuted {
            attempt_ref: b_ref.clone(),
            reason: "Fixture did not commit B".into(),
            close: false,
            confirm: true,
        },
    );
    assert_eq!(ne_b.exit_code, 0);

    let before_stale = mock.mutations();
    let stale = retry_a();
    assert_eq!((stale.exit_code, mock.mutations()), (3, before_stale));

    // Retrying current revision B succeeds with a distinct fresh Idempotency-Key.
    mock.push(MockAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":202}"#.into(),
    });
    let retried_b = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: b_ref,
            params_json: r#"{"title":"Replacement C"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(retried_b.exit_code, 0);
    let recs = mock.recorded_mutations.lock().unwrap();
    let issue_keys: Vec<&String> = recs.iter().filter_map(|r| r.idem_key.as_ref()).collect();
    assert_eq!(issue_keys.len(), 3);
    assert_ne!(issue_keys[0], issue_keys[1]);
    assert_ne!(issue_keys[1], issue_keys[2]);
    drop(recs);

    let reset_ts = now_unix_secs() + 120;
    mock.push(MockAction::Respond {
        status: 403,
        headers: vec![
            ("X-RateLimit-Remaining".into(), "0".into()),
            ("X-RateLimit-Reset".into(), reset_ts.to_string()),
        ],
        body: r#"{"message":"API rate limit exceeded"}"#.into(),
    });
    let _rl = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "get_issue".into(),
            work_key: None,
            params_json: r#"{"number":2}"#.into(),
            wait_secs: 0,
        },
    );
    drop(daemon);

    let daemon2 = TargetDaemon::open(canonical, Some(&anchor)).unwrap();
    let before = mock.mutations();
    let deferred = daemon2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("after-rl-reboot".into()),
            params_json: r#"{"title":"Should defer"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(deferred.exit_code, 2);
    assert!(deferred.retry_after.unwrap_or(0) >= 60);
    assert_eq!(mock.mutations(), before);

    drop(daemon2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn capacity_delete_read_lookup_partial_and_ipc_regressions() {
    let mock = MockUpstream::start();
    let (base, root, anchor) = make_target_custom(
        mock.addr,
        "max_unresolved_attempts = 1\nmax_frame_bytes = 8192",
    );
    let canonical = canonicalize_root_and_check_sockets(&root).unwrap();
    let daemon = TargetDaemon::open(canonical.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    // DELETE sends validated canonical body.
    mock.push(MockAction::Respond {
        status: 200,
        headers: vec![],
        body: r#"{"deleted":true}"#.into(),
    });
    let del = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "delete_item".into(),
            work_key: Some("del-1".into()),
            params_json: r#"{"id":7,"revision":42}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(del.exit_code, 0);
    {
        let recs = mock.recorded_mutations.lock().unwrap();
        let last = recs.last().unwrap();
        assert!(last.first_line.starts_with("DELETE /repos/o/r/items/7 "));
        assert_eq!(last.body, br#"{"revision":42}"#);
    }

    // Read route enforces assert_json contract.
    mock.push(MockAction::Respond {
        status: 200,
        headers: vec![],
        body: r#"{"ready":false}"#.into(),
    });
    let bad_read = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "ready_check".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 0,
        },
    );
    assert_eq!(bad_read.exit_code, 3);
    assert_eq!(bad_read.error_code(), Some("read_contract_violation"));
    assert_eq!(bad_read.next, spent::ipc::NextAction::OperatorRequired);

    // Replacement honors max_unresolved_attempts = 1.
    mock.push(MockAction::Respond {
        status: 500,
        headers: vec![],
        body: "{}".into(),
    });
    let a = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("cap-a".into()),
            params_json: r#"{"title":"A"}"#.into(),
            wait_secs: 5,
        },
    );
    let a_ref = a.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        daemon
            .handle_admin_request(
                euid(),
                AdminRequest::ResolveNotExecuted {
                    attempt_ref: a_ref.clone(),
                    reason: "not committed".into(),
                    close: false,
                    confirm: true,
                },
            )
            .exit_code,
        0
    );
    mock.push(MockAction::DropAfterRead);
    let b = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_with_lookup".into(),
            work_key: Some("cap-b".into()),
            params_json: r#"{"title":"B"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(b.exit_code, 4);
    let b_ref = b.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let before_cap_retry = mock.mutations();
    let gated_retry = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: a_ref,
            params_json: r#"{"title":"A2"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(gated_retry.exit_code, 2);
    assert_eq!(
        gated_retry.error_code(),
        Some("max_unresolved_attempts_reached")
    );
    assert_eq!(mock.mutations(), before_cap_retry);

    // Lookup rejects null execution_id (does not strengthen to execution_confirmed).
    mock.push(MockAction::Respond {
        status: 200,
        headers: vec![],
        body: format!(r#"{{"attempt_ref":"{b_ref}","execution_id":null,"id":5}}"#),
    });
    let bad_lookup = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: b_ref.clone(),
        },
    );
    assert_eq!(bad_lookup.exit_code, 4);

    // Second lookup hits max_lookups = 1.
    let exhausted = daemon.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: b_ref.clone(),
        },
    );
    assert_eq!(exhausted.exit_code, 3);
    assert_eq!(exhausted.error_code(), Some("lookup_limit_reached"));

    // Resolve b so unknowns drop to 0, then verify 429 + Retry-After + >1MiB body handling.
    assert_eq!(
        daemon
            .handle_admin_request(
                euid(),
                AdminRequest::ResolveExecuted {
                    attempt_ref: b_ref,
                    reason: "verified".into(),
                    execution_id: Some("b-ok".into()),
                    confirm: true,
                },
            )
            .exit_code,
        0
    );
    mock.push(MockAction::Respond {
        status: 429,
        headers: vec![("Retry-After".into(), "120".into())],
        body: "x".repeat(1_050_000),
    });
    let big_429 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("big-429".into()),
            params_json: r#"{"title":"Big 429"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(big_429.exit_code, 4);
    drop(daemon);

    // Reopen: restriction from oversized 429 MUST survive restart!
    let daemon2 = TargetDaemon::open(canonical.clone(), Some(&anchor)).unwrap();
    let def_after = daemon2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("after-big-429".into()),
            params_json: r#"{"title":"Deferred"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(def_after.exit_code, 2);
    assert!(def_after.retry_after.unwrap_or(0) >= 60);

    // Oversized IPC response returns bounded explicit fallback over real Unix socket.
    let d_serve = Arc::clone(&daemon2);
    let serve_handle = thread::spawn(move || {
        let _ = d_serve.serve();
    });
    for _ in 0..50 {
        if canonical.agent_socket.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let ipc_resp = send_ipc_request(
        &canonical.agent_socket,
        &AgentRequest::Capabilities,
        8192,
        Duration::from_secs(5),
        IpcCallKind::ReadOnly,
    )
    .unwrap();
    assert_eq!(ipc_resp.exit_code, 0);
    daemon2.request_shutdown();
    let _ = serve_handle.join();

    drop(daemon2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn mutation_only_target_resume_recovers_open_breaker() {
    let mock = MockUpstream::start();
    let id = random_uuid_v4().unwrap();
    let base = std::env::temp_dir().join(format!("spent-mutonly-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let toml = format!(
        r#"[target]
origin = "https://api.example.com"
loopback_relay = "http://{}"
[routes.fire]
kind = "mutation"
method = "POST"
path = "/fire"
body_required = ["x"]
body_allowed = ["x"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
"#,
        mock.addr
    );
    std::fs::write(root.join("target.toml"), toml).unwrap();
    let canonical = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
    drop(
        AuthorityStore::init(
            &canonical.path,
            "https://api.example.com",
            "none",
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    let daemon = TargetDaemon::open(canonical, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    daemon.handle_admin_request(euid(), AdminRequest::Resume);

    // Two 503s open the breaker on this mutation-only target.
    let mut open_refs = Vec::new();
    for k in ["m1", "m2"] {
        mock.push(MockAction::Respond {
            status: 503,
            headers: vec![],
            body: "{}".into(),
        });
        let r = daemon.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "fire".into(),
                work_key: Some(k.into()),
                params_json: r#"{"x":1}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 4);
        open_refs.push(
            r.data.as_ref().unwrap()["attempt_ref"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    for (idx, aref) in open_refs.iter().enumerate() {
        let res = daemon.handle_admin_request(
            euid(),
            AdminRequest::ResolveExecuted {
                attempt_ref: aref.clone(),
                reason: "reconciled".into(),
                execution_id: Some(format!("acc-{idx}")),
                confirm: true,
            },
        );
        assert_eq!(res.exit_code, 0);
    }
    // Next mutation is deferred by open breaker.
    let blocked = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("m3".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(blocked.exit_code, 2);
    assert_eq!(blocked.error_code(), Some("circuit_breaker_open"));
    assert_eq!(blocked.next, spent::ipc::NextAction::OperatorRequired);
    assert!(blocked.retry_after.is_none());

    let h_open = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_open.data.as_ref().unwrap()["health"],
        serde_json::json!("needs_operator")
    );
    assert_eq!(h_open.next, spent::ipc::NextAction::OperatorRequired);
    assert!(h_open.retry_after.is_none());
    assert!(
        h_open.data.as_ref().unwrap()["note"]
            .as_str()
            .is_some_and(|d| d.contains("spent resume"))
    );

    // Operator resume clears open breaker on mutation-only target.
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    mock.push(MockAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":99}"#.into(),
    });
    let recovered = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("m3".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(recovered.exit_code, 0);

    drop(daemon);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_resolve_flag_guards() {
    let bin = env!("CARGO_BIN_EXE_spent");
    let id = random_uuid_v4().unwrap();
    let clean_dir = std::env::temp_dir().join(format!("spent-cli-guard-{}", &id[..8]));
    std::fs::create_dir_all(&clean_dir).unwrap();
    let out3 = Command::new(bin)
        .args([
            "--root",
            clean_dir.to_str().unwrap(),
            "resolve",
            "att-1",
            "--not-executed",
            "--reason",
            "--confirm",
        ])
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(1));

    let out4 = Command::new(bin)
        .args([
            "--root",
            clean_dir.to_str().unwrap(),
            "resolve",
            "att-1",
            "--executed",
            "--not-executed",
            "--reason",
            "test",
            "--confirm",
        ])
        .output()
        .unwrap();
    assert_eq!(out4.status.code(), Some(1));

    let _ = std::fs::remove_dir_all(&clean_dir);
}

#[test]
fn deferred_binding_verification_runs_before_first_request_after_restricted_boot() {
    let mock = MockUpstream::start();
    let (base, root, anchor) = make_target_custom(mock.addr, "");
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    d1.verify_binding_live(true).unwrap();
    assert_eq!(
        d1.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    let hits_before_restart = mock.identity_hits.load(Ordering::Acquire);
    assert!(hits_before_restart >= 1);

    mock.push(MockAction::Respond {
        status: 429,
        headers: vec![("Retry-After".into(), "2".into())],
        body: "slow down".into(),
    });
    let r1 = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("wk-defer-1".into()),
            params_json: r#"{"title":"hi"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 4);
    drop(d1);

    let d2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    assert_eq!(
        mock.identity_hits.load(Ordering::Acquire),
        hits_before_restart
    );

    thread::sleep(Duration::from_millis(2200));
    mock.push(MockAction::Respond {
        status: 201,
        headers: vec![],
        body: r#"{"id":321}"#.into(),
    });
    let r2 = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_issue".into(),
            work_key: Some("wk-defer-2".into()),
            params_json: r#"{"title":"after"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r2.exit_code, 0);
    assert_eq!(
        mock.identity_hits.load(Ordering::Acquire),
        hits_before_restart + 1
    );

    drop(d2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn bodyless_writes_json_delete_typed_query_and_frozen_lookup_query() {
    let mock = MockUpstream::start();
    let id = random_uuid_v4().unwrap();
    let base = std::env::temp_dir().join(format!("spent-bodyless-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();

    let make_toml = |lookup_view: &str| {
        format!(
            r#"[target]
origin = "https://api.example.com"
loopback_relay = "http://{}"
identity_path = "/user"
identity_pointer = "/id"

[routes.list_orders]
kind = "read"
safe_read = true
method = "GET"
path = "/accounts/{{account}}/orders"
path_params = {{ account = "safe_segment" }}
query_required = ["status"]
success_statuses = [200]
response = "json"
[routes.list_orders.query_params]
limit = "positive_integer"
include_archived = "boolean"
status = {{ enum = ["open", "closed", "a b+c"] }}
[routes.list_orders.static_query]
view = "compact"

[routes.cancel_post]
kind = "mutation"
method = "POST"
path = "/orders/{{order}}/cancel"
path_params = {{ order = "safe_segment" }}
body_encoding = "none"
query_params = {{ force = "boolean" }}
success_statuses = [204]
response = "empty"

[routes.touch_put]
kind = "mutation"
method = "PUT"
path = "/orders/{{order}}/touch"
path_params = {{ order = "safe_segment" }}
body_encoding = "none"
success_statuses = [204]
response = "empty"

[routes.ping_patch]
kind = "mutation"
method = "PATCH"
path = "/orders/{{order}}/ping"
path_params = {{ order = "safe_segment" }}
body_encoding = "none"
success_statuses = [204]
response = "empty"

[routes.drop_delete_none]
kind = "mutation"
method = "DELETE"
path = "/orders/{{order}}"
path_params = {{ order = "safe_segment" }}
body_encoding = "none"
success_statuses = [204]
response = "empty"

[routes.drop_delete_json]
kind = "mutation"
method = "DELETE"
path = "/orders/{{order}}/json"
path_params = {{ order = "safe_segment" }}
body_required = ["reason"]
body_allowed = ["reason"]
success_statuses = [200]
response = "json"
receipt_pointer = "/deleted"

[routes.create_order]
kind = "mutation"
method = "POST"
path = "/orders"
body_required = ["sku"]
body_allowed = ["sku"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
[routes.create_order.lookup]
path = "/events"
correlation_header = "X-Spent-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/id"
receipt_pointer = "/receipt"
max_lookups = 3
[routes.create_order.lookup.query]
attempt = "{{attempt_ref}}"
view = "{lookup_view}"
"#,
            mock.addr
        )
    };

    std::fs::write(root.join("target.toml"), make_toml("v1_frozen")).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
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
    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let caps = daemon.handle_agent_request(euid(), AgentRequest::Capabilities);
    assert_eq!(caps.exit_code, 0);
    let routes = caps.data.as_ref().unwrap()["routes"].as_array().unwrap();
    let list_route = routes.iter().find(|r| r["route"] == "list_orders").unwrap();
    assert_eq!(list_route["body_encoding"], "none");
    assert_eq!(list_route["query_required"], serde_json::json!(["status"]));
    assert_eq!(
        list_route["static_query"],
        serde_json::json!({"view": "compact"})
    );

    mock.push(MockAction::Respond {
        status: 200,
        headers: vec![],
        body: r#"{"items":[1,2]}"#.into(),
    });
    let rd =
        daemon.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "list_orders".into(),
                work_key: None,
                params_json:
                    r#"{"account":"acct_9","limit":25,"status":"a b+c","include_archived":true}"#
                        .into(),
                wait_secs: 5,
            },
        );
    assert_eq!(rd.exit_code, 0);

    for (route, wk, params) in [
        ("cancel_post", "wk-post", r#"{"order":"o1","force":true}"#),
        ("touch_put", "wk-put", r#"{"order":"o2"}"#),
        ("ping_patch", "wk-patch", r#"{"order":"o3"}"#),
        ("drop_delete_none", "wk-del-none", r#"{"order":"o4"}"#),
    ] {
        mock.push(MockAction::Respond {
            status: 204,
            headers: vec![],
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
        assert_eq!(r.exit_code, 0, "bodyless {route} failed: {r:?}");
    }

    mock.push(MockAction::Respond {
        status: 200,
        headers: vec![],
        body: r#"{"deleted":"o5"}"#.into(),
    });
    let del_json = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "drop_delete_json".into(),
            work_key: Some("wk-del-json".into()),
            params_json: r#"{"order":"o5","reason":"duplicate"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(del_json.exit_code, 0);

    {
        let all = mock.recorded_all.lock().unwrap();
        assert_eq!(
            all[0].first_line,
            "GET /accounts/acct_9/orders?include_archived=true&limit=25&status=a%20b%2Bc&view=compact HTTP/1.1"
        );
        let expected_bodyless = [
            (1, "POST /orders/o1/cancel?force=true HTTP/1.1"),
            (2, "PUT /orders/o2/touch HTTP/1.1"),
            (3, "PATCH /orders/o3/ping HTTP/1.1"),
            (4, "DELETE /orders/o4 HTTP/1.1"),
        ];
        for (idx, line) in expected_bodyless {
            assert_eq!(all[idx].first_line, line);
            assert!(
                all[idx].body.is_empty(),
                "expected empty body for {line}, got {:?}",
                all[idx].body
            );
            assert!(
                !all[idx]
                    .headers
                    .to_ascii_lowercase()
                    .contains("content-type:"),
                "unexpected Content-Type on bodyless {line}: {}",
                all[idx].headers
            );
        }
        assert_eq!(all[5].first_line, "DELETE /orders/o5/json HTTP/1.1");
        assert_eq!(all[5].body, br#"{"reason":"duplicate"}"#);
        assert!(
            all[5]
                .headers
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );
    }

    // Drop after read to create an uncertain attempt, then rewrite target.toml & restart!
    mock.push(MockAction::DropAfterRead);
    let unc = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_order".into(),
            work_key: Some("wk-lookup-q".into()),
            params_json: r#"{"sku":"widget-1"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(unc.exit_code, 4);
    let att_ref = unc.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    drop(daemon);

    // Mutate live target.toml lookup query before restarting.
    std::fs::write(root.join("target.toml"), make_toml("v2_live_modified")).unwrap();
    let daemon2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon2.verify_binding_live(false).unwrap();

    mock.push(MockAction::Respond {
        status: 200,
        headers: vec![],
        body: format!(r#"{{"attempt_ref":"{att_ref}","id":"ord-777","receipt":{{"ok":true}}}}"#),
    });
    let lk = daemon2.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(lk.exit_code, 0, "lookup failed: {lk:?}");
    assert_eq!(
        lk.data.as_ref().unwrap()["attempt"]["state"],
        serde_json::json!("execution_confirmed")
    );

    let all = mock.recorded_all.lock().unwrap();
    let last = all.last().unwrap();
    assert_eq!(
        last.first_line,
        format!("GET /events?attempt={att_ref}&view=v1_frozen HTTP/1.1")
    );

    drop(daemon2);
    let _ = std::fs::remove_dir_all(&base);
}
