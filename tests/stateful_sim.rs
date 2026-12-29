#![forbid(unsafe_code)]

use serde_json::Value;
use spent::daemon::TargetDaemon;
use spent::ipc::{AdminRequest, AgentRequest};
use spent::os::{canonicalize_root_and_check_sockets, euid, random_uuid_v4};
use spent::storage::AuthorityStore;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }
}

enum SimUpstreamAction {
    CommitRespond201,
    CommitAndDrop,
    Reject500,
    RejectAndDrop,
    BlindHoldLookup {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    },
}

struct BlindWireOracle {
    addr: SocketAddr,
    actions: Arc<Mutex<VecDeque<SimUpstreamAction>>>,
    writes_by_idem_key: Arc<Mutex<HashMap<String, usize>>>,
    writes_by_wire_item: Arc<Mutex<HashMap<String, usize>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BlindWireOracle {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let actions: Arc<Mutex<VecDeque<SimUpstreamAction>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let writes_by_idem_key: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let writes_by_wire_item: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let committed_by_corr: Arc<Mutex<HashMap<String, (String, u64)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let next_id = Arc::new(AtomicU64::new(1000));
        let stop = Arc::new(AtomicBool::new(false));

        let act_c = Arc::clone(&actions);
        let wbi_c = Arc::clone(&writes_by_idem_key);
        let wbp_c = Arc::clone(&writes_by_wire_item);
        let cbc_c = Arc::clone(&committed_by_corr);
        let nid_c = Arc::clone(&next_id);
        let st_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let respond_blind_lookup = |sock: &mut std::net::TcpStream, first_line: &str| {
                let req_path = first_line.split_whitespace().nth(1).unwrap_or("");
                let token = req_path.strip_prefix("/lookup/").unwrap_or("");
                let hit = cbc_c.lock().unwrap().get(token).cloned();
                let (status, body) = match hit {
                    Some((acc_id, rec_id)) => (
                        200,
                        format!(
                            r#"{{"attempt_ref":"{token}","execution_id":"{acc_id}","receipt":{rec_id}}}"#
                        ),
                    ),
                    None => (404, r#"{"error":"not_found"}"#.to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            };

            while !st_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let hdr_end = loop {
                            match sock.read(&mut buf) {
                                Ok(0) | Err(_) => break None,
                                Ok(n) => {
                                    raw.extend_from_slice(&buf[..n]);
                                    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                        break Some(p + 4);
                                    }
                                }
                            }
                        };
                        let Some(hdr_end) = hdr_end else { continue };
                        let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while raw.len() < hdr_end + cl {
                            match sock.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => raw.extend_from_slice(&buf[..n]),
                            }
                        }
                        let body_bytes = &raw[hdr_end..raw.len().min(hdr_end + cl)];
                        let first = head.lines().next().unwrap_or("").to_owned();
                        if first.starts_with("GET /user ") {
                            let body = r#"{"id":42}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
                            continue;
                        }
                        if first.starts_with("GET /lookup/") {
                            let next_act = {
                                let mut q = act_c.lock().unwrap();
                                if matches!(
                                    q.front(),
                                    Some(SimUpstreamAction::BlindHoldLookup { .. })
                                ) {
                                    q.pop_front()
                                } else {
                                    None
                                }
                            };
                            if let Some(SimUpstreamAction::BlindHoldLookup { entered, release }) =
                                next_act
                            {
                                let _ = entered.send(());
                                let _ = release.recv_timeout(Duration::from_secs(5));
                            }
                            respond_blind_lookup(&mut sock, &first);
                            continue;
                        }

                        let header_val = |name: &str| {
                            head.lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
                            })
                        };
                        let idem = header_val("idempotency-key")
                            .unwrap_or_else(|| "missing-idempotency-key".to_owned());
                        let corr = header_val("x-spent-attempt-ref");
                        *wbi_c.lock().unwrap().entry(idem).or_insert(0) += 1;

                        let wire_item = if first.starts_with("POST /fire_none?") {
                            first
                                .split("tag=")
                                .nth(1)
                                .and_then(|s| s.split(&['&', ' '][..]).next())
                                .unwrap_or("unparseable-none")
                                .to_owned()
                        } else if first.starts_with("POST /fire_form ") {
                            String::from_utf8_lossy(body_bytes)
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("item="))
                                .unwrap_or("unparseable-form")
                                .replace("%3A", ":")
                        } else {
                            serde_json::from_slice::<Value>(body_bytes)
                                .ok()
                                .and_then(|v| {
                                    v.get("item").and_then(Value::as_str).map(str::to_owned)
                                })
                                .unwrap_or_else(|| "unparseable-body".to_owned())
                        };
                        *wbp_c.lock().unwrap().entry(wire_item).or_insert(0) += 1;

                        let action = act_c
                            .lock()
                            .unwrap()
                            .pop_front()
                            .unwrap_or(SimUpstreamAction::CommitRespond201);
                        match action {
                            SimUpstreamAction::CommitRespond201 => {
                                let id = nid_c.fetch_add(1, Ordering::AcqRel);
                                if let Some(tok) = corr {
                                    cbc_c.lock().unwrap().insert(tok, (format!("acc-{id}"), id));
                                }
                                let body = format!(r#"{{"id":{id}}}"#);
                                let resp = format!(
                                    "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            }
                            SimUpstreamAction::CommitAndDrop => {
                                let id = nid_c.fetch_add(1, Ordering::AcqRel);
                                if let Some(tok) = corr {
                                    cbc_c.lock().unwrap().insert(tok, (format!("acc-{id}"), id));
                                }
                            }
                            SimUpstreamAction::Reject500 => {
                                let body = r#"{"error":"transient"}"#;
                                let resp = format!(
                                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            }
                            SimUpstreamAction::RejectAndDrop => {}
                            SimUpstreamAction::BlindHoldLookup { .. } => {}
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(4));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            actions,
            writes_by_idem_key,
            writes_by_wire_item,
            stop,
            handle: Some(handle),
        }
    }

    fn set_step_action(&self, a: SimUpstreamAction) {
        let mut q = self.actions.lock().unwrap();
        q.clear();
        q.push_back(a);
    }

    fn clear_pending_actions(&self) {
        self.actions.lock().unwrap().clear();
    }

    fn assert_at_most_once_per_idem_key(&self, seed: u64, trace: &[String]) {
        let idem_map = self.writes_by_idem_key.lock().unwrap();
        for (idem_key, &count) in idem_map.iter() {
            assert!(
                count <= 1,
                "VIOLATION seed={seed}: Idempotency-Key '{idem_key}' dispatched {count} times! trace={trace:?}"
            );
        }
    }

    fn assert_at_most_once_per_revision(&self, seed: u64, trace: &[String]) {
        self.assert_at_most_once_per_idem_key(seed, trace);
        let item_map = self.writes_by_wire_item.lock().unwrap();
        for (wire_item, &count) in item_map.iter() {
            assert!(
                count <= 1,
                "VIOLATION seed={seed}: logical revision wire payload '{wire_item}' dispatched {count} times! trace={trace:?}"
            );
        }
    }

    fn total_physical_writes(&self) -> usize {
        self.writes_by_wire_item.lock().unwrap().values().sum()
    }
}

impl Drop for BlindWireOracle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn run_seed(seed: u64, steps: usize) -> usize {
    let mut rng = XorShift64::new(seed);
    let oracle = BlindWireOracle::start();

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-sim-{seed}-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let toml = format!(
        r#"[target]
origin = "https://api.example.com"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{addr}"

[target.limits]
max_unresolved_attempts = 5
max_attempts_per_work = 8
max_revisions_per_work = 4
max_local_aborts_per_revision = 3

[routes.fire]
kind = "mutation"
method = "POST"
path = "/fire"
body_required = ["item"]
body_allowed = ["item"]
idempotency_key_header = "Idempotency-Key"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.fire.lookup]
path = "/lookup/{{attempt_ref}}"
correlation_header = "X-Spent-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/execution_id"
receipt_pointer = "/receipt"
max_lookups = 4

[routes.fire_none]
kind = "mutation"
method = "POST"
path = "/fire_none"
body_encoding = "none"
query_required = ["tag"]
query_params = {{ tag = "safe_segment" }}
idempotency_key_header = "Idempotency-Key"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.fire_form]
kind = "mutation"
method = "POST"
path = "/fire_form"
body_encoding = "form_urlencoded"
body_required = ["item"]
body_allowed = ["item"]
idempotency_key_header = "Idempotency-Key"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
"#,
        addr = oracle.addr
    );
    std::fs::write(root.join("target.toml"), toml).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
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

    let mut daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let keys = ["sim-k0", "sim-k1", "sim-k2"];
    let mut payload_for_key: HashMap<&str, String> = keys
        .iter()
        .map(|&k| (k, format!(r#"{{"item":"{k}:rev0"}}"#)))
        .collect();
    let mut latest_attempt_for_key: HashMap<&str, String> = HashMap::new();
    let mut settled_positive_keys: HashMap<&str, bool> = HashMap::new();
    let mut unknown_keys: HashMap<&str, bool> = HashMap::new();
    let mut rev_counter = 1u64;
    let mut lookup_races_executed = 0usize;
    let mut trace = Vec::with_capacity(steps);

    for step in 0..steps {
        let wk = keys[rng.range(keys.len())];
        let op = rng.range(9);
        match op {
            0 | 1 => {
                let wire_outcome = rng.range(4);
                let act_name = match wire_outcome {
                    0 => {
                        oracle.set_step_action(SimUpstreamAction::CommitRespond201);
                        "201"
                    }
                    1 => {
                        oracle.set_step_action(SimUpstreamAction::CommitAndDrop);
                        "commit_drop"
                    }
                    2 => {
                        oracle.set_step_action(SimUpstreamAction::Reject500);
                        "500"
                    }
                    _ => {
                        oracle.set_step_action(SimUpstreamAction::RejectAndDrop);
                        "reject_drop"
                    }
                };
                let writes_before = oracle.total_physical_writes();
                let resp = daemon.handle_agent_request(
                    euid(),
                    AgentRequest::Call {
                        route: "fire".into(),
                        work_key: Some(wk.into()),
                        params_json: payload_for_key[wk].clone(),
                        wait_secs: 5,
                    },
                );
                oracle.clear_pending_actions();
                let sent = oracle.total_physical_writes() > writes_before;
                trace.push(format!(
                    "{step}:call_same({wk},{act_name},sent={sent},exit={})",
                    resp.exit_code
                ));
                if let Some(aref) = resp
                    .data
                    .as_ref()
                    .and_then(|d| d.get("attempt_ref"))
                    .and_then(|v| v.as_str())
                {
                    latest_attempt_for_key.insert(wk, aref.to_owned());
                }
                if settled_positive_keys.get(wk).copied().unwrap_or(false) {
                    assert_eq!(
                        oracle.total_physical_writes(),
                        writes_before,
                        "settled work {wk} sent extra write! seed={seed} trace={trace:?}"
                    );
                }
                if resp.exit_code == 0 {
                    settled_positive_keys.insert(wk, true);
                    unknown_keys.insert(wk, false);
                } else if resp.exit_code == 4 {
                    unknown_keys.insert(wk, true);
                }
            }
            2 => {
                trace.push(format!("{step}:call_conflict({wk})"));
                let writes_before = oracle.total_physical_writes();
                let resp = daemon.handle_agent_request(
                    euid(),
                    AgentRequest::Call {
                        route: "fire".into(),
                        work_key: Some(wk.into()),
                        params_json: format!(r#"{{"item":"{wk}:CONFLICT-{step}"}}"#),
                        wait_secs: 5,
                    },
                );
                if latest_attempt_for_key.contains_key(wk) {
                    assert_eq!(
                        resp.exit_code, 3,
                        "conflicting payload must refuse! seed={seed} trace={trace:?}"
                    );
                    assert_eq!(oracle.total_physical_writes(), writes_before);
                }
            }
            3 => {
                trace.push(format!("{step}:restart"));
                drop(daemon);
                daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
                let _ = daemon.handle_admin_request(euid(), AdminRequest::Resume);
            }
            4 => {
                if let Some(aref) = latest_attempt_for_key.get(wk).cloned() {
                    let r = daemon.handle_admin_request(
                        euid(),
                        AdminRequest::ResolveLookup {
                            attempt_ref: aref.clone(),
                        },
                    );
                    trace.push(format!(
                        "{step}:blind_lookup({wk},{aref},exit={})",
                        r.exit_code
                    ));
                    if r.exit_code == 0
                        && r.data
                            .as_ref()
                            .and_then(|d| d.get("attempt"))
                            .and_then(|a| a.get("state"))
                            .and_then(Value::as_str)
                            == Some("execution_confirmed")
                    {
                        settled_positive_keys.insert(wk, true);
                        unknown_keys.insert(wk, false);
                    }
                }
            }
            5 => {
                let target_wk = keys
                    .iter()
                    .copied()
                    .find(|k| unknown_keys.get(k).copied().unwrap_or(false));
                if let Some(target_wk) = target_wk
                    && let Some(aref) = latest_attempt_for_key.get(target_wk).cloned()
                {
                    let (tx_in, rx_in) = mpsc::channel();
                    let (tx_rel, rx_rel) = mpsc::channel();
                    oracle.set_step_action(SimUpstreamAction::BlindHoldLookup {
                        entered: tx_in,
                        release: rx_rel,
                    });
                    let d_lk = Arc::clone(&daemon);
                    let aref_lk = aref.clone();
                    let h = thread::spawn(move || {
                        d_lk.handle_admin_request(
                            euid(),
                            AdminRequest::ResolveLookup {
                                attempt_ref: aref_lk,
                            },
                        )
                    });
                    let raced = if rx_in.recv_timeout(Duration::from_millis(500)).is_ok() {
                        lookup_races_executed += 1;
                        let race = daemon.handle_admin_request(
                            euid(),
                            AdminRequest::ResolveNotExecuted {
                                attempt_ref: aref.clone(),
                                reason: "sim-race".into(),
                                close: false,
                                confirm: true,
                            },
                        );
                        assert_eq!(
                            race.exit_code, 3,
                            "racing resolve must refuse! seed={seed} trace={trace:?}"
                        );
                        assert_eq!(race.error_code(), Some("reconciliation_in_progress"));
                        let _ = tx_rel.send(());
                        true
                    } else {
                        let _ = tx_rel.send(());
                        false
                    };
                    let lk_res = h.join().unwrap();
                    oracle.clear_pending_actions();
                    trace.push(format!(
                        "{step}:concurrent_lookup_race({target_wk},{aref},raced={raced},exit={})",
                        lk_res.exit_code
                    ));
                    if lk_res.exit_code == 0
                        && lk_res
                            .data
                            .as_ref()
                            .and_then(|d| d.get("attempt"))
                            .and_then(|a| a.get("state"))
                            .and_then(Value::as_str)
                            == Some("execution_confirmed")
                    {
                        settled_positive_keys.insert(target_wk, true);
                        unknown_keys.insert(target_wk, false);
                    }
                } else {
                    trace.push(format!("{step}:concurrent_lookup_race(skipped_no_unknown)"));
                }
            }
            6 => {
                if let Some(aref) = latest_attempt_for_key.get(wk).cloned() {
                    let r = daemon.handle_admin_request(
                        euid(),
                        AdminRequest::ResolveExecuted {
                            attempt_ref: aref.clone(),
                            reason: "sim-op-acc".into(),
                            execution_id: None,
                            confirm: true,
                        },
                    );
                    trace.push(format!(
                        "{step}:op_accepted({wk},{aref},exit={})",
                        r.exit_code
                    ));
                    if r.exit_code == 0
                        && r.data
                            .as_ref()
                            .and_then(|d| d.get("attempt"))
                            .and_then(|a| a.get("state"))
                            .and_then(Value::as_str)
                            == Some("execution_confirmed")
                    {
                        settled_positive_keys.insert(wk, true);
                        unknown_keys.insert(wk, false);
                    }
                }
            }
            7 => {
                if let Some(aref) = latest_attempt_for_key.get(wk).cloned() {
                    let r = daemon.handle_admin_request(
                        euid(),
                        AdminRequest::ResolveNotExecuted {
                            attempt_ref: aref.clone(),
                            reason: "sim-op-ne".into(),
                            close: false,
                            confirm: true,
                        },
                    );
                    trace.push(format!(
                        "{step}:op_not_executed({wk},{aref},exit={})",
                        r.exit_code
                    ));
                    if r.exit_code == 0 {
                        unknown_keys.insert(wk, false);
                    }
                }
            }
            _ => {
                if let Some(aref) = latest_attempt_for_key.get(wk).cloned() {
                    if rng.range(4) == 0 {
                        trace.push(format!("{step}:witness_fault_call({wk})"));
                        let writes_before = oracle.total_physical_writes();
                        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o500))
                            .unwrap();
                        let _ = daemon.handle_agent_request(
                            euid(),
                            AgentRequest::Call {
                                route: "fire".into(),
                                work_key: Some(format!("wf-{step}")),
                                params_json: format!(r#"{{"item":"wf-{step}"}}"#),
                                wait_secs: 5,
                            },
                        );
                        assert_eq!(oracle.total_physical_writes(), writes_before);
                        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700))
                            .unwrap();
                        drop(daemon);
                        daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
                        let _ = daemon.handle_admin_request(euid(), AdminRequest::Resume);
                    } else {
                        rev_counter += 1;
                        let new_payload = format!(r#"{{"item":"{wk}:rev{rev_counter}"}}"#);
                        oracle.set_step_action(SimUpstreamAction::CommitRespond201);
                        let r = daemon.handle_admin_request(
                            euid(),
                            AdminRequest::ResolveReplace {
                                attempt_ref: aref.clone(),
                                params_json: new_payload.clone(),
                                confirm: true,
                                wait_secs: 5,
                            },
                        );
                        oracle.clear_pending_actions();
                        trace.push(format!(
                            "{step}:op_replace({wk},{aref},exit={})",
                            r.exit_code
                        ));
                        if r.exit_code == 0 {
                            payload_for_key.insert(wk, new_payload);
                            settled_positive_keys.insert(wk, true);
                            unknown_keys.insert(wk, false);
                            if let Some(new_ref) = r
                                .data
                                .as_ref()
                                .and_then(|d| d.get("attempt_ref"))
                                .and_then(|v| v.as_str())
                            {
                                latest_attempt_for_key.insert(wk, new_ref.to_owned());
                            }
                        }
                    }
                }
            }
        }
        oracle.assert_at_most_once_per_revision(seed, &trace);
    }

    drop(daemon);
    let d_drain = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    d_drain.request_shutdown();
    let writes_before_drain = oracle.total_physical_writes();
    let drained_rej = d_drain.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("sim-post-drain".into()),
            params_json: r#"{"item":"post-drain"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(drained_rej.exit_code, 2);
    assert_eq!(drained_rej.error_code(), Some("shutting_down"));
    assert_eq!(oracle.total_physical_writes(), writes_before_drain);
    oracle.assert_at_most_once_per_revision(seed, &trace);
    drop(d_drain);
    drop(oracle);
    let _ = std::fs::remove_dir_all(&base);
    lookup_races_executed
}

#[test]
fn seeded_blind_oracle_stateful_fault_simulation() {
    let mut total_races = 0usize;
    for seed in 1..=12u64 {
        total_races += run_seed(seed * 0x9e37_79b9 + 7, 24);
    }
    assert!(
        total_races > 0,
        "simulator must execute at least one barrier-held concurrent lookup race"
    );

    // Exercise bodyless (none) and form_urlencoded routes under the blind wire oracle across restart & drain.
    let oracle = BlindWireOracle::start();
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-sim-enc-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let toml = format!(
        r#"[target]
origin = "https://api.example.com"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{addr}"

[routes.fire_none]
kind = "mutation"
method = "POST"
path = "/fire_none"
body_encoding = "none"
query_required = ["tag"]
query_params = {{ tag = "safe_segment" }}
idempotency_key_header = "Idempotency-Key"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.fire_form]
kind = "mutation"
method = "POST"
path = "/fire_form"
body_encoding = "form_urlencoded"
body_required = ["item"]
body_allowed = ["item"]
idempotency_key_header = "Idempotency-Key"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
"#,
        addr = oracle.addr
    );
    std::fs::write(root.join("target.toml"), toml).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let pd = "0".repeat(64);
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
    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    assert_eq!(
        d1.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    for (route, wk, params) in [
        ("fire_none", "enc-none-1", r#"{"tag":"none_rev0"}"#),
        ("fire_form", "enc-form-1", r#"{"item":"form:rev0"}"#),
    ] {
        oracle.set_step_action(SimUpstreamAction::CommitRespond201);
        let r1 = d1.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: route.into(),
                work_key: Some(wk.into()),
                params_json: params.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r1.exit_code, 0);
        let r2 = d1.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: route.into(),
                work_key: Some(wk.into()),
                params_json: params.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r2.exit_code, 0);
        assert_eq!(
            r2.data.as_ref().unwrap()["replayed"],
            serde_json::json!(true)
        );
    }
    drop(d1);
    let d2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    for (route, wk, params) in [
        ("fire_none", "enc-none-1", r#"{"tag":"none_rev0"}"#),
        ("fire_form", "enc-form-1", r#"{"item":"form:rev0"}"#),
    ] {
        let r3 = d2.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: route.into(),
                work_key: Some(wk.into()),
                params_json: params.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r3.exit_code, 0);
        assert_eq!(
            r3.data.as_ref().unwrap()["replayed"],
            serde_json::json!(true)
        );
    }
    assert_eq!(oracle.total_physical_writes(), 2);
    oracle.assert_at_most_once_per_revision(0, &[]);
    drop(d2);
    drop(oracle);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn seeded_c1_c4_bounds_templates_allowance_and_approval_simulation() {
    use rusqlite::Connection;
    use spent::ipc::AdminListScope;
    use spent::os::{egid, lchown_gid};
    use std::process::Command;

    let groups_out = Command::new("id").arg("-G").output().unwrap();
    let my_gid = egid();
    let alt_gid = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("need supplementary group");

    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(200).max(2000);

    for seed_idx in 1..=6u64 {
        let mut rng = XorShift64::new(seed_idx * 0x517c_c1b7 + 19);
        let oracle = BlindWireOracle::start();
        let id = random_uuid_v4().unwrap();
        let base = PathBuf::from(format!("/tmp/spent-sim-c4-{seed_idx}-{}", &id[..8]));
        let root = base.join("r");
        let anchor = base.join("a");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&anchor).unwrap();
        lchown_gid(&root, alt_gid).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o710)).unwrap();
        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();

        let make_toml = |adm_lim: i64, sum_lim: i64| {
            format!(
                r#"[target]
origin = "https://api.example.com"
identity_path = "/user"
identity_pointer = "/id"
loopback_relay = "http://{addr}"
operator_uid = {op_uid}

[allowance.admissions]
limit = {adm_lim}

[allowance.sum]
field = "amount"
unit_field = "currency"
unit_value = "usd"
limit = {sum_lim}

[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_required = ["item", "amount", "currency"]
body_allowed = ["item", "amount", "currency"]
idempotency_key_header = "Idempotency-Key"
work_key_template = "sim:{{item}}"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.pay.body_bounds]
item = {{ max_bytes = 64 }}
amount = {{ min_int = 0, max_int = 1000 }}
currency = {{ enum = ["usd"] }}

[routes.pay.approval]
above = {{ field = "amount", value = 200 }}
ttl_secs = 600
"#,
                addr = oracle.addr
            )
        };

        let mut adm_lim = 6i64;
        let mut sum_lim = 1500i64;
        let toml = make_toml(adm_lim, sum_lim);
        std::fs::write(root.join("target.toml"), &toml).unwrap();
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

        let mut daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
        assert_eq!(
            daemon
                .handle_admin_request(op_uid, AdminRequest::Resume)
                .exit_code,
            0
        );

        let mut prev_adm_seq = 0i64;
        let mut prev_sum_used = 0i64;
        let mut consumed_approvals: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut pending_refs: Vec<String> = Vec::new();
        let mut unknown_attempts: Vec<(String, String)> = Vec::new();
        let mut trace = Vec::new();
        let items = ["k0", "k1", "k2", "k3", "k4", "k5"];

        for step in 0..36usize {
            let item = items[rng.range(items.len())];
            let wk = format!("sim:{item}");
            let op = rng.range(10);
            match op {
                0 | 1 => {
                    let amt = [0i64, 100, 200, 350, 500][rng.range(5)];
                    let act = match rng.range(3) {
                        0 => SimUpstreamAction::CommitRespond201,
                        1 => SimUpstreamAction::Reject500,
                        _ => SimUpstreamAction::CommitAndDrop,
                    };
                    oracle.set_step_action(act);
                    let resp = daemon.handle_agent_request(
                        agent_uid,
                        AgentRequest::Call {
                            route: "pay".into(),
                            work_key: Some(wk.clone()),
                            params_json: format!(
                                r#"{{"item":"{item}","amount":{amt},"currency":"usd"}}"#
                            ),
                            wait_secs: 5,
                        },
                    );
                    oracle.clear_pending_actions();
                    trace.push(format!(
                        "{step}:call({wk},amt={amt},ec={},err={:?})",
                        resp.exit_code,
                        resp.error_code()
                    ));
                    if resp.error_code() == Some("approval_pending")
                        && let Some(aref) = resp
                            .data
                            .as_ref()
                            .and_then(|d| d.get("approval_ref"))
                            .and_then(Value::as_str)
                    {
                        if !pending_refs.iter().any(|p| p == aref) {
                            pending_refs.push(aref.to_owned());
                        }
                    } else if resp.exit_code == 4
                        && let Some(att) = resp
                            .data
                            .as_ref()
                            .and_then(|d| d.get("attempt_ref"))
                            .and_then(Value::as_str)
                    {
                        unknown_attempts.push((wk, att.to_owned()));
                    }
                }
                2 => {
                    let bad_bound = daemon.handle_agent_request(
                        agent_uid,
                        AgentRequest::Call {
                            route: "pay".into(),
                            work_key: Some(wk.clone()),
                            params_json: format!(
                                r#"{{"item":"{item}","amount":9999,"currency":"usd"}}"#
                            ),
                            wait_secs: 5,
                        },
                    );
                    assert!(matches!(bad_bound.exit_code, 0..=4));
                    let bad_tpl = daemon.handle_agent_request(
                        agent_uid,
                        AgentRequest::Call {
                            route: "pay".into(),
                            work_key: Some(format!("wrong:{item}")),
                            params_json: format!(
                                r#"{{"item":"{item}","amount":100,"currency":"usd"}}"#
                            ),
                            wait_secs: 5,
                        },
                    );
                    assert_eq!(bad_tpl.exit_code, 1);
                    assert_eq!(bad_tpl.error_code(), Some("work_key_mismatch"));
                }
                3 | 4 => {
                    if let Some(aref) = pending_refs.first().cloned() {
                        oracle.set_step_action(SimUpstreamAction::CommitRespond201);
                        let resp = daemon.handle_admin_request(
                            op_uid,
                            AdminRequest::Approve {
                                approval_ref: aref.clone(),
                                confirm: true,
                                wait_secs: 0,
                            },
                        );
                        trace.push(format!(
                            "{step}:approve({aref},ec={},err={:?})",
                            resp.exit_code,
                            resp.error_code()
                        ));
                        if resp.error_code() == Some("in_flight") {
                            assert!(
                                consumed_approvals.insert(aref.clone()),
                                "approval {aref} consumed twice! seed={seed_idx} trace={trace:?}"
                            );
                            let deadline = std::time::Instant::now() + Duration::from_secs(5);
                            while std::time::Instant::now() < deadline {
                                let i = daemon.handle_admin_request(
                                    op_uid,
                                    AdminRequest::InspectApproval {
                                        approval_ref: aref.clone(),
                                    },
                                );
                                if i.data
                                    .as_ref()
                                    .and_then(|d| d.get("attempt"))
                                    .and_then(|a| a.get("state"))
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| s != "admitted")
                                {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(15));
                            }
                            pending_refs.retain(|p| p != &aref);
                        } else if matches!(
                            resp.error_code(),
                            Some(
                                "approval_consumed"
                                    | "approval_denied"
                                    | "approval_invalidated"
                                    | "approval_expired"
                                    | "approval_not_found"
                            )
                        ) {
                            pending_refs.retain(|p| p != &aref);
                        }
                        oracle.clear_pending_actions();
                    }
                }
                5 => {
                    if let Some(aref) = pending_refs.pop() {
                        let resp = daemon.handle_admin_request(
                            op_uid,
                            AdminRequest::Deny {
                                approval_ref: aref.clone(),
                                reason: format!("sim-deny-{step}"),
                            },
                        );
                        trace.push(format!(
                            "{step}:deny({aref},ec={},err={:?})",
                            resp.exit_code,
                            resp.error_code()
                        ));
                    }
                }
                6 => {
                    adm_lim += 2;
                    sum_lim += 500;
                    std::fs::write(root.join("target.toml"), make_toml(adm_lim, sum_lim)).unwrap();
                    drop(daemon);
                    daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
                    let _ = daemon.handle_admin_request(op_uid, AdminRequest::Resume);
                    trace.push(format!("{step}:bump_restart({adm_lim},{sum_lim})"));
                }
                7 => {
                    if let Some((u_wk, u_att)) = unknown_attempts.pop() {
                        let ne = daemon.handle_admin_request(
                            op_uid,
                            AdminRequest::ResolveNotExecuted {
                                attempt_ref: u_att.clone(),
                                reason: "sim-nonexec".into(),
                                close: false,
                                confirm: true,
                            },
                        );
                        if ne.exit_code == 0 {
                            let u_item = u_wk.strip_prefix("sim:").unwrap();
                            oracle.set_step_action(SimUpstreamAction::CommitRespond201);
                            let rep = daemon.handle_admin_request(
                                op_uid,
                                AdminRequest::ResolveReplace {
                                    attempt_ref: u_att,
                                    params_json: format!(
                                        r#"{{"item":"{u_item}","amount":0,"currency":"usd"}}"#
                                    ),
                                    confirm: true,
                                    wait_secs: 5,
                                },
                            );
                            oracle.clear_pending_actions();
                            trace.push(format!(
                                "{step}:gated_replace({u_wk},ec={},err={:?})",
                                rep.exit_code,
                                rep.error_code()
                            ));
                        }
                    }
                }
                8 => {
                    let _ = daemon.handle_admin_request(
                        op_uid,
                        AdminRequest::List {
                            route: None,
                            since_unix: None,
                            limit: Some(50),
                            cursor: None,
                            scope: AdminListScope::PendingApprovals,
                        },
                    );
                }
                _ => {
                    let _ = daemon.handle_admin_request(
                        op_uid,
                        AdminRequest::Pause {
                            reason: Some("sim-pause".into()),
                        },
                    );
                    let _ = daemon.handle_admin_request(op_uid, AdminRequest::Resume);
                }
            }

            let db = Connection::open(root.join("effects.sqlite3")).unwrap();
            let (cur_adm, cur_sum, att_sum, overlap): (i64, i64, i64, i64) = db
                .query_row(
                    "SELECT
                        (SELECT admission_seq FROM authority WHERE id = 1),
                        (SELECT sum_used FROM allowance WHERE id = 1),
                        (SELECT COALESCE(SUM(sum_debit), 0) FROM attempts),
                        (SELECT COUNT(*) FROM approvals a JOIN attempts t ON a.approval_ref = t.approval_ref)",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert!(
                cur_adm >= prev_adm_seq,
                "admission_seq regressed: {cur_adm} < {prev_adm_seq}"
            );
            assert!(
                cur_sum >= prev_sum_used,
                "sum_used regressed: {cur_sum} < {prev_sum_used}"
            );
            assert_eq!(cur_sum, att_sum, "sum_used != SUM(attempts.sum_debit)");
            assert_eq!(
                overlap, 0,
                "approval_ref overlap between approvals and attempts"
            );
            prev_adm_seq = cur_adm;
            prev_sum_used = cur_sum;
            oracle.assert_at_most_once_per_idem_key(seed_idx, &trace);
        }

        drop(daemon);
        drop(oracle);
        let _ = std::fs::remove_dir_all(&base);
    }
}
