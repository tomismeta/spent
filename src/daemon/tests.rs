#![forbid(unsafe_code)]

use super::*;
use crate::ipc::{AdminListScope, AdminRequest, AgentRequest, NextAction};
use crate::os::{canonicalize_root_and_check_sockets, random_uuid_v4};
use rusqlite::Connection;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

#[test]
fn waiter_settlement_and_monotonic_health_floor_behave_accurately() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-dunit-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_str = "[target]\norigin = \"https://api.github.com\"\n[routes.fire]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/fire\"\nbody_required = [\"x\"]\nbody_allowed = [\"x\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n";
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    let policy_digest = TargetConfig::parse_str(cfg_str)
        .unwrap()
        .policy_digest()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.github.com",
        "none",
        &policy_digest,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let now = now_unix_secs();
    let db = Connection::open(root.join("effects.sqlite3")).unwrap();
    let bfp: String = db
        .query_row("SELECT binding_fp FROM authority WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let dummy_dig = "a".repeat(64);
    db.execute(
        "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix)
         VALUES ('w-u1', 'u1-wk', 'fire', ?1, ?2, ?2, 0, ?3, 'settled', 2, 1, ?4, ?4)",
        rusqlite::params![bfp, dummy_dig, i64::from(euid()), now],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix)
         VALUES ('att-old-abort', 'w-u1', 0, 1, 'aborted_local', '{}', '{\"x\":1}', '/fire', 'POST', ?1, 0, ?2, ?2)",
        rusqlite::params![policy_digest, now],
    )
    .unwrap();
    db.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, receipt_json, created_at_unix, updated_at_unix)
         VALUES ('att-new-ok', 'w-u1', 0, 2, 'http_success_validated', '{}', '{\"x\":1}', '/fire', 'POST', ?1, 0, '{\"id\":999}', ?2, ?2)",
        rusqlite::params![policy_digest, now],
    )
    .unwrap();
    drop(db);

    let settled = daemon.wait_for_attempt_settlement("u1-wk", "att-old-abort", 1, false);
    assert_eq!(settled.exit_code, 2);
    assert_eq!(settled.error_code(), Some("aborted_local"));
    let data = settled.data.unwrap();
    assert_eq!(data["attempt_ref"], "att-old-abort");
    assert!(data.get("receipt").is_none());

    {
        let mut inner = daemon.state.lock().unwrap();
        inner.traffic.server_not_before_unix = now - 60;
        inner.traffic.restriction_until_mono_ms = daemon.mono_ms().saturating_add(30_000);
    }
    let health = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(health.data.as_ref().unwrap()["health"], json!("waiting"));

    drop(daemon);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn credential_rotation_preserves_duplicate_fence_and_rejects_principal_or_origin_drift() {
    use crate::ipc::AgentRequest;
    use crate::json_strict::sha256_hex_parts;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let principal_id = Arc::new(Mutex::new(42u64));
    let seen_auth_headers = Arc::new(Mutex::new(Vec::<String>::new()));
    let hold_next_post = Arc::new(Mutex::new(None::<(mpsc::Sender<()>, mpsc::Receiver<()>)>));

    let st_c = Arc::clone(&stop);
    let pid_c = Arc::clone(&principal_id);
    let hdrs_c = Arc::clone(&seen_auth_headers);
    let hold_c = Arc::clone(&hold_next_post);
    let srv = thread::spawn(move || {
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
                    let Some(hdr_end) = hdr_end else {
                        continue;
                    };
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
                    if let Some(auth) = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_owned())
                    }) {
                        hdrs_c.lock().unwrap().push(auth);
                    }
                    let first = head.lines().next().unwrap_or("");
                    if first.starts_with("GET /user ") {
                        let pid = *pid_c.lock().unwrap();
                        let body = format!(r#"{{"id":{pid}}}"#);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    } else if first.starts_with("POST /fire ") {
                        if let Some((tx, rx)) = hold_c.lock().unwrap().take() {
                            let _ = tx.send(());
                            let _ = rx.recv_timeout(Duration::from_secs(5));
                        }
                        let body = r#"{"id":500}"#;
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    } else {
                        let body = r#"{"ok":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-rot-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let cred_path = root.join("credential");
    let secret1 = "secret-gen-one-xyz";
    let secret2 = "secret-gen-two-xyz";
    let secret3 = "secret-gen-three-xyz";
    fs::write(&cred_path, secret1).unwrap();
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();

    let raw_cfg = "[target]\n\
         origin = \"https://api.example.com\"\n\
         identity_path = \"/user\"\n\
         identity_pointer = \"/id\"\n\
         [target.auth]\n\
         credential_file = \"credential\"\n\
         [routes.read_ok]\n\
         kind = \"read\"\n\
         safe_read = true\n\
         method = \"GET\"\n\
         path = \"/ping\"\n\
         success_statuses = [200]\n\
         response = \"json\"\n\
         [routes.fire]\n\
         kind = \"mutation\"\n\
         method = \"POST\"\n\
         path = \"/fire\"\n\
         body_required = [\"x\"]\n\
         body_allowed = [\"x\"]\n\
         success_statuses = [201]\n\
         response = \"json\"\n\
         receipt_pointer = \"/id\"\n";
    let mut config = TargetConfig::parse_str(raw_cfg).unwrap();
    config.target.loopback_relay = Some(format!("http://{addr}"));
    let policy_digest = config.policy_digest().unwrap();

    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let fp1 = sha256_hex_parts(&[
        b"spent.credential.header.v1\0",
        b"authorization",
        b"\0",
        b"Bearer ",
        b"\0",
        secret1.as_bytes(),
    ]);
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            &fp1,
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    let (store, _) = AuthorityStore::open_existing(&canon.path, Some(&anchor)).unwrap();
    let cred = load_credential(store.root_dir(), &config).unwrap();
    let auth = store.load_authority().unwrap();
    let now_unix = now_unix_secs();
    let runtime_cache = DaemonRuntimeCache::build(
        &config,
        &DestinationPolicy::LoopbackRelay(addr),
        store.root_dir_arc(),
        store.checkpoint_due_flag(),
        &auth.authority_uuid,
    )
    .unwrap();
    let daemon = Arc::new(TargetDaemon {
        canonical: canon.clone(),
        config,
        runtime_cache,
        custody: CustodyMode::SingleUid,
        controller_uid: euid(),
        recovered_orphans: 0,
        started_instant: Instant::now(),
        next_traffic_seq: AtomicU64::new(1),
        active_agent_connections: AtomicUsize::new(0),
        active_admin_connections: AtomicUsize::new(0),
        pending_lifecycle_events_count: AtomicUsize::new(0),
        pinned_binding_fp: OnceLock::new(),
        drain_signal_name: OnceLock::new(),
        drain_deadline: OnceLock::new(),
        shutdown_wake: WakePipe::new().unwrap(),
        notify_shutdown_lock: Mutex::new(()),
        stderr_emit_lock: Mutex::new(false),
        state: Mutex::new(DaemonInner {
            store,
            credential: cred,
            binding_verified_this_boot: false,
            binding_epoch: 1,
            binding_probe: None,
            next_probe_ticket: 0,
            credential_rotations_since_start: 0,
            last_binding_verified_unix: None,
            clock_anchor_unix: now_unix.max(auth.clock_high_water_unix),
            clock_anchor_mono_secs: 0,
            persisted_clock_discontinuity: auth.clock_discontinuity,
            traffic: TrafficGateState::from_persisted(
                auth.breaker,
                auth.server_not_before_unix,
                auth.restriction_reason,
                0,
                now_unix,
                0,
            ),
            activity: RequestActivity::new(now_unix),
            work_action_counts: WorkActionCounts::default(),
            work_action_counts_dirty: false,
            active_senders: HashMap::new(),
            active_reconciliations: HashSet::new(),
            failed_evidence_attempts: HashSet::new(),
            storage_fault: None,
            lifecycle_events_enabled: false,
            last_committed_lifecycle: LifecycleState::Unbound,
            pending_lifecycle_events: VecDeque::new(),
        }),
        attempt_condvar: Condvar::new(),
        sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
    });

    daemon.verify_binding_live(true).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let (tx_in, rx_in) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    *hold_next_post.lock().unwrap() = Some((tx_in, rx_rel));

    let d_bg = Arc::clone(&daemon);
    let inflight = thread::spawn(move || {
        d_bg.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "fire".into(),
                work_key: Some("rot-wk-1".into()),
                params_json: r#"{"x":1}"#.into(),
                wait_secs: 5,
            },
        )
    });
    rx_in.recv_timeout(Duration::from_secs(5)).unwrap();

    let tmp_cred = root.join("credential.new");
    fs::write(&tmp_cred, secret2).unwrap();
    fs::set_permissions(&tmp_cred, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&tmp_cred, &cred_path).unwrap();

    let drifted = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("rot-wk-2".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(drifted.exit_code, 2);
    assert_eq!(drifted.error_code(), Some("paused"));

    let _ = tx_rel.send(());
    let first_done = inflight.join().unwrap();
    assert_eq!(first_done.exit_code, 0);

    let resumed = daemon.handle_admin_request(euid(), AdminRequest::Resume);
    assert_eq!(resumed.exit_code, 0);

    let replay = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("rot-wk-1".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay.exit_code, 0);
    assert_eq!(replay.data.as_ref().unwrap()["replayed"], json!(true));

    *principal_id.lock().unwrap() = 999;
    let tmp_cred3 = root.join("credential.new3");
    fs::write(&tmp_cred3, secret3).unwrap();
    fs::set_permissions(&tmp_cred3, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&tmp_cred3, &cred_path).unwrap();

    let bad_resume = daemon.handle_admin_request(euid(), AdminRequest::Resume);
    assert_eq!(bad_resume.exit_code, 3);
    assert_eq!(bad_resume.error_code(), Some("binding_verification_failed"));

    let db = Connection::open(root.join("effects.sqlite3")).unwrap();
    db.execute(
        "UPDATE authority SET target_origin = 'https://other.example.com' WHERE id = 1",
        [],
    )
    .unwrap();
    drop(db);
    let hits_before_origin_block = seen_auth_headers.lock().unwrap().len();
    let blocked_read = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_ok".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(blocked_read.exit_code, 3);
    assert_eq!(blocked_read.error_code(), Some("origin_mismatch"));
    assert_eq!(
        seen_auth_headers.lock().unwrap().len(),
        hits_before_origin_block,
        "origin mismatch must block outbound credential-bearing read without sending"
    );

    stop.store(true, Ordering::Release);
    let _ = srv.join();
    drop(daemon);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn operator_uid_authorizes_admin_and_agent_sockets() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-opuid-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let op_uid = euid().saturating_add(1000);
    let cfg_str = format!(
        "[target]\norigin = \"https://api.github.com\"\noperator_uid = {op_uid}\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n"
    );
    fs::write(root.join("target.toml"), &cfg_str).unwrap();
    let policy_digest = TargetConfig::parse_str(&cfg_str)
        .unwrap()
        .policy_digest()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.github.com",
            "unbound",
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    let daemon = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    assert!(daemon.peer_is_authorized_admin(euid()));
    assert!(daemon.peer_is_authorized_admin(op_uid));
    assert!(!daemon.peer_is_authorized_admin(op_uid + 1));
    assert!(daemon.peer_is_authorized_agent(op_uid, 99999));
    assert!(!daemon.peer_is_authorized_agent(op_uid + 1, 99999));

    let health = daemon.handle_admin_request(op_uid, AdminRequest::Health);
    let hdata = health.data.unwrap();
    assert_eq!(hdata["custody"]["operator_uid"], op_uid);
    assert_eq!(hdata["custody"]["operator_separation"], false);

    drop(daemon);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn synthetic_credential_sentinel_never_leaks_across_wire_echo_ipc_or_sqlite() {
    use crate::ipc::AgentRequest;
    use crate::json_strict::sha256_hex_parts;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::Duration;

    let sentinel = "SPENT_LEAK_SENTINEL_8f3a91c2";
    let escaped_sentinel = r"\u0053PENT_LEAK_SENTINEL_8f3a91c2";

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let post_n = Arc::new(AtomicUsize::new(0));
    let st_c = Arc::clone(&stop);
    let pn_c = Arc::clone(&post_n);
    let srv = thread::spawn(move || {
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
                    let first = head.lines().next().unwrap_or("");
                    let (status, body) = if first.starts_with("GET /user ") {
                        (200, r#"{"id":77}"#.to_owned())
                    } else if first.starts_with("POST /fire ") {
                        match pn_c.fetch_add(1, Ordering::AcqRel) {
                            0 => (201, format!(r#"{{"id":1,"ok":true,"echo":"{sentinel}"}}"#)),
                            1 => (
                                201,
                                format!(r#"{{"id":2,"ok":true,"echo":"{escaped_sentinel}"}}"#),
                            ),
                            _ => (201, format!(r#"{{"id":3,"ok":"wrong-{sentinel}"}}"#)),
                        }
                    } else {
                        (200, format!(r#"{{"echo":"{sentinel}"}}"#))
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nX-Custom-Echo: {sentinel}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-sent-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let cred_path = root.join("credential");
    fs::write(&cred_path, format!("{sentinel}\n")).unwrap();
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o400)).unwrap();

    let raw_cfg = "[target]\n\
         origin = \"https://api.example.com\"\n\
         identity_path = \"/user\"\n\
         identity_pointer = \"/id\"\n\
         [target.auth]\n\
         credential_file = \"credential\"\n\
         [routes.read_echo]\n\
         kind = \"read\"\n\
         safe_read = true\n\
         method = \"GET\"\n\
         path = \"/echo\"\n\
         success_statuses = [200]\n\
         response = \"json\"\n\
         [routes.fire]\n\
         kind = \"mutation\"\n\
         method = \"POST\"\n\
         path = \"/fire\"\n\
         body_required = [\"x\"]\n\
         body_allowed = [\"x\"]\n\
         success_statuses = [201]\n\
         response = \"json\"\n\
         assert_json = { \"/ok\" = true }\n\
         receipt_pointer = \"/id\"\n";
    let mut config = TargetConfig::parse_str(raw_cfg).unwrap();
    config.target.loopback_relay = Some(format!("http://{addr}"));
    let policy_digest = config.policy_digest().unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let fp = sha256_hex_parts(&[
        b"spent.credential.header.v1\0",
        b"authorization",
        b"\0",
        b"Bearer ",
        b"\0",
        sentinel.as_bytes(),
    ]);
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            &fp,
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    let (store, _) = AuthorityStore::open_existing(&canon.path, Some(&anchor)).unwrap();
    let cred = load_credential(store.root_dir(), &config).unwrap();
    let auth = store.load_authority().unwrap();
    let now_unix = now_unix_secs();
    let runtime_cache = DaemonRuntimeCache::build(
        &config,
        &DestinationPolicy::LoopbackRelay(addr),
        store.root_dir_arc(),
        store.checkpoint_due_flag(),
        &auth.authority_uuid,
    )
    .unwrap();
    let daemon = Arc::new(TargetDaemon {
        canonical: canon,
        config,
        runtime_cache,
        custody: CustodyMode::SingleUid,
        controller_uid: euid(),
        recovered_orphans: 0,
        started_instant: Instant::now(),
        next_traffic_seq: AtomicU64::new(1),
        active_agent_connections: AtomicUsize::new(0),
        active_admin_connections: AtomicUsize::new(0),
        pending_lifecycle_events_count: AtomicUsize::new(0),
        pinned_binding_fp: OnceLock::new(),
        drain_signal_name: OnceLock::new(),
        drain_deadline: OnceLock::new(),
        shutdown_wake: WakePipe::new().unwrap(),
        notify_shutdown_lock: Mutex::new(()),
        stderr_emit_lock: Mutex::new(false),
        state: Mutex::new(DaemonInner {
            store,
            credential: cred,
            binding_verified_this_boot: false,
            binding_epoch: 1,
            binding_probe: None,
            next_probe_ticket: 0,
            credential_rotations_since_start: 0,
            last_binding_verified_unix: None,
            clock_anchor_unix: now_unix.max(auth.clock_high_water_unix),
            clock_anchor_mono_secs: 0,
            persisted_clock_discontinuity: auth.clock_discontinuity,
            traffic: TrafficGateState::from_persisted(
                auth.breaker,
                auth.server_not_before_unix,
                auth.restriction_reason,
                0,
                now_unix,
                0,
            ),
            activity: RequestActivity::new(now_unix),
            work_action_counts: WorkActionCounts::default(),
            work_action_counts_dirty: false,
            active_senders: HashMap::new(),
            active_reconciliations: HashSet::new(),
            failed_evidence_attempts: HashSet::new(),
            storage_fault: None,
            lifecycle_events_enabled: false,
            last_committed_lifecycle: LifecycleState::Unbound,
            pending_lifecycle_events: VecDeque::new(),
        }),
        attempt_condvar: Condvar::new(),
        sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
    });

    daemon.verify_binding_live(true).unwrap();
    let mut ipc_outputs = Vec::new();
    ipc_outputs.push(
        serde_json::to_string(&daemon.handle_admin_request(euid(), AdminRequest::Resume)).unwrap(),
    );
    for (idx, wk) in ["s-raw", "s-esc", "s-assert"].iter().enumerate() {
        let r = daemon.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "fire".into(),
                work_key: Some((*wk).into()),
                params_json: format!(r#"{{"x":{idx}}}"#),
                wait_secs: 5,
            },
        );
        assert_eq!(
            r.exit_code, 4,
            "{wk} must fail closed on echoed secret/assertion"
        );
        ipc_outputs.push(serde_json::to_string(&r).unwrap());
        ipc_outputs.push(
            serde_json::to_string(&daemon.handle_admin_request(
                euid(),
                AdminRequest::InspectWork {
                    work_key: (*wk).into(),
                    cursor: None,
                },
            ))
            .unwrap(),
        );
    }
    let read_r = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "read_echo".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(read_r.exit_code, 3);
    assert_eq!(read_r.error_code(), Some("read_contract_violation"));
    ipc_outputs.push(serde_json::to_string(&read_r).unwrap());
    ipc_outputs.push(
        serde_json::to_string(&daemon.handle_admin_request(euid(), AdminRequest::Health)).unwrap(),
    );
    ipc_outputs.push(
        serde_json::to_string(&daemon.handle_agent_request(euid(), AgentRequest::Capabilities))
            .unwrap(),
    );

    let sentinel_lower = sentinel.to_ascii_lowercase();
    for blob in &ipc_outputs {
        assert!(
            !blob.to_ascii_lowercase().contains(&sentinel_lower),
            "sentinel leaked in IPC JSON: {blob}"
        );
    }

    drop(daemon);
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    for path in [
        root.join("effects.sqlite3"),
        root.join("effects.sqlite3-wal"),
    ] {
        if let Ok(bytes) = fs::read(&path) {
            let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            assert!(
                !text.contains(&sentinel_lower),
                "sentinel leaked in {}",
                path.display()
            );
        }
    }
    for entry in fs::read_dir(&anchor).unwrap().flatten() {
        if let Ok(bytes) = fs::read(entry.path()) {
            let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            assert!(
                !text.contains(&sentinel_lower),
                "sentinel leaked in witness {}",
                entry.path().display()
            );
        }
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn read_fault_classification_and_oversized_half_open_probe_release() {
    use crate::ipc::NextAction;
    use crate::traffic::{Breaker, BreakerState, apply_oversized_response_breaker, claim_probe};
    use crate::transport::TransportFault;

    for transient in [
        TransportFault::ConnectionLost,
        TransportFault::ResponseInterrupted,
        TransportFault::ConnectTimeout,
        TransportFault::PreDispatchIo,
        TransportFault::DnsFailure,
    ] {
        let r = TargetDaemon::read_transport_failure(transient, None);
        assert_eq!(r.exit_code, 2, "{transient:?}");
        assert_eq!(r.error_code(), Some(transient.as_str()));
        assert_eq!(r.next, NextAction::RetrySameRequest);
        assert_eq!(r.retry_after, Some(1));
    }

    let big = TargetDaemon::read_transport_failure(TransportFault::ResponseTooLarge, Some(200));
    assert_eq!(big.exit_code, 3);
    assert_eq!(big.error_code(), Some("response_too_large"));
    assert_eq!(big.next, NextAction::FixInput);
    assert_eq!(big.data.unwrap()["http_status"], 200);

    let ce =
        TargetDaemon::read_transport_failure(TransportFault::UnsupportedContentEncoding, Some(200));
    assert_eq!(ce.exit_code, 3);
    assert_eq!(ce.error_code(), Some("unsupported_content_encoding"));
    assert_eq!(ce.next, NextAction::OperatorRequired);
    assert_eq!(ce.data.unwrap()["http_status"], 200);

    for op_fault in [
        TransportFault::DestinationBlocked,
        TransportFault::TlsFailure,
        TransportFault::InvalidHeader,
        TransportFault::UnsupportedMethod,
    ] {
        let r = TargetDaemon::read_transport_failure(op_fault, None);
        assert_eq!(r.exit_code, 3, "{op_fault:?}");
        assert_eq!(r.error_code(), Some(op_fault.as_str()));
        assert_eq!(r.next, NextAction::OperatorRequired);
    }

    let open = Breaker {
        state: BreakerState::Open,
        strikes: 2,
        last_failure_ms: Some(1_000),
        until_ms: 10_000,
        owner: None,
        last_applied_start_seq: 1,
    };
    let claimed = claim_probe(open, 10_500, 99, true);
    assert!(claimed.won);
    assert_eq!(claimed.breaker.state, BreakerState::HalfOpen);
    assert_eq!(claimed.breaker.owner, Some(99));

    let released = apply_oversized_response_breaker(claimed.breaker, Some(99), 99, 11_000);
    assert_eq!(released.state, BreakerState::Open);
    assert_eq!(released.strikes, 2);
    assert!(released.owner.is_none());
    assert!(released.until_ms > 11_000);
}

#[test]
fn basic_form_and_query_param_wire_custody_and_live_wal_redaction() {
    use crate::ipc::AgentRequest;
    use crate::json_strict::sha256_hex_parts;
    use crate::traffic::TrafficResponseHeaders;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    let th = TrafficResponseHeaders {
        retry_after: Some("SENTINEL_TRAFFIC_HDR".into()),
        ratelimit_remaining: Some("0".into()),
        ratelimit_reset: None,
    };
    assert!(!format!("{th:?}").contains("SENTINEL_TRAFFIC_HDR"));

    let basic_token = "sk_test_STRIPE_SENTINEL_99";
    let basic_raw = format!("{basic_token}:");
    let basic_b64 = "c2tfdGVzdF9TVFJJUEVfU0VOVElORUxfOTk6";

    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    l1.set_nonblocking(true).unwrap();
    let addr1 = l1.local_addr().unwrap();
    let stop1 = Arc::new(AtomicBool::new(false));
    type WireObs = Vec<(String, String, Vec<u8>)>;
    let obs1: Arc<Mutex<WireObs>> = Arc::new(Mutex::new(Vec::new()));
    let stop1_t = Arc::clone(&stop1);
    let obs1_t = Arc::clone(&obs1);
    let srv1 = thread::spawn(move || {
        while !stop1_t.load(Ordering::Acquire) {
            match l1.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        match sock.read(&mut tmp) {
                            Ok(0) | Err(_) => break 0,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p + 4;
                                }
                            }
                        }
                    };
                    if header_end == 0 {
                        continue;
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let clen: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + clen {
                        match sock.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let first = head.lines().next().unwrap_or("").to_owned();
                    let body_in = buf[header_end..header_end + clen].to_vec();
                    obs1_t
                        .lock()
                        .unwrap()
                        .push((first.clone(), head.clone(), body_in.clone()));
                    let (status, resp_body) = if first.starts_with("GET /v1/account ") {
                        (200, r#"{"id":"acct_stripe_1"}"#.to_owned())
                    } else if first.starts_with("POST /v1/payment_intents ") {
                        if body_in.windows(4).any(|w| w == b"echo") {
                            (
                                200,
                                format!(
                                    r#"{{"object":"payment_intent","id":"pi_1","b64":"{basic_b64}"}}"#
                                ),
                            )
                        } else {
                            (
                                200,
                                r#"{"object":"payment_intent","id":"pi_ok_42"}"#.to_owned(),
                            )
                        }
                    } else {
                        (
                            200,
                            format!(r#"{{"object":"payment_intent","tok":"{basic_token}"}}"#),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let id1 = random_uuid_v4().unwrap();
    let base1 = PathBuf::from(format!("/tmp/spent-s5b-{}", &id1[..8]));
    let root1 = base1.join("r");
    let anchor1 = base1.join("a");
    fs::create_dir_all(&root1).unwrap();
    fs::set_permissions(&root1, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root1.join("credential"), format!("{basic_raw}\n")).unwrap();
    fs::set_permissions(root1.join("credential"), fs::Permissions::from_mode(0o400)).unwrap();
    let stripe_toml = include_str!("../../examples/stripe.toml");
    let mut cfg1 = TargetConfig::parse_str(stripe_toml).unwrap();
    cfg1.target.loopback_relay = Some(format!("http://{addr1}"));
    let pd1 = cfg1.policy_digest().unwrap();
    let canon1 = canonicalize_root_and_check_sockets(&root1).unwrap();
    let fp1 = sha256_hex_parts(&[b"spent.credential.basic.v1\0", basic_raw.as_bytes()]);
    drop(
        AuthorityStore::init(
            &canon1.path,
            "https://api.stripe.com",
            &fp1,
            &pd1,
            cfg1.sum_domain_spec(),
            Some(&anchor1),
        )
        .unwrap(),
    );
    let (store1, _) = AuthorityStore::open_existing(&canon1.path, Some(&anchor1)).unwrap();
    let cred1 = load_credential(store1.root_dir(), &cfg1).unwrap();
    let auth1 = store1.load_authority().unwrap();
    let now_u = now_unix_secs();
    let runtime_cache1 = DaemonRuntimeCache::build(
        &cfg1,
        &DestinationPolicy::LoopbackRelay(addr1),
        store1.root_dir_arc(),
        store1.checkpoint_due_flag(),
        &auth1.authority_uuid,
    )
    .unwrap();
    let d1 = Arc::new(TargetDaemon {
        canonical: canon1,
        config: cfg1,
        runtime_cache: runtime_cache1,
        custody: CustodyMode::SingleUid,
        controller_uid: euid(),
        recovered_orphans: 0,
        started_instant: Instant::now(),
        next_traffic_seq: AtomicU64::new(1),
        active_agent_connections: AtomicUsize::new(0),
        active_admin_connections: AtomicUsize::new(0),
        pending_lifecycle_events_count: AtomicUsize::new(0),
        pinned_binding_fp: OnceLock::new(),
        drain_signal_name: OnceLock::new(),
        drain_deadline: OnceLock::new(),
        shutdown_wake: WakePipe::new().unwrap(),
        notify_shutdown_lock: Mutex::new(()),
        stderr_emit_lock: Mutex::new(false),
        state: Mutex::new(DaemonInner {
            store: store1,
            credential: cred1,
            binding_verified_this_boot: false,
            binding_epoch: 1,
            binding_probe: None,
            next_probe_ticket: 0,
            credential_rotations_since_start: 0,
            last_binding_verified_unix: None,
            clock_anchor_unix: now_u.max(auth1.clock_high_water_unix),
            clock_anchor_mono_secs: 0,
            persisted_clock_discontinuity: auth1.clock_discontinuity,
            traffic: TrafficGateState::from_persisted(
                auth1.breaker,
                auth1.server_not_before_unix,
                auth1.restriction_reason,
                0,
                now_u,
                0,
            ),
            activity: RequestActivity::new(now_u),
            work_action_counts: WorkActionCounts::default(),
            work_action_counts_dirty: false,
            active_senders: HashMap::new(),
            active_reconciliations: HashSet::new(),
            failed_evidence_attempts: HashSet::new(),
            storage_fault: None,
            lifecycle_events_enabled: false,
            last_committed_lifecycle: LifecycleState::Unbound,
            pending_lifecycle_events: VecDeque::new(),
        }),
        attempt_condvar: Condvar::new(),
        sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
    });
    d1.verify_binding_live(true).unwrap();
    assert_eq!(
        d1.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let pi_ok = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_payment_intent".into(),
            work_key: Some("stripe:acct-example:test:payment:order-42".into()),
            params_json: r#"{"amount":2500,"currency":"usd","description":"hello world+1","customer":"","metadata[order_id]":"order-42"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(pi_ok.exit_code, 0, "stripe form call failed: {pi_ok:?}");

    let pi_echo = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_payment_intent".into(),
            work_key: Some("stripe:acct-example:test:payment:order-echo".into()),
            params_json: r#"{"amount":100,"currency":"usd","description":"echo","metadata[order_id]":"order-echo"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(pi_echo.exit_code, 4);

    let read_tok_echo = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "get_payment_intent".into(),
            work_key: None,
            params_json: r#"{"payment_intent":"pi_1"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(read_tok_echo.exit_code, 3);
    assert_eq!(read_tok_echo.error_code(), Some("read_contract_violation"));

    let local_leak_wk = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "create_payment_intent".into(),
            work_key: Some(format!("wk-{basic_token}")),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(local_leak_wk.exit_code, 3);
    let local_leak_pause = d1.handle_admin_request(
        euid(),
        AdminRequest::Pause {
            reason: Some(format!("note {basic_b64}")),
        },
    );
    assert_eq!(local_leak_pause.exit_code, 3);

    {
        let recorded = obs1.lock().unwrap();
        let acct = recorded
            .iter()
            .find(|r| r.0 == "GET /v1/account HTTP/1.1")
            .expect("identity probe observed");
        assert!(
            acct.1
                .contains(&format!("authorization: Basic {basic_b64}"))
                || acct
                    .1
                    .contains(&format!("Authorization: Basic {basic_b64}"))
        );
        let post = recorded
            .iter()
            .find(|r| r.0 == "POST /v1/payment_intents HTTP/1.1")
            .expect("form POST observed");
        assert!(
            post.1
                .to_ascii_lowercase()
                .contains("content-type: application/x-www-form-urlencoded")
        );
        assert!(
            post.1
                .to_ascii_lowercase()
                .contains("idempotency-key: spent-")
        );
        assert_eq!(
            String::from_utf8(post.2.clone()).unwrap(),
            "amount=2500&currency=usd&customer=&description=hello+world%2B1&metadata%5Border_id%5D=order-42"
        );
    }

    let db1 = Connection::open(root1.join("effects.sqlite3")).unwrap();
    let stored_body: String = db1
        .query_row(
            "SELECT request_canonical_json FROM attempts WHERE work_id = (SELECT work_id FROM works WHERE work_key = 'stripe:acct-example:test:payment:order-42')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        stored_body,
        r#"{"amount":2500,"currency":"usd","customer":"","description":"hello world+1","metadata[order_id]":"order-42"}"#
    );
    drop(db1);
    drop(d1);
    stop1.store(true, Ordering::Release);
    let _ = srv1.join();
    let _ = fs::remove_dir_all(&base1);

    let q_secret = "QKEY_SENTINEL a+b/c";
    let q_secret_enc = "QKEY_SENTINEL%20a%2Bb%2Fc";
    let q_secret_enc_lower = "QKEY_SENTINEL%20a%2bb%2fc";

    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    l2.set_nonblocking(true).unwrap();
    let addr2 = l2.local_addr().unwrap();
    let stop2 = Arc::new(AtomicBool::new(false));
    let obs2: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stop2_t = Arc::clone(&stop2);
    let obs2_t = Arc::clone(&obs2);
    let srv2 = thread::spawn(move || {
        let mut mut_count = 0usize;
        while !stop2_t.load(Ordering::Acquire) {
            match l2.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let first = text.lines().next().unwrap_or("").to_owned();
                    obs2_t.lock().unwrap().push(first.clone());

                    let (status, body) = if first.starts_with("GET /user?") {
                        (200, r#"{"id":"q-user-1"}"#.to_owned())
                    } else if first.starts_with("GET /items?") {
                        (200, r#"{"ok":true}"#.to_owned())
                    } else if first.starts_with("GET /echo-lower?") {
                        (
                            200,
                            format!(r#"{{"url":"/?api_key={q_secret_enc_lower}"}}"#),
                        )
                    } else if first.starts_with("GET /echo-key?") {
                        (200, format!(r#"{{"{q_secret_enc}":true}}"#))
                    } else if first.starts_with("POST /act?") {
                        mut_count += 1;
                        if mut_count == 1 {
                            drop(sock);
                            continue;
                        } else {
                            (201, format!(r#"{{"id":"m2","leak":"{q_secret_enc}"}}"#))
                        }
                    } else if first.starts_with("GET /events?") {
                        let att = first
                            .split("attempt=")
                            .nth(1)
                            .and_then(|s| s.split('&').next())
                            .unwrap_or("");
                        (
                            200,
                            format!(
                                r#"{{"attempt_ref":"{att}","id":"acc-q-1","receipt":{{"ok":true}}}}"#
                            ),
                        )
                    } else {
                        (200, r#"{"ok":true}"#.to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let id2 = random_uuid_v4().unwrap();
    let base2 = PathBuf::from(format!("/tmp/spent-s5q-{}", &id2[..8]));
    let root2 = base2.join("r");
    let anchor2 = base2.join("a");
    fs::create_dir_all(&root2).unwrap();
    fs::set_permissions(&root2, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root2.join("credential"), format!("{q_secret}\n")).unwrap();
    fs::set_permissions(root2.join("credential"), fs::Permissions::from_mode(0o400)).unwrap();

    let q_toml = r#"[target]
origin = "https://api.example.com"
identity_path = "/user"
identity_pointer = "/id"
[target.auth]
scheme = "query_param"
credential_file = "credential"
query_param_name = "api_key"
allow_query_secret = true

[routes.items]
kind = "read"
safe_read = true
method = "GET"
path = "/items"
query_params = { limit = "positive_integer" }
success_statuses = [200]
response = "json"

[routes.echo_lower]
kind = "read"
safe_read = true
method = "GET"
path = "/echo-lower"
success_statuses = [200]
response = "json"

[routes.echo_key]
kind = "read"
safe_read = true
method = "GET"
path = "/echo-key"
success_statuses = [200]
response = "json"

[routes.act]
kind = "mutation"
method = "POST"
path = "/act"
body_encoding = "none"
query_params = { mode = "safe_segment" }
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
[routes.act.lookup]
path = "/events"
correlation_header = "X-Spent-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/id"
receipt_pointer = "/receipt"
max_lookups = 3
[routes.act.lookup.query]
attempt = "{attempt_ref}"
view = "compact"
"#;
    let mut cfg2 = TargetConfig::parse_str(q_toml).unwrap();
    cfg2.target.loopback_relay = Some(format!("http://{addr2}"));
    let pd2 = cfg2.policy_digest().unwrap();
    let canon2 = canonicalize_root_and_check_sockets(&root2).unwrap();
    let fp2 = sha256_hex_parts(&[
        b"spent.credential.query.v1\0",
        b"api_key",
        b"\0",
        q_secret.as_bytes(),
    ]);
    drop(
        AuthorityStore::init(
            &canon2.path,
            "https://api.example.com",
            &fp2,
            &pd2,
            None,
            Some(&anchor2),
        )
        .unwrap(),
    );
    let (store2, _) = AuthorityStore::open_existing(&canon2.path, Some(&anchor2)).unwrap();
    let cred2 = load_credential(store2.root_dir(), &cfg2).unwrap();
    let auth2 = store2.load_authority().unwrap();
    let runtime_cache2 = DaemonRuntimeCache::build(
        &cfg2,
        &DestinationPolicy::LoopbackRelay(addr2),
        store2.root_dir_arc(),
        store2.checkpoint_due_flag(),
        &auth2.authority_uuid,
    )
    .unwrap();
    let d2 = Arc::new(TargetDaemon {
        canonical: canon2,
        config: cfg2,
        runtime_cache: runtime_cache2,
        custody: CustodyMode::SingleUid,
        controller_uid: euid(),
        recovered_orphans: 0,
        started_instant: Instant::now(),
        next_traffic_seq: AtomicU64::new(1),
        active_agent_connections: AtomicUsize::new(0),
        active_admin_connections: AtomicUsize::new(0),
        pending_lifecycle_events_count: AtomicUsize::new(0),
        pinned_binding_fp: OnceLock::new(),
        drain_signal_name: OnceLock::new(),
        drain_deadline: OnceLock::new(),
        shutdown_wake: WakePipe::new().unwrap(),
        notify_shutdown_lock: Mutex::new(()),
        stderr_emit_lock: Mutex::new(false),
        state: Mutex::new(DaemonInner {
            store: store2,
            credential: cred2,
            binding_verified_this_boot: false,
            binding_epoch: 1,
            binding_probe: None,
            next_probe_ticket: 0,
            credential_rotations_since_start: 0,
            last_binding_verified_unix: None,
            clock_anchor_unix: now_u.max(auth2.clock_high_water_unix),
            clock_anchor_mono_secs: 0,
            persisted_clock_discontinuity: auth2.clock_discontinuity,
            traffic: TrafficGateState::from_persisted(
                auth2.breaker,
                auth2.server_not_before_unix,
                auth2.restriction_reason,
                0,
                now_u,
                0,
            ),
            activity: RequestActivity::new(now_u),
            work_action_counts: WorkActionCounts::default(),
            work_action_counts_dirty: false,
            active_senders: HashMap::new(),
            active_reconciliations: HashSet::new(),
            failed_evidence_attempts: HashSet::new(),
            storage_fault: None,
            lifecycle_events_enabled: false,
            last_committed_lifecycle: LifecycleState::Unbound,
            pending_lifecycle_events: VecDeque::new(),
        }),
        attempt_condvar: Condvar::new(),
        sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
    });

    d2.verify_binding_live(true).unwrap();
    assert_eq!(
        d2.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let mut ipc_blobs = Vec::new();
    let rd_ok = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "items".into(),
            work_key: None,
            params_json: r#"{"limit":5}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(rd_ok.exit_code, 0);
    ipc_blobs.push(serde_json::to_string(&rd_ok).unwrap());

    for echo_route in ["echo_lower", "echo_key"] {
        let r = d2.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: echo_route.into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 5,
            },
        );
        assert_eq!(r.exit_code, 3, "{echo_route} must reject encoded echo");
        assert_eq!(r.error_code(), Some("read_contract_violation"));
        ipc_blobs.push(serde_json::to_string(&r).unwrap());
    }

    let m_drop = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "act".into(),
            work_key: Some("q-wk-1".into()),
            params_json: r#"{"mode":"fast"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(m_drop.exit_code, 4);
    let att_ref = m_drop.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    ipc_blobs.push(serde_json::to_string(&m_drop).unwrap());

    let lk = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(lk.exit_code, 0);
    assert_eq!(
        lk.data.as_ref().unwrap()["attempt"]["state"],
        json!("execution_confirmed")
    );
    ipc_blobs.push(serde_json::to_string(&lk).unwrap());

    let m_echo = d2.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "act".into(),
            work_key: Some("q-wk-2".into()),
            params_json: r#"{"mode":"fast"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(m_echo.exit_code, 4);
    ipc_blobs.push(serde_json::to_string(&m_echo).unwrap());

    let health = d2.handle_admin_request(euid(), AdminRequest::Health);
    let hd = health.data.as_ref().unwrap();
    assert_eq!(hd["credential_source"], "private_file");
    assert_eq!(hd["credential_transport"], "query_param_url_exposed");
    assert_eq!(hd["rotation_mode"], "pause");
    assert!(
        hd["credential_transport_note"]
            .as_str()
            .unwrap()
            .contains("HTTPS request URL")
    );
    ipc_blobs.push(serde_json::to_string(&health).unwrap());
    let insp = d2.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "q-wk-1".into(),
            cursor: None,
        },
    );
    ipc_blobs.push(serde_json::to_string(&insp).unwrap());

    {
        let lines = obs2.lock().unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l == &format!("GET /user?api_key={q_secret_enc} HTTP/1.1"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l == &format!("GET /items?limit=5&api_key={q_secret_enc} HTTP/1.1"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l == &format!("POST /act?mode=fast&api_key={q_secret_enc} HTTP/1.1"))
        );
        assert!(lines.iter().any(|l| {
            l == &format!(
                "GET /events?attempt={att_ref}&view=compact&api_key={q_secret_enc} HTTP/1.1"
            )
        }));
    }

    let db2 = Connection::open(root2.join("effects.sqlite3")).unwrap();
    let persisted_path: String = db2
        .query_row(
            "SELECT resolved_path FROM attempts WHERE attempt_ref = ?1",
            rusqlite::params![att_ref],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(persisted_path, "/act?mode=fast");
    drop(db2);

    let needles = [
        q_secret.to_ascii_lowercase(),
        q_secret_enc.to_ascii_lowercase(),
        "qkey_sentinel".to_owned(),
    ];
    for blob in &ipc_blobs {
        let low = blob.to_ascii_lowercase();
        for n in &needles {
            assert!(!low.contains(n), "query secret leaked in IPC JSON: {blob}");
        }
    }
    for path in [
        root2.join("effects.sqlite3"),
        root2.join("effects.sqlite3-wal"),
    ] {
        if let Ok(bytes) = fs::read(&path) {
            let low = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            for n in &needles {
                assert!(
                    !low.contains(n),
                    "query secret leaked in live {}: needle {n}",
                    path.display()
                );
            }
        }
    }
    for entry in fs::read_dir(&anchor2).unwrap().flatten() {
        if let Ok(bytes) = fs::read(entry.path()) {
            let low = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            for n in &needles {
                assert!(
                    !low.contains(n),
                    "query secret leaked in witness {}",
                    entry.path().display()
                );
            }
        }
    }

    drop(d2);
    stop2.store(true, Ordering::Release);
    let _ = srv2.join();
    let _ = fs::remove_dir_all(&base2);
}

#[test]
fn verify_on_change_single_flight_races_401_and_resume_pause_safety() {
    use crate::ipc::AgentRequest;
    use crate::json_strict::sha256_hex_parts;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::thread;

    enum IdBehavior {
        Ok(u64),
        HoldOnce {
            pid: u64,
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        },
        RateLimit429(u64),
    }

    enum PostBehavior {
        Ok201,
        HoldOnce {
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        },
        Unauthorized401,
        DropAfterRead,
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let id_hits = Arc::new(AtomicUsize::new(0));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let post_auths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let id_behavior: Arc<Mutex<IdBehavior>> = Arc::new(Mutex::new(IdBehavior::Ok(42)));
    let post_behavior: Arc<Mutex<PostBehavior>> = Arc::new(Mutex::new(PostBehavior::Ok201));

    let st_c = Arc::clone(&stop);
    let ih_c = Arc::clone(&id_hits);
    let ph_c = Arc::clone(&post_hits);
    let pa_c = Arc::clone(&post_auths);
    let ib_c = Arc::clone(&id_behavior);
    let pb_c = Arc::clone(&post_behavior);

    let srv = thread::spawn(move || {
        while !st_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let ih = Arc::clone(&ih_c);
                    let ph = Arc::clone(&ph_c);
                    let pa = Arc::clone(&pa_c);
                    let ib = Arc::clone(&ib_c);
                    let pb = Arc::clone(&pb_c);
                    thread::spawn(move || {
                        let mut sock = sock;
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let hdr_end = loop {
                            match sock.read(&mut buf) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    raw.extend_from_slice(&buf[..n]);
                                    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                        break p + 4;
                                    }
                                }
                            }
                        };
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
                                Ok(0) | Err(_) => return,
                                Ok(n) => raw.extend_from_slice(&buf[..n]),
                            }
                        }
                        let auth_hdr = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("authorization")
                                    .then(|| v.trim().to_owned())
                            })
                            .unwrap_or_default();
                        let first = head.lines().next().unwrap_or("");
                        if first.starts_with("GET /user ") {
                            ih.fetch_add(1, Ordering::AcqRel);
                            let action = {
                                let mut g = ib.lock().unwrap();
                                match &*g {
                                    IdBehavior::Ok(pid) => IdBehavior::Ok(*pid),
                                    IdBehavior::RateLimit429(s) => IdBehavior::RateLimit429(*s),
                                    IdBehavior::HoldOnce { pid, .. } => {
                                        let p = *pid;
                                        std::mem::replace(&mut *g, IdBehavior::Ok(p))
                                    }
                                }
                            };
                            match action {
                                IdBehavior::Ok(pid) => {
                                    let body = format!(r#"{{"id":{pid}}}"#);
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                                IdBehavior::HoldOnce {
                                    pid,
                                    entered,
                                    release,
                                } => {
                                    let _ = entered.send(());
                                    let _ = release.recv_timeout(Duration::from_secs(5));
                                    let body = format!(r#"{{"id":{pid}}}"#);
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                                IdBehavior::RateLimit429(secs) => {
                                    let body = r#"{"error":"rate_limited"}"#;
                                    let resp = format!(
                                        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {secs}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                            }
                        } else if first.starts_with("POST /fire ") {
                            ph.fetch_add(1, Ordering::AcqRel);
                            pa.lock().unwrap().push(auth_hdr);
                            let action = {
                                let mut g = pb.lock().unwrap();
                                match &*g {
                                    PostBehavior::Ok201 => PostBehavior::Ok201,
                                    PostBehavior::Unauthorized401 => {
                                        std::mem::replace(&mut *g, PostBehavior::Ok201)
                                    }
                                    PostBehavior::DropAfterRead => {
                                        std::mem::replace(&mut *g, PostBehavior::Ok201)
                                    }
                                    PostBehavior::HoldOnce { .. } => {
                                        std::mem::replace(&mut *g, PostBehavior::Ok201)
                                    }
                                }
                            };
                            match action {
                                PostBehavior::Ok201 => {
                                    let body = r#"{"id":777}"#;
                                    let resp = format!(
                                        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                                PostBehavior::HoldOnce { entered, release } => {
                                    let _ = entered.send(());
                                    let _ = release.recv_timeout(Duration::from_secs(5));
                                    let body = r#"{"id":778}"#;
                                    let resp = format!(
                                        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                                PostBehavior::Unauthorized401 => {
                                    let body = r#"{"error":"unauthorized"}"#;
                                    let resp = format!(
                                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                                PostBehavior::DropAfterRead => {}
                            }
                        } else {
                            let body = r#"{"ok":true}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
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
    let base = PathBuf::from(format!("/tmp/spent-s6rot-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let cred_path = root.join("credential");
    let write_cred = |val: &str| {
        let tmp = root.join(format!("credential.tmp-{}", random_uuid_v4().unwrap()));
        fs::write(&tmp, format!("{val}\n")).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(&tmp, &cred_path).unwrap();
    };
    write_cred("tok_gen_1_alpha");

    let raw_cfg = r#"[target]
origin = "https://api.example.com"
identity_path = "/user"
identity_pointer = "/id"
[target.auth]
credential_file = "credential"
rotation_mode = "verify_on_change"
[target.limits]
max_connections = 64
max_unresolved_attempts = 16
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
receipt_pointer = "/id"
"#;

    let open_daemon = |root_p: &Path, anchor_p: &Path| -> Arc<TargetDaemon> {
        let mut cfg = TargetConfig::parse_str(raw_cfg).unwrap();
        cfg.target.loopback_relay = Some(format!("http://{addr}"));
        let canon = canonicalize_root_and_check_sockets(root_p).unwrap();
        let (store, _) = AuthorityStore::open_existing(&canon.path, Some(anchor_p)).unwrap();
        let auth = store.load_authority().unwrap();
        let loaded = load_credential(store.root_dir(), &cfg).unwrap();
        let active_cred = if auth.lifecycle == LifecycleState::Running
            && credential_generation(&loaded) == auth.credential_fp
        {
            loaded
        } else {
            None
        };
        let now_u = now_unix_secs();
        let runtime_cache = DaemonRuntimeCache::build(
            &cfg,
            &DestinationPolicy::LoopbackRelay(addr),
            store.root_dir_arc(),
            store.checkpoint_due_flag(),
            &auth.authority_uuid,
        )
        .unwrap();
        let d = Arc::new(TargetDaemon {
            canonical: canon,
            config: cfg,
            runtime_cache,
            custody: CustodyMode::SingleUid,
            controller_uid: euid(),
            recovered_orphans: 0,
            started_instant: Instant::now(),
            next_traffic_seq: AtomicU64::new(auth.breaker.last_applied_start_seq.saturating_add(1)),
            active_agent_connections: AtomicUsize::new(0),
            active_admin_connections: AtomicUsize::new(0),
            pending_lifecycle_events_count: AtomicUsize::new(0),
            pinned_binding_fp: OnceLock::new(),
            drain_signal_name: OnceLock::new(),
            drain_deadline: OnceLock::new(),
            shutdown_wake: WakePipe::new().unwrap(),
            notify_shutdown_lock: Mutex::new(()),
            stderr_emit_lock: Mutex::new(false),
            state: Mutex::new(DaemonInner {
                store,
                credential: active_cred,
                binding_verified_this_boot: false,
                binding_epoch: 1,
                binding_probe: None,
                next_probe_ticket: 0,
                credential_rotations_since_start: 0,
                last_binding_verified_unix: None,
                clock_anchor_unix: now_u.max(auth.clock_high_water_unix),
                clock_anchor_mono_secs: 0,
                persisted_clock_discontinuity: auth.clock_discontinuity,
                traffic: TrafficGateState::from_persisted(
                    auth.breaker,
                    auth.server_not_before_unix,
                    auth.restriction_reason,
                    0,
                    now_u,
                    0,
                ),
                activity: RequestActivity::new(now_u),
                work_action_counts: WorkActionCounts::default(),
                work_action_counts_dirty: false,
                active_senders: HashMap::new(),
                active_reconciliations: HashSet::new(),
                failed_evidence_attempts: HashSet::new(),
                storage_fault: None,
                lifecycle_events_enabled: false,
                last_committed_lifecycle: LifecycleState::Unbound,
                pending_lifecycle_events: VecDeque::new(),
            }),
            attempt_condvar: Condvar::new(),
            sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
        });
        d.run_startup_binding_verify();
        d
    };

    let fp1 = sha256_hex_parts(&[
        b"spent.credential.header.v1\0",
        b"authorization",
        b"\0",
        b"Bearer ",
        b"\0",
        b"tok_gen_1_alpha",
    ]);
    let mut init_cfg = TargetConfig::parse_str(raw_cfg).unwrap();
    init_cfg.target.loopback_relay = Some(format!("http://{addr}"));
    let pd = init_cfg.policy_digest().unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            &fp1,
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    let daemon = open_daemon(&root, &anchor);
    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    let initial_bfp: String = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row("SELECT binding_fp FROM authority WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();

    let r_settled = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("s6-settled".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_settled.exit_code, 0);

    *post_behavior.lock().unwrap() = PostBehavior::DropAfterRead;
    let r_unk = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("s6-unknown".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_unk.exit_code, 4);

    let (tx_post_in, rx_post_in) = mpsc::channel();
    let (tx_post_rel, rx_post_rel) = mpsc::channel();
    *post_behavior.lock().unwrap() = PostBehavior::HoldOnce {
        entered: tx_post_in,
        release: rx_post_rel,
    };
    let d_post = Arc::clone(&daemon);
    let held_gen1 = thread::spawn(move || {
        d_post.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "fire".into(),
                work_key: Some("s6-gen1-held".into()),
                params_json: r#"{"x":3}"#.into(),
                wait_secs: 5,
            },
        )
    });
    rx_post_in.recv_timeout(Duration::from_secs(5)).unwrap();

    let hits_before_32 = id_hits.load(Ordering::Acquire);
    let (tx_id_in, rx_id_in) = mpsc::channel();
    let (tx_id_rel, rx_id_rel) = mpsc::channel();
    *id_behavior.lock().unwrap() = IdBehavior::HoldOnce {
        pid: 42,
        entered: tx_id_in,
        release: rx_id_rel,
    };
    write_cred("tok_gen_2_bravo");

    let mut storm = Vec::with_capacity(32);
    for _ in 0..32 {
        let d_c = Arc::clone(&daemon);
        storm.push(thread::spawn(move || {
            d_c.handle_agent_request(
                euid(),
                AgentRequest::Call {
                    route: "ping".into(),
                    work_key: None,
                    params_json: "{}".into(),
                    wait_secs: 5,
                },
            )
        }));
    }
    rx_id_in.recv_timeout(Duration::from_secs(5)).unwrap();
    let unk_during = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("s6-unknown".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(unk_during.exit_code, 4);
    let replay_during = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("s6-settled".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay_during.exit_code, 0);
    assert_eq!(
        replay_during.data.as_ref().unwrap()["replayed"],
        json!(true)
    );

    let _ = tx_id_rel.send(());
    let mut ok_count = 0usize;
    let mut deferred_count = 0usize;
    for h in storm {
        let r = h.join().unwrap();
        match r.exit_code {
            0 => ok_count += 1,
            2 => {
                assert_eq!(r.error_code(), Some("binding_unverified"));
                deferred_count += 1;
            }
            other => panic!("unexpected storm exit {other}: {r:?}"),
        }
    }
    assert_eq!(
        id_hits.load(Ordering::Acquire) - hits_before_32,
        1,
        "32 concurrent callers must trigger EXACTLY ONE identity probe"
    );
    assert!(ok_count >= 1);
    assert_eq!(ok_count + deferred_count, 32);

    let after_bfp: String = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row("SELECT binding_fp FROM authority WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(after_bfp, initial_bfp);

    let r_gen2 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("s6-gen2-post".into()),
            params_json: r#"{"x":4}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_gen2.exit_code, 0);
    let _ = tx_post_rel.send(());
    assert_eq!(held_gen1.join().unwrap().exit_code, 0);
    {
        let auths = post_auths.lock().unwrap();
        assert!(auths.iter().any(|h| h == "Bearer tok_gen_1_alpha"));
        assert!(auths.iter().any(|h| h == "Bearer tok_gen_2_bravo"));
    }

    let posts_before_401 = post_hits.load(Ordering::Acquire);
    *post_behavior.lock().unwrap() = PostBehavior::Unauthorized401;
    let r_401 = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("s6-401-no-retry".into()),
            params_json: r#"{"x":401}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_401.exit_code, 4);
    assert_eq!(post_hits.load(Ordering::Acquire), posts_before_401 + 1);

    let (tx_in1, rx_in1) = mpsc::channel();
    let (tx_rel1, rx_rel1) = mpsc::channel();
    *id_behavior.lock().unwrap() = IdBehavior::HoldOnce {
        pid: 42,
        entered: tx_in1,
        release: rx_rel1,
    };
    write_cred("tok_gen_3_charlie");
    let d_r1 = Arc::clone(&daemon);
    let h_r1 = thread::spawn(move || {
        d_r1.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "ping".into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 5,
            },
        )
    });
    rx_in1.recv_timeout(Duration::from_secs(5)).unwrap();
    write_cred("tok_gen_4_delta");
    let _ = tx_rel1.send(());
    let res_r1 = h_r1.join().unwrap();
    assert_eq!(res_r1.exit_code, 2);
    assert_eq!(res_r1.error_code(), Some("binding_unverified"));
    assert_eq!(
        daemon.persisted_lifecycle().unwrap(),
        LifecycleState::Running
    );
    let res_r1_next = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(res_r1_next.exit_code, 0);

    let (tx_in2, rx_in2) = mpsc::channel();
    let (tx_rel2, rx_rel2) = mpsc::channel();
    *id_behavior.lock().unwrap() = IdBehavior::HoldOnce {
        pid: 42,
        entered: tx_in2,
        release: rx_rel2,
    };
    write_cred("tok_gen_5_echo");
    let d_r2 = Arc::clone(&daemon);
    let h_r2 = thread::spawn(move || {
        d_r2.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "ping".into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 5,
            },
        )
    });
    rx_in2.recv_timeout(Duration::from_secs(5)).unwrap();
    let pause_r = daemon.handle_admin_request(
        euid(),
        AdminRequest::Pause {
            reason: Some("maint_window".into()),
        },
    );
    assert_eq!(pause_r.exit_code, 0);
    let _ = tx_rel2.send(());
    let res_r2 = h_r2.join().unwrap();
    assert_eq!(res_r2.exit_code, 2);
    assert_eq!(res_r2.error_code(), Some("paused"));
    let health_after_pause = daemon.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        health_after_pause.data.as_ref().unwrap()["lifecycle"],
        "paused"
    );
    assert_eq!(
        health_after_pause.data.as_ref().unwrap()["pause_reason"],
        "maint_window"
    );

    let (tx_in3, rx_in3) = mpsc::channel();
    let (tx_rel3, rx_rel3) = mpsc::channel();
    *id_behavior.lock().unwrap() = IdBehavior::HoldOnce {
        pid: 42,
        entered: tx_in3,
        release: rx_rel3,
    };
    let d_r3 = Arc::clone(&daemon);
    let h_r3 = thread::spawn(move || d_r3.handle_admin_request(euid(), AdminRequest::Resume));
    rx_in3.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        daemon
            .handle_admin_request(
                euid(),
                AdminRequest::Pause {
                    reason: Some("abort_resume".into()),
                },
            )
            .exit_code,
        0
    );
    let _ = tx_rel3.send(());
    let res_r3 = h_r3.join().unwrap();
    assert_eq!(res_r3.exit_code, 3);
    assert_eq!(
        daemon.persisted_lifecycle().unwrap(),
        LifecycleState::Paused
    );

    assert_eq!(
        daemon
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    *id_behavior.lock().unwrap() = IdBehavior::Ok(999);
    write_cred("tok_gen_6_wrong_principal");
    let drift_r = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(drift_r.exit_code, 3);
    assert_eq!(drift_r.error_code(), Some("binding_verification_failed"));
    assert_eq!(
        daemon.persisted_lifecycle().unwrap(),
        LifecycleState::Paused
    );
    let pr: Option<String> = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row("SELECT pause_reason FROM authority WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(pr.as_deref(), Some("principal_drift_detected"));

    *id_behavior.lock().unwrap() = IdBehavior::Ok(42);
    write_cred("tok_gen_7_startup_paused");
    drop(daemon);
    let d_paused_boot = open_daemon(&root, &anchor);
    assert_eq!(
        d_paused_boot.persisted_lifecycle().unwrap(),
        LifecycleState::Paused
    );
    assert_eq!(
        d_paused_boot
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    drop(d_paused_boot);

    *id_behavior.lock().unwrap() = IdBehavior::RateLimit429(1);
    write_cred("tok_gen_8_startup_auto");
    let d_rl_boot = open_daemon(&root, &anchor);
    assert_eq!(
        d_rl_boot.persisted_lifecycle().unwrap(),
        LifecycleState::Running
    );
    let deferred_boot = d_rl_boot.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(deferred_boot.exit_code, 2);
    assert_eq!(deferred_boot.error_code(), Some("traffic_restricted"));
    *id_behavior.lock().unwrap() = IdBehavior::Ok(42);
    let wait_ms = deferred_boot.retry_after.unwrap_or(1).saturating_add(1) * 1000;
    thread::sleep(Duration::from_millis(wait_ms));
    let recovered_boot = d_rl_boot.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(recovered_boot.exit_code, 0);

    drop(d_rl_boot);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn watchdog_scope_superseded_failure_and_manual_lookup_accounting() {
    use crate::ipc::AgentRequest;
    use crate::json_strict::sha256_hex_parts;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::thread;

    enum IdMode {
        Ok,
        Hold401Once {
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        },
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let id_mode = Arc::new(Mutex::new(IdMode::Ok));
    let st_c = Arc::clone(&stop);
    let im_c = Arc::clone(&id_mode);
    let srv = thread::spawn(move || {
        while !st_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let im = Arc::clone(&im_c);
                    thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let head = String::from_utf8_lossy(&buf[..n]);
                        let first = head.lines().next().unwrap_or("");
                        if first.starts_with("GET /user ") || first.starts_with("GET /v2/user ") {
                            let action = {
                                let mut g = im.lock().unwrap();
                                match &*g {
                                    IdMode::Ok => IdMode::Ok,
                                    IdMode::Hold401Once { .. } => {
                                        std::mem::replace(&mut *g, IdMode::Ok)
                                    }
                                }
                            };
                            match action {
                                IdMode::Ok => {
                                    let body = r#"{"id":42}"#;
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                                IdMode::Hold401Once { entered, release } => {
                                    let _ = entered.send(());
                                    let _ = release.recv_timeout(Duration::from_secs(5));
                                    let body = r#"{"error":"expired"}"#;
                                    let resp = format!(
                                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes());
                                }
                            }
                        } else if first.starts_with("POST /fire ") {
                            let body = r#"{"id":100}"#;
                            let resp = format!(
                                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
                        } else {
                            let body = r#"{"ok":true}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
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
    let base = PathBuf::from(format!("/tmp/spent-r1fix-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let cred_path = root.join("credential");
    let write_cred = |val: &str| {
        let tmp = root.join(format!("cred.tmp-{}", random_uuid_v4().unwrap()));
        fs::write(&tmp, format!("{val}\n")).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(&tmp, &cred_path).unwrap();
    };
    write_cred("tok_r1_gen_a");

    let make_daemon = |id_path: &str| -> Arc<TargetDaemon> {
        let raw_cfg = format!(
            r#"[target]
origin = "https://api.example.com"
identity_path = "{id_path}"
identity_pointer = "/id"
[target.auth]
credential_file = "credential"
rotation_mode = "verify_on_change"
[target.limits]
shutdown_grace_ms = 200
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
receipt_pointer = "/id"
"#
        );
        let mut cfg = TargetConfig::parse_str(&raw_cfg).unwrap();
        cfg.target.loopback_relay = Some(format!("http://{addr}"));
        let canon = canonicalize_root_and_check_sockets(&root).unwrap();
        let (store, _) = AuthorityStore::open_existing(&canon.path, Some(&anchor)).unwrap();
        let auth = store.load_authority().unwrap();
        let loaded = load_credential(store.root_dir(), &cfg).unwrap();
        let active_cred = if auth.lifecycle == LifecycleState::Running
            && credential_generation(&loaded) == auth.credential_fp
        {
            loaded
        } else {
            None
        };
        let now_u = now_unix_secs();
        let runtime_cache = DaemonRuntimeCache::build(
            &cfg,
            &DestinationPolicy::LoopbackRelay(addr),
            store.root_dir_arc(),
            store.checkpoint_due_flag(),
            &auth.authority_uuid,
        )
        .unwrap();
        let d = Arc::new(TargetDaemon {
            canonical: canon,
            config: cfg,
            runtime_cache,
            custody: CustodyMode::SingleUid,
            controller_uid: euid(),
            recovered_orphans: 0,
            started_instant: Instant::now(),
            next_traffic_seq: AtomicU64::new(1),
            active_agent_connections: AtomicUsize::new(0),
            active_admin_connections: AtomicUsize::new(0),
            pending_lifecycle_events_count: AtomicUsize::new(0),
            pinned_binding_fp: OnceLock::new(),
            drain_signal_name: OnceLock::new(),
            drain_deadline: OnceLock::new(),
            shutdown_wake: WakePipe::new().unwrap(),
            notify_shutdown_lock: Mutex::new(()),
            stderr_emit_lock: Mutex::new(false),
            state: Mutex::new(DaemonInner {
                store,
                credential: active_cred,
                binding_verified_this_boot: false,
                binding_epoch: 1,
                binding_probe: None,
                next_probe_ticket: 0,
                credential_rotations_since_start: 0,
                last_binding_verified_unix: None,
                clock_anchor_unix: now_u.max(auth.clock_high_water_unix),
                clock_anchor_mono_secs: 0,
                persisted_clock_discontinuity: auth.clock_discontinuity,
                traffic: TrafficGateState::from_persisted(
                    auth.breaker,
                    auth.server_not_before_unix,
                    auth.restriction_reason,
                    0,
                    now_u,
                    0,
                ),
                activity: RequestActivity::new(now_u),
                work_action_counts: WorkActionCounts::default(),
                work_action_counts_dirty: false,
                active_senders: HashMap::new(),
                active_reconciliations: HashSet::new(),
                failed_evidence_attempts: HashSet::new(),
                storage_fault: None,
                lifecycle_events_enabled: false,
                last_committed_lifecycle: LifecycleState::Unbound,
                pending_lifecycle_events: VecDeque::new(),
            }),
            attempt_condvar: Condvar::new(),
            sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
        });
        d.run_startup_binding_verify();
        d
    };

    let fp = sha256_hex_parts(&[
        b"spent.credential.header.v1\0",
        b"authorization",
        b"\0",
        b"Bearer ",
        b"\0",
        b"tok_r1_gen_a",
    ]);
    let init_pd = "0".repeat(64);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            &fp,
            &init_pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    let d = make_daemon("/user");
    assert_eq!(
        d.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    let settled = d.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("r1-scope-wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(settled.exit_code, 0);
    let att_ref = settled.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let _ = d.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref,
            reason: "manual_check".into(),
            execution_id: None,
            confirm: true,
        },
    );
    let health = d.handle_admin_request(euid(), AdminRequest::Health);
    let lookup_cat = health.data.as_ref().unwrap()["request_activity"]["categories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["category"] == "lookup")
        .unwrap();
    assert_eq!(lookup_cat["usable"], 0);

    let (tx_in, rx_in) = mpsc::channel();
    let (tx_rel, rx_rel) = mpsc::channel();
    *id_mode.lock().unwrap() = IdMode::Hold401Once {
        entered: tx_in,
        release: rx_rel,
    };
    write_cred("tok_r1_gen_b_expired");
    let d_b = Arc::clone(&d);
    let h_b = thread::spawn(move || {
        d_b.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "ping".into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 5,
            },
        )
    });
    rx_in.recv_timeout(Duration::from_secs(5)).unwrap();
    write_cred("tok_r1_gen_c_valid");
    let _ = tx_rel.send(());
    let res_b = h_b.join().unwrap();
    assert_eq!(res_b.exit_code, 2);
    assert_eq!(res_b.error_code(), Some("binding_unverified"));
    assert_eq!(d.persisted_lifecycle().unwrap(), LifecycleState::Running);
    let res_c = d.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(res_c.exit_code, 0);

    {
        let _held_state = d.state.lock().unwrap();
        let d_sig = Arc::clone(&d);
        let t0 = Instant::now();
        let h_sig = thread::spawn(move || d_sig.begin_shutdown());
        let _deadline = h_sig.join().unwrap();
        assert!(t0.elapsed() < Duration::from_millis(50));
        assert!(d.is_draining());
    }
    drop(d);

    let d_scope = make_daemon("/v2/user");
    assert_eq!(
        d_scope.persisted_lifecycle().unwrap(),
        LifecycleState::Paused
    );
    let res_scope = d_scope.handle_admin_request(euid(), AdminRequest::Resume);
    assert_eq!(res_scope.exit_code, 3);
    assert_eq!(res_scope.error_code(), Some("binding_verification_failed"));
    assert!(
        res_scope
            .error_message()
            .unwrap_or("")
            .contains("binding_scope_changed")
    );
    drop(d_scope);

    let d_orig = make_daemon("/user");
    assert_eq!(
        d_orig
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    let replay = d_orig.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "fire".into(),
            work_key: Some("r1-scope-wk".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay.exit_code, 0);
    assert_eq!(replay.data.as_ref().unwrap()["replayed"], json!(true));

    drop(d_orig);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn observability_capabilities_frozen_lookup_remaining_capacity_and_continuity_health() {
    use crate::ipc::{AgentRequest, NextAction};
    use serde_json::{Value, json};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_s = Arc::clone(&stop);
    let lookup_calls = Arc::new(AtomicUsize::new(0));
    let lookup_calls_s = Arc::clone(&lookup_calls);
    let srv = thread::spawn(move || {
        while !stop_s.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let (status, body) = if first.starts_with("GET /user ") {
                        ("200 OK", r#"{"id":77}"#)
                    } else if first.starts_with("POST /ok ") {
                        ("200 OK", r#"{"id":"ok-1"}"#)
                    } else if first.starts_with("POST /flaky ") {
                        ("500 Internal Server Error", r#"{"err":"boom"}"#)
                    } else if first.starts_with("GET /lookup/") {
                        let call_idx = lookup_calls_s.fetch_add(1, Ordering::AcqRel);
                        if call_idx == 0 {
                            ("200 OK", r#"{"ref":"other-attempt","id":"none"}"#)
                        } else {
                            ("200 OK", "not-valid-json{{{")
                        }
                    } else {
                        ("200 OK", r#"{"ok":true}"#)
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

    let id = crate::os::random_uuid_v4().unwrap();
    let base = std::env::temp_dir().join(format!("spent-obs-{}", &id[..8]));
    let root = base.join("t");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let make_cfg = |include_lookup: bool| {
        let lookup_block = if include_lookup {
            r#"
[routes.flaky.lookup]
path = "/lookup/{attempt_ref}"
correlation_header = "X-Corr"
match_attempt_ref_pointer = "/ref"
execution_id_pointer = "/id"
max_lookups = 2
"#
        } else {
            ""
        };
        format!(
            r#"[target]
origin = "https://api.obs.example"
loopback_relay = "http://{addr}"
identity_path = "/user"
identity_pointer = "/id"

[target.limits]
max_unresolved_attempts = 1
max_work_keys = 2

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"

[routes.plain_ok]
kind = "mutation"
method = "POST"
path = "/ok"
idempotency_key_header = "Idempotency-Key"
body_allowed = ["x"]
success_statuses = [200]
response = "json"
receipt_pointer = "/id"

[routes.flaky]
kind = "mutation"
method = "POST"
path = "/flaky"
body_allowed = ["x"]
success_statuses = [200]
response = "json"
{lookup_block}
"#
        )
    };
    let init_cfg_str = make_cfg(true);
    let init_pd = TargetConfig::parse_str(&init_cfg_str)
        .unwrap()
        .policy_digest()
        .unwrap();
    fs::write(root.join("target.toml"), &init_cfg_str).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    AuthorityStore::init(
        &canon.path,
        "https://api.obs.example",
        "none",
        &init_pd,
        None,
        Some(&anchor),
    )
    .unwrap();

    let d = Arc::new(TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap());
    assert_eq!(
        d.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let caps = d.handle_agent_request(euid(), AgentRequest::Capabilities);
    assert_eq!(caps.exit_code, 0);
    let routes = caps.data.unwrap()["routes"].as_array().unwrap().clone();
    let by_name = |n: &str| routes.iter().find(|r| r["route"] == n).unwrap();
    assert_eq!(by_name("plain_ok")["sends_idempotency_key"], json!(true));
    assert_eq!(by_name("flaky")["sends_idempotency_key"], json!(false));
    assert_eq!(by_name("ping")["sends_idempotency_key"], json!(false));

    let h0 = d.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(h0.data.as_ref().unwrap()["health"], json!("ok"));
    let hd0 = h0.data.unwrap();
    assert_eq!(hd0["continuity_verified"], json!(true));
    assert!(hd0.get("continuity_error").is_none());
    assert_eq!(hd0["capacity"]["max_unresolved_attempts"], json!(1));
    assert_eq!(hd0["capacity"]["unresolved_headroom"], json!(1));
    assert_eq!(hd0["capacity"]["work_keys"], json!(0));
    assert_eq!(hd0["capacity"]["max_work_keys"], json!(2));
    assert_eq!(hd0["capacity"]["work_keys_remaining"], json!(2));
    assert!(hd0["capacity"]["free_disk_bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        hd0["capacity"]["min_free_disk_bytes"],
        json!(16 * 1024 * 1024)
    );
    assert_eq!(hd0["capacity"]["disk_reserve_ok"], json!(true));

    let r_ok = d.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "plain_ok".into(),
            work_key: Some("obs-wk-1".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_ok.exit_code, 0);

    let r_unk = d.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "flaky".into(),
            work_key: Some("obs-wk-2".into()),
            params_json: r#"{"x":2}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_unk.exit_code, 4);

    let h1 = d.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(h1.data.as_ref().unwrap()["health"], json!("needs_operator"));
    assert_eq!(h1.next, NextAction::OperatorRequired);
    let hd1 = h1.data.unwrap();
    assert_eq!(hd1["continuity_verified"], json!(true));
    assert_eq!(hd1["unresolved_attempts"], json!(1));
    assert_eq!(hd1["capacity"]["unresolved_headroom"], json!(0));
    assert_eq!(hd1["capacity"]["work_keys"], json!(2));
    assert_eq!(hd1["capacity"]["work_keys_remaining"], json!(0));

    let replay = d.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "plain_ok".into(),
            work_key: Some("obs-wk-1".into()),
            params_json: r#"{"x":1}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay.exit_code, 0);
    assert_eq!(replay.data.as_ref().unwrap()["replayed"], json!(true));

    let insp_plain = d.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "obs-wk-1".into(),
            cursor: None,
        },
    );
    assert!(
        insp_plain.data.unwrap()["work"]["attempts"][0]
            .get("lookup_remaining")
            .is_none()
    );

    let insp_agent = d.handle_agent_request(
        euid(),
        AgentRequest::InspectWork {
            work_key: "obs-wk-2".into(),
        },
    );
    assert!(
        insp_agent.data.unwrap()["work"]["attempts"][0]
            .get("lookup_remaining")
            .is_none()
    );

    let insp_admin = d.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "obs-wk-2".into(),
            cursor: None,
        },
    );
    let att_admin = &insp_admin.data.as_ref().unwrap()["work"]["attempts"][0];
    let att_ref = att_admin["attempt_ref"].as_str().unwrap().to_owned();
    assert_eq!(att_admin["lookup_count"], json!(0));
    assert_eq!(att_admin["lookup_remaining"], json!(2));

    let lk1 = d.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(lk1.exit_code, 4);
    let lk1_att = &lk1.data.as_ref().unwrap()["attempt"];
    assert_eq!(lk1_att["lookup_count"], json!(1));
    assert_eq!(lk1_att["lookup_remaining"], json!(1));
    drop(d);

    fs::write(root.join("target.toml"), make_cfg(false)).unwrap();
    let d2 = Arc::new(TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap());
    assert_eq!(
        d2.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let insp_after_cfg = d2.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "obs-wk-2".into(),
            cursor: None,
        },
    );
    let att_after_cfg = &insp_after_cfg.data.as_ref().unwrap()["work"]["attempts"][0];
    assert_eq!(att_after_cfg["lookup_count"], json!(1));
    assert_eq!(att_after_cfg["lookup_remaining"], json!(1));

    let lk2 = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(lk2.exit_code, 4);
    let lk2_att = &lk2.data.as_ref().unwrap()["attempt"];
    assert_eq!(lk2_att["lookup_count"], json!(2));
    assert_eq!(lk2_att["lookup_remaining"], json!(0));

    let lk3 = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveLookup {
            attempt_ref: att_ref.clone(),
        },
    );
    assert_eq!(lk3.exit_code, 3);
    assert_eq!(lk3.error_code(), Some("lookup_limit_reached"));

    let resolve_ok = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveExecuted {
            attempt_ref: att_ref,
            reason: "verified_manually".into(),
            execution_id: Some("man-1".into()),
            confirm: true,
        },
    );
    assert_eq!(resolve_ok.exit_code, 0);
    let h_after_resolve = d2.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_after_resolve.data.as_ref().unwrap()["health"],
        json!("needs_operator")
    );
    assert_eq!(
        h_after_resolve.data.as_ref().unwrap()["actions"]["authority"],
        json!(["max_work_keys_reached"])
    );
    assert_eq!(
        h_after_resolve.data.as_ref().unwrap()["actions"]["unresolved_works"],
        json!(0)
    );

    let wpath = fs::read_dir(&anchor)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("witness"))
        .unwrap();
    let orig_witness = fs::read(&wpath).unwrap();

    fs::remove_file(&wpath).unwrap();
    let h_missing = d2.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_missing.data.as_ref().unwrap()["health"],
        json!("needs_operator")
    );
    assert_eq!(h_missing.next, NextAction::OperatorRequired);
    let hmd = h_missing.data.unwrap();
    assert_eq!(hmd["continuity_verified"], json!(false));
    assert!(
        hmd["continuity_error"]
            .as_str()
            .unwrap()
            .contains("witness disappeared")
    );

    let mut bad_w: Value =
        serde_json::from_slice(&orig_witness[b"SPENT-WITNESS-3\n".len()..]).unwrap();
    bad_w["admission_seq"] = json!(999);
    let bad_bytes = format!(
        "SPENT-WITNESS-3\n{}\n",
        serde_json::to_string(&bad_w).unwrap()
    );
    fs::write(&wpath, bad_bytes).unwrap();
    let h_mismatch = d2.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_mismatch.data.as_ref().unwrap()["health"],
        json!("needs_operator")
    );
    assert_eq!(h_mismatch.next, NextAction::OperatorRequired);
    let hmmd = h_mismatch.data.unwrap();
    assert_eq!(hmmd["continuity_verified"], json!(false));
    assert!(
        hmmd["continuity_error"]
            .as_str()
            .unwrap()
            .contains("witness mismatch")
    );

    fs::write(&wpath, orig_witness).unwrap();
    let h_restored = d2.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_restored.data.as_ref().unwrap()["continuity_verified"],
        json!(true)
    );
    assert_eq!(
        h_restored.data.as_ref().unwrap()["actions"]["authority"],
        json!(["max_work_keys_reached"])
    );
    drop(d2);

    let high_disk_cfg = make_cfg(false).replace(
        "max_work_keys = 2",
        "max_work_keys = 2\nmin_free_disk_bytes = 9223372036854775807",
    );
    fs::write(root.join("target.toml"), high_disk_cfg).unwrap();
    let d3 = Arc::new(TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap());
    assert_eq!(
        d3.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    let h_low_disk = d3.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_low_disk.data.as_ref().unwrap()["health"],
        json!("needs_operator")
    );
    assert_eq!(h_low_disk.next, NextAction::OperatorRequired);
    let hld = h_low_disk.data.unwrap();
    assert_eq!(hld["continuity_verified"], json!(true));
    assert_eq!(hld["capacity"]["disk_reserve_ok"], json!(false));

    drop(d3);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn lifecycle_event_queue_preserves_rapid_commit_order_without_collapse() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-lcevt-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_str = "[target]\norigin = \"https://api.example.test\"\n[routes.fire]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/fire\"\nbody_allowed = [\"x\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n";
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    let pd = TargetConfig::parse_str(cfg_str)
        .unwrap()
        .policy_digest()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.example.test",
        "none",
        &pd,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let daemon = TargetDaemon::open_local(canon, Some(&anchor)).unwrap();
    {
        let mut inner = daemon.state.lock().unwrap();
        inner.lifecycle_events_enabled = true;
        inner.last_committed_lifecycle = LifecycleState::Unbound;
        daemon.note_committed_lifecycle(&mut inner, LifecycleState::Running);
        daemon.note_committed_lifecycle(&mut inner, LifecycleState::Running);
        daemon.note_committed_lifecycle(&mut inner, LifecycleState::Paused);
        daemon.note_committed_lifecycle(&mut inner, LifecycleState::Running);
        let queued: Vec<LifecycleState> = inner.pending_lifecycle_events.drain(..).collect();
        assert_eq!(
            queued,
            vec![
                LifecycleState::Running,
                LifecycleState::Paused,
                LifecycleState::Running,
            ]
        );
    }
    drop(daemon);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn clean_reads_skip_sqlite_writes_while_outage_persists_across_reopen() {
    use crate::ipc::AgentRequest;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-read-nowrite-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let fail_reads = Arc::new(AtomicBool::new(false));
    let fail_c = Arc::clone(&fail_reads);

    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let resp = if line.starts_with("GET /me ") {
                        let body = r#"{"account":"acct-fast"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else if fail_c.load(Ordering::Acquire) {
                        let body = r#"{"error":"upstream_down"}"#;
                        format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        let body = r#"{"item":"ok"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = format!(
        r#"
[target]
origin = "https://api.example.test"
loopback_relay = "http://{addr}"
identity_path = "/me"
identity_pointer = "/account"

[routes.get_item]
kind = "read"
method = "GET"
path = "/items/{{id}}"
path_params = {{ id = "safe_segment" }}
success_statuses = [200]
response = "json"
safe_read = true
"#
    );
    fs::write(root.join("target.toml"), &cfg).unwrap();
    let pd = TargetConfig::parse_str(&cfg)
        .unwrap()
        .policy_digest()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.example.test",
        "unbound",
        &pd,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let daemon = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let resumed = daemon.handle_admin_request(euid(), AdminRequest::Resume);
    assert_eq!(resumed.exit_code, 0);

    let observer = Connection::open(root.join("effects.sqlite3")).unwrap();
    let data_ver_before: i64 = observer
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();

    for i in 0..20 {
        let r = daemon.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "get_item".into(),
                work_key: None,
                params_json: format!(r#"{{"id":"item-{i}"}}"#),
                wait_secs: 0,
            },
        );
        assert_eq!(r.exit_code, 0, "clean read {i} failed: {r:?}");
        assert_eq!(r.data.unwrap()["body"]["item"], json!("ok"));
    }

    let data_ver_after_clean: i64 = observer
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(data_ver_before, data_ver_after_clean);

    fail_reads.store(true, Ordering::Release);
    let err_r = daemon.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "get_item".into(),
            work_key: None,
            params_json: r#"{"id":"err"}"#.into(),
            wait_secs: 0,
        },
    );
    assert_ne!(err_r.exit_code, 0);

    let data_ver_after_err: i64 = observer
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();
    assert_ne!(data_ver_after_clean, data_ver_after_err);

    let breaker_json: String = observer
        .query_row(
            "SELECT breaker_json FROM traffic_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let breaker_val: Value = serde_json::from_str(&breaker_json).unwrap();
    assert_eq!(breaker_val["strikes"].as_u64(), Some(1));

    drop(daemon);

    let reopened = TargetDaemon::open_local(canon, Some(&anchor)).unwrap();
    {
        let inner = reopened.state.lock().unwrap();
        assert_eq!(inner.traffic.breaker.strikes, 1);
    }
    let data_ver_before_recover: i64 = observer
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();
    reopened.run_startup_binding_verify();
    let data_ver_after_recover: i64 = observer
        .query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap();
    assert_ne!(data_ver_before_recover, data_ver_after_recover);
    let recovered_breaker_json: String = observer
        .query_row(
            "SELECT breaker_json FROM traffic_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let recovered_val: Value = serde_json::from_str(&recovered_breaker_json).unwrap();
    assert_eq!(recovered_val["strikes"].as_u64(), Some(0));

    drop(observer);
    drop(reopened);

    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase_a_replays_before_policy_and_enforces_c1_c2_and_intent_mismatch() {
    use crate::ipc::{AgentRequest, NextAction};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let posts = Arc::new(AtomicUsize::new(0));
    let posts_c = Arc::clone(&posts);
    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let (status, body) = if line.starts_with("GET /me ") {
                        ("200 OK", r#"{"id":"acct-1"}"#)
                    } else if line.starts_with("POST /pay ") {
                        posts_c.fetch_add(1, Ordering::AcqRel);
                        ("201 Created", r#"{"id":"pay_1"}"#)
                    } else {
                        ("200 OK", r#"{"ok":true}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-s2-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let make_cfg = |include_pay: bool, max_amount: i64, static_tag: &str| -> String {
        let pay_block = if include_pay {
            format!(
                r#"
[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_required = ["amount", "order_id"]
body_allowed = ["amount", "order_id"]
static_body = {{ tag = "{static_tag}" }}
work_key_template = "pay:{{order_id}}"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
[routes.pay.body_bounds]
amount = {{ min_int = 1, max_int = {max_amount} }}
order_id = {{ max_bytes = 32 }}
"#
            )
        } else {
            String::new()
        };
        format!(
            r#"[target]
origin = "https://api.example.test"
loopback_relay = "http://{addr}"
identity_path = "/me"
identity_pointer = "/id"

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"
{pay_block}
"#
        )
    };

    let cfg1 = make_cfg(true, 1000, "v1");
    let pd1 = TargetConfig::parse_str(&cfg1)
        .unwrap()
        .policy_digest()
        .unwrap();
    fs::write(root.join("target.toml"), &cfg1).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.test",
            "unbound",
            &pd1,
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

    let c1_bad = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:ord-1".into()),
            params_json: r#"{"amount":1500,"order_id":"ord-1"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(c1_bad.exit_code, 1);
    assert_eq!(c1_bad.error_code(), Some("body_bound_violation"));
    assert_eq!(c1_bad.next, NextAction::FixInput);

    let c2_bad = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:wrong".into()),
            params_json: r#"{"amount":500,"order_id":"ord-1"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(c2_bad.exit_code, 1);
    assert_eq!(c2_bad.error_code(), Some("work_key_mismatch"));
    assert_eq!(c2_bad.next, NextAction::FixInput);
    assert_eq!(c2_bad.data.as_ref().unwrap()["route"], "pay");
    assert!(!serde_json::to_string(&c2_bad).unwrap().contains("ord-1"));

    let c2_r1 = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:ord:1".into()),
            params_json: r#"{"amount":500,"order_id":"ord:1"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(c2_r1.exit_code, 0);

    let ok = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:ord-2".into()),
            params_json: r#"{"amount":500,"order_id":"ord-2"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(ok.exit_code, 0);
    assert_eq!(posts.load(Ordering::Acquire), 2);

    let unauth = d1.handle_agent_request(
        euid().saturating_add(77),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:ord-2".into()),
            params_json: r#"{"amount":500,"order_id":"ord-2"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(unauth.exit_code, 3);
    assert_eq!(unauth.error_code(), Some("unauthorized"));
    assert_eq!(unauth.next, NextAction::OperatorRequired);

    assert_eq!(
        d1.handle_admin_request(
            euid(),
            AdminRequest::Pause {
                reason: Some("retire".into()),
            },
        )
        .exit_code,
        0
    );
    drop(d1);

    fs::write(root.join("target.toml"), make_cfg(false, 100, "v1")).unwrap();
    let d_retired = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let replay_retired = d_retired.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:ord-2".into()),
            params_json: r#"{"amount":500,"order_id":"ord-2"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay_retired.exit_code, 0);
    assert_eq!(
        replay_retired.data.as_ref().unwrap()["replayed"],
        json!(true)
    );
    assert_eq!(posts.load(Ordering::Acquire), 2);
    drop(d_retired);

    fs::write(root.join("target.toml"), make_cfg(true, 100, "v2")).unwrap();
    let d_tight = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let replay_tight = d_tight.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:ord-2".into()),
            params_json: r#"{"amount":500,"order_id":"ord-2"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay_tight.exit_code, 0);
    assert_eq!(replay_tight.data.as_ref().unwrap()["replayed"], json!(true));

    assert_eq!(
        d_tight
            .handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );
    {
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        let (bfp, pd): (String, String) = db
            .query_row(
                "SELECT binding_fp, policy_digest FROM authority WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let (_, _, pdig) =
            crate::route::canonicalize_params_and_digest(br#"{"amount":50,"order_id":"ord-3"}"#)
                .unwrap();
        let old_idig = "c".repeat(64);
        let now = now_unix_secs();
        db.execute(
            "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix)
             VALUES ('w-elig', 'pay:ord-3', 'pay', ?1, ?2, ?3, 0, ?4, 'after_local_abort', 1, 1, ?5, ?5)",
            rusqlite::params![bfp, old_idig, pdig, i64::from(euid()), now],
        )
        .unwrap();
        db.execute(
            "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix)
             VALUES ('att-elig-1', 'w-elig', 0, 99, 'aborted_local', '{}', '{\"amount\":50,\"order_id\":\"ord-3\"}', '/pay', 'POST', ?1, 0, ?2, ?2)",
            rusqlite::params![pd, now],
        )
        .unwrap();
    }
    let intent_mm = d_tight.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("pay:ord-3".into()),
            params_json: r#"{"amount":50,"order_id":"ord-3"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(intent_mm.exit_code, 3);
    assert_eq!(intent_mm.error_code(), Some("work_intent_mismatch"));
    assert_eq!(intent_mm.next, NextAction::OperatorRequired);
    assert_eq!(posts.load(Ordering::Acquire), 2);

    drop(d_tight);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn finite_allowance_enforces_ceilings_zero_debit_live_bump_domain_pin_and_i5_retirement() {
    use crate::ipc::{AgentRequest, NextAction};
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let posts = Arc::new(AtomicUsize::new(0));
    let posts_c = Arc::clone(&posts);
    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let (status, body) = if line.starts_with("GET /me ") {
                        ("200 OK", r#"{"id":"acct-allow"}"#)
                    } else if line.starts_with("POST /pay ") {
                        let idx = posts_c.fetch_add(1, Ordering::AcqRel) + 1;
                        if idx == 3 {
                            ("500 Internal Server Error", r#"{"err":"boom"}"#)
                        } else {
                            ("201 Created", r#"{"id":"p_ok"}"#)
                        }
                    } else {
                        ("200 OK", r#"{"ok":true}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-s3-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let make_cfg = |adm_limit: i64, sum_limit: i64, unit: &str, include_mut: bool| -> String {
        let mut_block = if include_mut {
            format!(
                r#"
[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_required = ["amount", "currency"]
body_allowed = ["amount", "currency"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
[routes.pay.body_bounds]
amount = {{ min_int = 0, max_int = 1000 }}
currency = {{ enum = ["{unit}"] }}
"#
            )
        } else {
            String::new()
        };
        format!(
            r#"[target]
origin = "https://api.example.test"
loopback_relay = "http://{addr}"
identity_path = "/me"
identity_pointer = "/id"

[allowance.admissions]
limit = {adm_limit}

[allowance.sum]
field = "amount"
unit_field = "currency"
unit_value = "{unit}"
limit = {sum_limit}

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"
{mut_block}
"#
        )
    };

    let cfg0 = make_cfg(3, 100, "eur", true);
    let parsed0 = TargetConfig::parse_str(&cfg0).unwrap();
    fs::write(root.join("target.toml"), &cfg0).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.test",
            "unbound",
            &parsed0.policy_digest().unwrap(),
            parsed0.sum_domain_spec(),
            Some(&anchor),
        )
        .unwrap(),
    );

    let cfg_usd = make_cfg(3, 100, "usd", true);
    fs::write(root.join("target.toml"), &cfg_usd).unwrap();
    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    assert_eq!(
        d1.handle_admin_request(euid(), AdminRequest::Resume)
            .exit_code,
        0
    );

    let caps = d1.handle_agent_request(euid(), AgentRequest::Capabilities);
    assert_eq!(
        caps.data.as_ref().unwrap()["allowance"]["admissions"]["limit"],
        json!(3)
    );
    assert_eq!(
        caps.data.as_ref().unwrap()["allowance"]["sum"]["limit"],
        json!(100)
    );

    let r1 = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("a-1".into()),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 0);

    let r_over = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("a-over".into()),
            params_json: r#"{"amount":1,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_over.exit_code, 3);
    assert_eq!(r_over.error_code(), Some("sum_limit_exceeded"));
    assert_eq!(r_over.next, NextAction::OperatorRequired);
    assert!(r_over.retry_after.is_none());

    let r_zero = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("a-zero".into()),
            params_json: r#"{"amount":0,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_zero.exit_code, 0);

    let r_unk = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("a-3".into()),
            params_json: r#"{"amount":0,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_unk.exit_code, 4);
    let att3 = r_unk.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    assert_eq!(
        d1.handle_admin_request(
            euid(),
            AdminRequest::ResolveNotExecuted {
                attempt_ref: att3.clone(),
                reason: "verified_not_executed".into(),
                close: false,
                confirm: true,
            },
        )
        .exit_code,
        0
    );

    let h_exh = d1.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_exh.data.as_ref().unwrap()["health"],
        json!("needs_operator")
    );
    assert_eq!(
        h_exh.data.as_ref().unwrap()["allowance"]["admissions"]["used"],
        json!(3)
    );
    assert_eq!(
        h_exh.data.as_ref().unwrap()["allowance"]["admissions"]["remaining"],
        json!(0)
    );
    assert_eq!(
        h_exh.data.as_ref().unwrap()["allowance"]["sum"]["used"],
        json!(100)
    );
    assert_eq!(
        h_exh.data.as_ref().unwrap()["allowance"]["sum"]["remaining"],
        json!(0)
    );

    let rep_blocked = d1.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: att3.clone(),
            params_json: r#"{"amount":0,"currency":"usd"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_blocked.exit_code, 3);
    assert_eq!(rep_blocked.error_code(), Some("admission_limit_exceeded"));
    assert!(rep_blocked.retry_after.is_none());

    let replay_exh = d1.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("a-1".into()),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay_exh.exit_code, 0);
    assert_eq!(replay_exh.data.as_ref().unwrap()["replayed"], json!(true));

    let cseq_before: i64 = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT continuity_seq FROM authority WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(d1);

    fs::write(root.join("target.toml"), make_cfg(5, 250, "eur", true)).unwrap();
    assert!(
        TargetDaemon::open(canon.clone(), Some(&anchor))
            .err()
            .is_some_and(|e| e.contains("allowance.sum"))
    );

    fs::write(root.join("target.toml"), make_cfg(5, 250, "usd", true)).unwrap();
    let d2 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let cseq_after: i64 = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT continuity_seq FROM authority WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cseq_before, cseq_after);

    let rep_ok = d2.handle_admin_request(
        euid(),
        AdminRequest::ResolveReplace {
            attempt_ref: att3,
            params_json: r#"{"amount":50,"currency":"usd"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_ok.exit_code, 0);
    let h2 = d2.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(h2.data.as_ref().unwrap()["health"], json!("ok"));
    assert_eq!(
        h2.data.as_ref().unwrap()["allowance"]["admissions"]["used"],
        json!(4)
    );
    assert_eq!(
        h2.data.as_ref().unwrap()["allowance"]["admissions"]["remaining"],
        json!(1)
    );
    assert_eq!(
        h2.data.as_ref().unwrap()["allowance"]["sum"]["used"],
        json!(150)
    );
    assert_eq!(
        h2.data.as_ref().unwrap()["allowance"]["sum"]["remaining"],
        json!(100)
    );
    drop(d2);

    fs::write(root.join("target.toml"), make_cfg(5, 100, "usd", true)).unwrap();
    let d_lower = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let r_zero_over = d_lower.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("a-zero-over".into()),
            params_json: r#"{"amount":0,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_zero_over.exit_code, 3);
    assert_eq!(r_zero_over.error_code(), Some("sum_limit_exceeded"));
    drop(d_lower);

    fs::write(root.join("target.toml"), make_cfg(5, 250, "usd", false)).unwrap();
    let d_ret = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    let rep_ret = d_ret.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("a-1".into()),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(rep_ret.exit_code, 0);
    assert_eq!(rep_ret.data.as_ref().unwrap()["replayed"], json!(true));

    drop(d_ret);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn approval_two_uid_custody_lifecycle_deny_clock_drift_and_gated_replace() {
    use crate::ipc::{AdminListScope, AgentRequest};
    use crate::os::{egid, lchown_gid};
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    let groups_out = Command::new("id").arg("-G").output().unwrap();
    assert!(groups_out.status.success());
    let my_gid = egid();
    let alt_gid = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("test user must belong to at least one supplementary group");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let fail_next_post = Arc::new(AtomicBool::new(false));
    let st_c = Arc::clone(&stop);
    let hits_c = Arc::clone(&post_hits);
    let fail_c = Arc::clone(&fail_next_post);
    let srv = thread::spawn(move || {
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
                    let Some(hdr_end) = hdr_end else {
                        continue;
                    };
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
                    let first = head.lines().next().unwrap_or("");
                    if first.starts_with("POST /pay ") {
                        let n = hits_c.fetch_add(1, Ordering::AcqRel) + 1;
                        if fail_c.swap(false, Ordering::AcqRel) {
                            let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail";
                            let _ = sock.write_all(resp.as_bytes());
                        } else {
                            let body = format!(r#"{{"id":"pay-{n}"}}"#);
                            let resp = format!(
                                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes());
                        }
                    } else {
                        let body = r#"{"ok":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let controller_uid = euid();
    let op_uid = controller_uid.max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let other_agent_uid = agent_uid.wrapping_add(1);
    let non_op_admin_uid = op_uid.wrapping_add(50);

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-c4-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();

    let make_cfg = |thresh: i64, ttl: u64, sum_lim: i64| {
        format!(
            "[target]\norigin = \"https://api.example.com\"\nloopback_relay = \"http://{addr}\"\noperator_uid = {op_uid}\n\
             [allowance.admissions]\nlimit = 10\n\
             [allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = {sum_lim}\n\
             [routes.ping]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\n\
             [routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nidempotency_key_header = \"Idempotency-Key\"\n\
             body_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\"]\nsuccess_statuses = [201]\nresponse = \"json\"\nreceipt_pointer = \"/id\"\n\
             [routes.pay.body_bounds]\namount = {{ min_int = 0, max_int = 10000 }}\ncurrency = {{ enum = [\"usd\"] }}\n\
             [routes.pay.approval]\nabove = {{ field = \"amount\", value = {thresh} }}\nttl_secs = {ttl}\n"
        )
    };

    let cfg_str = make_cfg(2500, 600, 10000);
    fs::write(root.join("target.toml"), &cfg_str).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();

    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_parsed = TargetConfig::parse_str(&cfg_str).unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let custody_err = verify_approval_custody(&canon.path, &cfg_parsed, Some(&anchor)).unwrap_err();
    assert_eq!(custody_err.reason, "approval_requires_distinct_agent_uid");

    lchown_gid(&root, alt_gid).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();
    verify_approval_custody(&canon.path, &cfg_parsed, Some(&anchor)).unwrap();

    let policy_digest = cfg_parsed.policy_digest().unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            "unbound",
            &policy_digest,
            cfg_parsed.sum_domain_spec(),
            Some(&anchor),
        )
        .unwrap(),
    );
    fs::set_permissions(
        root.join("effects.sqlite3"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let d = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    let unbound_app = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-unbound".into()),
            params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(unbound_app.exit_code, 2);
    assert_eq!(unbound_app.error_code(), Some("unbound"));
    assert_eq!(post_hits.load(Ordering::Acquire), 0);

    d.verify_binding_live(true).unwrap();
    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );

    let op_self_mut = d.handle_agent_request(
        op_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-self".into()),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(op_self_mut.exit_code, 3);
    assert_eq!(op_self_mut.error_code(), Some("unauthorized"));

    let op_read = d.handle_agent_request(
        op_uid,
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(op_read.exit_code, 0);

    let at_thresh = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-2500".into()),
            params_json: r#"{"amount":2500,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(at_thresh.exit_code, 0);
    assert_eq!(post_hits.load(Ordering::Acquire), 1);

    let above = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-3000".into()),
            params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(above.exit_code, 2);
    assert_eq!(above.error_code(), Some("approval_pending"));
    assert!(above.retry_after.is_none());
    let aref = above.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let exp1 = above.data.as_ref().unwrap()["expires_at_unix"]
        .as_i64()
        .unwrap();
    assert_eq!(post_hits.load(Ordering::Acquire), 1);

    let reuse = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-3000".into()),
            params_json: r#"{"currency":"usd","amount":3000}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(reuse.exit_code, 2);
    assert_eq!(reuse.error_code(), Some("approval_pending"));
    assert_eq!(reuse.data.as_ref().unwrap()["approval_ref"], json!(aref));
    assert_eq!(reuse.data.as_ref().unwrap()["expires_at_unix"], json!(exp1));

    let conflict = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-3000".into()),
            params_json: r#"{"amount":4000,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(conflict.exit_code, 3);
    assert_eq!(conflict.error_code(), Some("work_binding_conflict"));

    let other_caller = d.handle_agent_request(
        other_agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-3000".into()),
            params_json: r#"{"amount":3000,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(other_caller.exit_code, 3);
    assert_eq!(other_caller.error_code(), Some("unauthorized"));

    let insp_agent = d.handle_agent_request(
        agent_uid,
        AgentRequest::InspectWork {
            work_key: "wk-3000".into(),
        },
    );
    assert_eq!(insp_agent.exit_code, 0);
    assert_eq!(insp_agent.next, crate::ipc::NextAction::Inspect);
    assert!(insp_agent.data.as_ref().unwrap()["work"].is_null());
    assert_eq!(
        insp_agent.data.as_ref().unwrap()["approval"]["approval_ref"],
        json!(aref)
    );

    let insp_other = d.handle_agent_request(
        other_agent_uid,
        AgentRequest::InspectWork {
            work_key: "wk-3000".into(),
        },
    );
    assert_eq!(insp_other.exit_code, 3);
    assert_eq!(insp_other.error_code(), Some("not_found"));

    let list_pending = d.handle_admin_request(
        op_uid,
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(10),
            cursor: None,
            scope: AdminListScope::PendingApprovals,
        },
    );
    assert_eq!(list_pending.exit_code, 0);
    assert_eq!(
        list_pending.data.as_ref().unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let insp_ref = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectApproval {
            approval_ref: aref.clone(),
        },
    );
    assert_eq!(insp_ref.exit_code, 0);
    let ir = insp_ref.data.as_ref().unwrap();
    assert_eq!(ir["state"], json!("pending"));
    assert_eq!(ir["request"]["origin"], json!("https://api.example.com"));
    assert_eq!(ir["allowance"]["sum"]["debit"], json!(3000));
    assert_eq!(ir["threshold"]["value"], json!(2500));

    let no_confirm = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: aref.clone(),
            confirm: false,
            wait_secs: 0,
        },
    );
    assert_eq!(no_confirm.exit_code, 1);
    assert_eq!(no_confirm.error_code(), Some("invalid_arguments"));

    let wrong_op = d.handle_admin_request(
        non_op_admin_uid,
        AdminRequest::Approve {
            approval_ref: aref.clone(),
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(wrong_op.exit_code, 3);
    assert_eq!(wrong_op.error_code(), Some("unauthorized"));

    let app_ok = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: aref.clone(),
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(app_ok.exit_code, 2);
    assert_eq!(app_ok.error_code(), Some("in_flight"));
    let att_ref = app_ok.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let settled = d.wait_for_attempt_settlement("wk-3000", &att_ref, 5, false);
    assert_eq!(settled.exit_code, 0);
    assert_eq!(post_hits.load(Ordering::Acquire), 2);

    let app_twice = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: aref.clone(),
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(app_twice.exit_code, 3);
    assert_eq!(app_twice.error_code(), Some("approval_consumed"));

    let insp_consumed = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectApproval {
            approval_ref: aref.clone(),
        },
    );
    assert_eq!(insp_consumed.exit_code, 0);
    assert_eq!(
        insp_consumed.data.as_ref().unwrap()["state"],
        json!("consumed")
    );
    assert_eq!(
        insp_consumed.data.as_ref().unwrap()["attempt"]["attempt_ref"],
        json!(att_ref)
    );
    assert_eq!(
        insp_consumed.data.as_ref().unwrap()["attempt"]["state"],
        json!("http_success_validated")
    );

    let d_req = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-deny".into()),
            params_json: r#"{"amount":3100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(d_req.exit_code, 2);
    let deny_ref = d_req.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    assert_eq!(
        d.handle_admin_request(
            op_uid,
            AdminRequest::Pause {
                reason: Some("review".into()),
            },
        )
        .exit_code,
        0
    );
    let deny_while_paused = d.handle_admin_request(
        op_uid,
        AdminRequest::Deny {
            approval_ref: deny_ref.clone(),
            reason: "private-risk-note".into(),
        },
    );
    assert_eq!(deny_while_paused.exit_code, 0);
    assert_eq!(
        deny_while_paused.data.as_ref().unwrap()["state"],
        json!("denied")
    );

    let agent_insp_denied = d.handle_agent_request(
        agent_uid,
        AgentRequest::InspectWork {
            work_key: "wk-deny".into(),
        },
    );
    assert_eq!(agent_insp_denied.exit_code, 0);
    assert_eq!(
        agent_insp_denied.data.as_ref().unwrap()["approval"]["state"],
        json!("denied")
    );
    assert!(
        agent_insp_denied.data.as_ref().unwrap()["approval"]
            .get("reason")
            .is_none()
    );

    let admin_insp_denied = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectWork {
            work_key: "wk-deny".into(),
            cursor: None,
        },
    );
    assert_eq!(
        admin_insp_denied.data.as_ref().unwrap()["approval"]["reason"],
        json!("private-risk-note")
    );

    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );
    let retry_denied = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-deny".into()),
            params_json: r#"{"amount":3100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(retry_denied.exit_code, 3);
    assert_eq!(retry_denied.error_code(), Some("approval_denied"));
    assert!(
        !serde_json::to_string(&retry_denied)
            .unwrap()
            .contains("private-risk-note")
    );

    fail_next_post.store(true, Ordering::Release);
    let unk = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-rep".into()),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(unk.exit_code, 4);
    let unk_att = unk.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        d.handle_admin_request(
            op_uid,
            AdminRequest::ResolveNotExecuted {
                attempt_ref: unk_att.clone(),
                reason: "confirmed_500_not_executed".into(),
                close: false,
                confirm: true,
            },
        )
        .exit_code,
        0
    );

    let rep_wrong = d.handle_admin_request(
        non_op_admin_uid,
        AdminRequest::ResolveReplace {
            attempt_ref: unk_att.clone(),
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_wrong.exit_code, 3);
    assert_eq!(
        rep_wrong.error_code(),
        Some("replacement_requires_operator")
    );

    let rep_ok = d.handle_admin_request(
        op_uid,
        AdminRequest::ResolveReplace {
            attempt_ref: unk_att,
            params_json: r#"{"amount":100,"currency":"usd"}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_ok.exit_code, 0);

    let pending_clk = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-clk".into()),
            params_json: r#"{"amount":3200,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(pending_clk.exit_code, 2);
    let clk_ref = pending_clk.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    {
        let mut inner = d.state.lock().unwrap();
        inner
            .store
            .latch_clock_discontinuity("test_backstep")
            .unwrap();
        inner.persisted_clock_discontinuity = Some("test_backstep".into());
    }
    let blocked_clk = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: clk_ref.clone(),
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(blocked_clk.exit_code, 3);
    assert_eq!(blocked_clk.error_code(), Some("clock_discontinuity"));

    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );
    let after_resume = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: clk_ref,
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(after_resume.exit_code, 3);
    assert_eq!(after_resume.error_code(), Some("approval_invalidated"));

    let pending_drift = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-drift".into()),
            params_json: r#"{"amount":3300,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(pending_drift.exit_code, 2);
    let drift_ref = pending_drift.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    drop(d);

    fs::write(root.join("target.toml"), make_cfg(2000, 600, 10000)).unwrap();
    let d2 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    let drift_app = d2.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: drift_ref,
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(drift_app.exit_code, 3);
    assert_eq!(drift_app.error_code(), Some("approval_invalidated"));

    drop(d2);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn approval_live_credential_rotation_auto_invalidates_pending_approval() {
    use crate::ipc::AgentRequest;
    use crate::json_strict::sha256_hex_parts;
    use crate::os::{egid, lchown_gid};
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    let groups_out = Command::new("id").arg("-G").output().unwrap();
    let my_gid = egid();
    let alt_gid = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("need supplementary group");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let posts = Arc::new(AtomicUsize::new(0));
    let st_c = Arc::clone(&stop);
    let posts_c = Arc::clone(&posts);
    let srv = thread::spawn(move || {
        while !st_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.starts_with("GET /user ") {
                        let body = r#"{"id":42}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    } else {
                        posts_c.fetch_add(1, Ordering::AcqRel);
                        let body = r#"{"id":1}"#;
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-credrot-app-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    lchown_gid(&root, alt_gid).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();

    let cred_path = root.join("credential");
    let secret1 = "rot-app-secret-one-xyz";
    let secret2 = "rot-app-secret-two-xyz";
    fs::write(&cred_path, secret1).unwrap();
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();

    let raw_cfg = format!(
        "[target]\norigin = \"https://api.example.com\"\nidentity_path = \"/user\"\nidentity_pointer = \"/id\"\noperator_uid = {op_uid}\n\
         [target.auth]\ncredential_file = \"credential\"\nrotation_mode = \"verify_on_change\"\n\
         [routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_required = [\"amount\"]\nbody_allowed = [\"amount\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n\
         [routes.pay.body_bounds]\namount = {{ min_int = 1, max_int = 1000 }}\n\
         [routes.pay.approval]\nttl_secs = 600\n"
    );
    fs::write(root.join("target.toml"), &raw_cfg).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();

    let mut config = TargetConfig::parse_str(&raw_cfg).unwrap();
    config.target.loopback_relay = Some(format!("http://{addr}"));
    let policy_digest = config.policy_digest().unwrap();
    let fp1 = sha256_hex_parts(&[
        b"spent.credential.header.v1\0",
        b"authorization",
        b"\0",
        b"Bearer ",
        b"\0",
        secret1.as_bytes(),
    ]);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            &fp1,
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    fs::set_permissions(
        root.join("effects.sqlite3"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let (store, _) = AuthorityStore::open_existing(&canon.path, Some(&anchor)).unwrap();
    let cred = load_credential(store.root_dir(), &config).unwrap();
    let auth = store.load_authority().unwrap();
    let now_u = now_unix_secs();
    let policy = parse_destination_policy(config.target.loopback_relay.as_deref()).unwrap();
    let runtime_cache = DaemonRuntimeCache::build(
        &config,
        &policy,
        store.root_dir_arc(),
        store.checkpoint_due_flag(),
        &auth.authority_uuid,
    )
    .unwrap();
    let custody_report = inspect_custody_mode(
        &canon.path,
        config.target.operator_uid,
        config.target.auth.credential_file.as_deref(),
    );
    let d = Arc::new(TargetDaemon {
        canonical: canon,
        config,
        runtime_cache,
        custody: custody_report.mode,
        controller_uid: euid(),
        recovered_orphans: 0,
        started_instant: Instant::now(),
        next_traffic_seq: AtomicU64::new(1),
        active_agent_connections: AtomicUsize::new(0),
        active_admin_connections: AtomicUsize::new(0),
        pending_lifecycle_events_count: AtomicUsize::new(0),
        pinned_binding_fp: OnceLock::new(),
        drain_signal_name: OnceLock::new(),
        drain_deadline: OnceLock::new(),
        shutdown_wake: WakePipe::new().unwrap(),
        notify_shutdown_lock: Mutex::new(()),
        stderr_emit_lock: Mutex::new(false),
        state: Mutex::new(DaemonInner {
            store,
            credential: cred,
            binding_verified_this_boot: false,
            binding_epoch: 1,
            binding_probe: None,
            next_probe_ticket: 0,
            credential_rotations_since_start: 0,
            last_binding_verified_unix: None,
            clock_anchor_unix: now_u.max(auth.clock_high_water_unix),
            clock_anchor_mono_secs: 0,
            persisted_clock_discontinuity: auth.clock_discontinuity,
            traffic: TrafficGateState::from_persisted(
                auth.breaker,
                auth.server_not_before_unix,
                auth.restriction_reason,
                0,
                now_u,
                0,
            ),
            activity: RequestActivity::new(now_u),
            work_action_counts: WorkActionCounts::default(),
            work_action_counts_dirty: false,
            active_senders: HashMap::new(),
            active_reconciliations: HashSet::new(),
            failed_evidence_attempts: HashSet::new(),
            storage_fault: None,
            lifecycle_events_enabled: false,
            last_committed_lifecycle: auth.lifecycle,
            pending_lifecycle_events: VecDeque::new(),
        }),
        attempt_condvar: Condvar::new(),
        sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
    });

    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );
    let created = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("rot-wk".into()),
            params_json: r#"{"amount":500}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(created.exit_code, 2);
    let aref = created.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    fs::write(&cred_path, secret2).unwrap();
    let resp = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: aref.clone(),
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(resp.exit_code, 3);
    assert_eq!(resp.error_code(), Some("approval_invalidated"));
    let insp = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectApproval {
            approval_ref: aref.clone(),
        },
    );
    assert_eq!(insp.exit_code, 0);
    assert_eq!(insp.data.as_ref().unwrap()["state"], json!("invalidated"));
    fs::write(&cred_path, secret1).unwrap();
    let after_rollback = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: aref,
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(after_rollback.exit_code, 3);
    assert_eq!(after_rollback.error_code(), Some("approval_invalidated"));
    assert_eq!(posts.load(Ordering::Acquire), 0);

    drop(d);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn approval_denial_non_evictable_clock_gate_clamp_health_and_admin_inspect() {
    use crate::ipc::{AgentRequest, NextAction};
    use crate::os::{egid, lchown_gid};
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    let groups_out = Command::new("id").arg("-G").output().unwrap();
    let my_gid = egid();
    let alt_gid = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("need supplementary group");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let st_c = Arc::clone(&stop);
    let hits_c = Arc::clone(&hits);
    let srv = thread::spawn(move || {
        while !st_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf);
                    hits_c.fetch_add(1, Ordering::AcqRel);
                    let body = r#"{"id":"ok-1"}"#;
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-r1reg-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    lchown_gid(&root, alt_gid).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();

    let cfg = format!(
        "[target]\norigin = \"https://api.example.com\"\nloopback_relay = \"http://{addr}\"\noperator_uid = {op_uid}\n\
         [allowance.admissions]\nlimit = 10\n\
         [allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = 100\n\
         [routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\", \"pad\"]\nsuccess_statuses = [201]\nresponse = \"json\"\nreceipt_pointer = \"/id\"\n\
         [routes.pay.body_bounds]\namount = {{ min_int = 50, max_int = 100 }}\ncurrency = {{ enum = [\"usd\"] }}\n\
         [routes.pay.approval]\nabove = {{ field = \"amount\", value = 75 }}\nttl_secs = 600\n"
    );
    fs::write(root.join("target.toml"), &cfg).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    let parsed = TargetConfig::parse_str(&cfg).unwrap();
    let pd = parsed.policy_digest().unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            "unbound",
            &pd,
            parsed.sum_domain_spec(),
            Some(&anchor),
        )
        .unwrap(),
    );
    fs::set_permissions(
        root.join("effects.sqlite3"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let d = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );

    {
        let mut inner = d.state.lock().unwrap();
        inner.binding_verified_this_boot = false;
        inner.binding_probe = None;
    }
    let unv = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-unv".into()),
            params_json: r#"{"amount":80,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(unv.exit_code, 2);
    assert_eq!(unv.error_code(), Some("binding_unverified"));
    assert_eq!(unv.next, NextAction::OperatorRequired);
    assert!(unv.retry_after.is_none());
    {
        let mut inner = d.state.lock().unwrap();
        inner.binding_verified_this_boot = true;
    }

    let r_pend = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-race".into()),
            params_json: r#"{"amount":80,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_pend.exit_code, 2);
    let race_ref = r_pend.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let op_agent_insp = d.handle_agent_request(
        op_uid,
        AgentRequest::InspectWork {
            work_key: "wk-race".into(),
        },
    );
    assert_eq!(op_agent_insp.exit_code, 0);
    assert_eq!(
        op_agent_insp.data.as_ref().unwrap()["approval"]["approval_ref"],
        json!(race_ref)
    );

    {
        let mut inner = d.state.lock().unwrap();
        let auth = inner.store.load_authority().unwrap();
        let bfp = auth.binding_fp.unwrap();
        let route = &d.config.routes["pay"];
        let prep = route
            .prepare_request(
                "pay",
                &bfp,
                &d.config.target.headers,
                br#"{"amount":50,"currency":"usd"}"#,
            )
            .unwrap();
        let dec = inner
            .store
            .admit_ordinary_mutation(crate::storage::OrdinaryAdmissionRequest {
                work_key: "wk-race",
                caller_uid: agent_uid,
                effective_now: now_unix_secs(),
                binding_fp: &bfp,
                policy_digest: &pd,
                allowance: AllowanceLimits {
                    admissions: Some(10),
                    sum: Some(100),
                },
                sum_debit: 50,
                prepared: &prep,
                route,
                limits: &d.config.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &HashSet::new(),
            })
            .unwrap();
        assert!(
            matches!(
                dec,
                crate::storage::AdmissionDecision::WorkBindingConflict(_)
            ),
            "expected WorkBindingConflict against active pending approval, got {dec:?}"
        );
    }

    assert_eq!(
        d.handle_admin_request(
            op_uid,
            AdminRequest::Deny {
                approval_ref: race_ref.clone(),
                reason: "ops-private-deny".into(),
            },
        )
        .exit_code,
        0
    );
    let op_agent_insp_denied = d.handle_agent_request(
        op_uid,
        AgentRequest::InspectWork {
            work_key: "wk-race".into(),
        },
    );
    assert_eq!(op_agent_insp_denied.exit_code, 0);
    assert_eq!(
        op_agent_insp_denied.data.as_ref().unwrap()["approval"]["state"],
        json!("denied")
    );
    assert!(
        op_agent_insp_denied.data.as_ref().unwrap()["approval"]
            .get("reason")
            .is_none()
    );

    {
        let mut inner = d.state.lock().unwrap();
        let auth = inner.store.load_authority().unwrap();
        let bfp = auth.binding_fp.unwrap();
        let route = &d.config.routes["pay"];
        let prep = route
            .prepare_request(
                "pay",
                &bfp,
                &d.config.target.headers,
                br#"{"amount":50,"currency":"usd"}"#,
            )
            .unwrap();
        let dec = inner
            .store
            .admit_ordinary_mutation(crate::storage::OrdinaryAdmissionRequest {
                work_key: "wk-race",
                caller_uid: agent_uid,
                effective_now: now_unix_secs(),
                binding_fp: &bfp,
                policy_digest: &pd,
                allowance: AllowanceLimits {
                    admissions: Some(10),
                    sum: Some(100),
                },
                sum_debit: 50,
                prepared: &prep,
                route,
                limits: &d.config.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &HashSet::new(),
            })
            .unwrap();
        assert!(
            matches!(dec, crate::storage::AdmissionDecision::Tombstoned { .. }),
            "expected Tombstoned against active denial, got {dec:?}"
        );
    }

    let big_pad = "x".repeat(100_000);
    let mut hit_cap = false;
    for i in 0..90usize {
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some(format!("wk-pad-{i}")),
                params_json: format!(r#"{{"amount":80,"currency":"usd","pad":"{big_pad}"}}"#),
                wait_secs: 5,
            },
        );
        if r.error_code() == Some("approval_capacity_exceeded") {
            hit_cap = true;
            break;
        }
        assert_eq!(r.exit_code, 2, "unexpected status at pad {i}: {r:?}");
    }
    assert!(hit_cap, "padding must hit approval_capacity_exceeded");
    let denied_still_there = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectApproval {
            approval_ref: race_ref.clone(),
        },
    );
    assert_eq!(denied_still_there.exit_code, 0);
    assert_eq!(
        denied_still_there.data.as_ref().unwrap()["state"],
        json!("denied")
    );

    for i in 0..70usize {
        let r = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some(format!("wk-tiny-{i}")),
                params_json: r#"{"amount":80,"currency":"usd"}"#.into(),
                wait_secs: 5,
            },
        );
        if r.error_code() == Some("approval_capacity_exceeded") {
            break;
        }
        assert_eq!(r.exit_code, 2, "unexpected status at tiny {i}: {r:?}");
    }
    let h_cap = d.handle_admin_request(op_uid, AdminRequest::Health);
    assert_eq!(
        h_cap.data.as_ref().unwrap()["health"],
        json!("needs_operator")
    );
    assert!(
        h_cap.data.as_ref().unwrap()["note"]
            .as_str()
            .unwrap_or("")
            .contains("approval capacity saturated")
    );

    let now_u = now_unix_secs();
    {
        let mut inner = d.state.lock().unwrap();
        inner.clock_anchor_unix = now_u + 86_400;
    }
    let r_fut = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-fut-deny".into()),
            params_json: r#"{"amount":80,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(
        r_fut.exit_code, 2,
        "expired padding rows must evict at +86400: {r_fut:?}"
    );
    let fut_ref = r_fut.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    {
        let mut inner = d.state.lock().unwrap();
        let deny_out = inner
            .store
            .deny_approval(
                &fut_ref,
                d.config.target.operator_uid,
                op_uid,
                "fut-deny",
                now_u + 86_400,
            )
            .unwrap();
        assert!(matches!(
            deny_out,
            crate::storage::ApprovalDenyOutcome::Denied { .. }
        ));
    }
    let fut_before: (i64, i64, String) = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT seal_seq, decided_at_unix, state FROM work_tombstones WHERE approval_ref = ?1",
            [&fut_ref],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(fut_before.0 >= 1);
    assert!(fut_before.1 >= now_u + 86_400);
    assert_eq!(fut_before.2, "denied");

    {
        let mut inner = d.state.lock().unwrap();
        inner.clock_anchor_unix = now_u;
        inner
            .store
            .latch_clock_discontinuity("clock_gate_test")
            .unwrap();
        inner.persisted_clock_discontinuity = Some("clock_gate_test".into());
    }
    let clk_ord = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-clk-ord".into()),
            params_json: r#"{"amount":60,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(clk_ord.exit_code, 3);
    assert_eq!(clk_ord.error_code(), Some("clock_discontinuity"));
    assert_eq!(hits.load(Ordering::Acquire), 0);
    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Health)
            .data
            .as_ref()
            .unwrap()["admission_seq"],
        json!(0)
    );
    let clk_app = d.handle_admin_request(
        op_uid,
        AdminRequest::Approve {
            approval_ref: fut_ref.clone(),
            confirm: true,
            wait_secs: 0,
        },
    );
    assert_eq!(clk_app.exit_code, 3);
    assert_eq!(clk_app.error_code(), Some("clock_discontinuity"));
    let clk_den = d.handle_admin_request(
        op_uid,
        AdminRequest::Deny {
            approval_ref: fut_ref.clone(),
            reason: "blocked".into(),
        },
    );
    assert_eq!(clk_den.exit_code, 3);
    assert_eq!(clk_den.error_code(), Some("clock_discontinuity"));

    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );
    let fut_after: (i64, i64, String) = Connection::open(root.join("effects.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT seal_seq, decided_at_unix, state FROM work_tombstones WHERE approval_ref = ?1",
            [&fut_ref],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(fut_after, fut_before);

    let r_fit = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-60".into()),
            params_json: r#"{"amount":60,"currency":"usd"}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_fit.exit_code, 0);
    let fit_att = r_fit.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let h_rem = d.handle_admin_request(op_uid, AdminRequest::Health);
    assert_eq!(
        h_rem.data.as_ref().unwrap()["health"],
        json!("needs_operator"),
        "remaining=40 < min_int=50 must report needs_operator: {h_rem:?}"
    );

    {
        let mut inner = d.state.lock().unwrap();
        let auth = inner.store.load_authority().unwrap();
        let bfp = auth.binding_fp.unwrap();
        let route = &d.config.routes["pay"];
        let prep = route
            .prepare_request(
                "pay",
                &bfp,
                &d.config.target.headers,
                br#"{"amount":60,"currency":"usd"}"#,
            )
            .unwrap();
        let self_err =
            inner
                .store
                .admit_operator_replacement(crate::storage::ReplacementAdmissionRequest {
                    prior_attempt_ref: &fit_att,
                    operator_uid: agent_uid,
                    configured_operator_uid: d.config.target.operator_uid,
                    confirmed: true,
                    binding_fp: &bfp,
                    policy_digest: &pd,
                    allowance: AllowanceLimits {
                        admissions: Some(10),
                        sum: Some(100),
                    },
                    sum_debit: 60,
                    approved_by_uid: Some(agent_uid),
                    prepared: &prep,
                    route,
                    limits: &d.config.target.limits,
                    traffic_deferral: None,
                    active_senders_at_limit: false,
                    reconciling_works: &HashSet::new(),
                });
        assert!(
            matches!(
                self_err,
                Err(crate::storage::ReplacementError::Refused(ref m))
                    if m.contains("own work")
            ),
            "transactional admit_operator_replacement must refuse approved_by_uid == work_caller_uid: {self_err:?}"
        );
    }

    drop(d);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn credential_rotation_invalidates_pending_and_paused_echo_check_uses_disk_credential() {
    use crate::ipc::AgentRequest;
    use crate::os::{egid, lchown_gid};
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::thread;

    let groups_out = Command::new("id").arg("-G").output().unwrap();
    let my_gid = egid();
    let alt_gid = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("need supplementary group");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let st_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        while !st_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let (status, body) = if first.starts_with("GET /user ") {
                        ("200 OK", r#"{"id":42}"#)
                    } else {
                        ("200 OK", r#"{"ok":true}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let op_uid = euid().max(1);
    let agent_uid = op_uid.wrapping_add(100).max(1000);
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-rot-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    lchown_gid(&root, alt_gid).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();

    let secret_a = "sk_live_rot_secret_alpha_9999";
    let secret_b = "sk_live_rot_secret_bravo_8888";
    let cred_path = root.join("credential");
    let write_cred = |val: &str| {
        let tmp = root.join(format!("cred.tmp-{}", random_uuid_v4().unwrap()));
        fs::write(&tmp, format!("{val}\n")).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(&tmp, &cred_path).unwrap();
    };
    write_cred(secret_a);

    let cfg = format!(
        "[target]\norigin = \"https://api.example.com\"\nidentity_path = \"/user\"\nidentity_pointer = \"/id\"\noperator_uid = {op_uid}\n\
         [target.auth]\ncredential_file = \"credential\"\nrotation_mode = \"verify_on_change\"\n\
         [routes.ping]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\n\
         [routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_required = [\"amount\"]\nbody_allowed = [\"amount\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n\
         [routes.pay.body_bounds]\namount = {{ min_int = 1, max_int = 100 }}\n\
         [routes.pay.approval]\nabove = {{ field = \"amount\", value = 50 }}\nttl_secs = 600\n"
    );
    fs::write(root.join("target.toml"), &cfg).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    let parsed = TargetConfig::parse_str(&cfg).unwrap();
    let pd = parsed.policy_digest().unwrap();
    let fp_a = crate::json_strict::sha256_hex_parts(&[
        b"spent.credential.header.v1\0",
        b"authorization",
        b"\0",
        b"Bearer ",
        b"\0",
        secret_a.as_bytes(),
    ]);
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            "https://api.example.com",
            &fp_a,
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    fs::set_permissions(
        root.join("effects.sqlite3"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let make_d = || -> Arc<TargetDaemon> {
        let mut parsed_cfg = TargetConfig::parse_str(&cfg).unwrap();
        parsed_cfg.target.loopback_relay = Some(format!("http://{addr}"));
        let (store, _) = AuthorityStore::open_existing(&canon.path, Some(&anchor)).unwrap();
        let auth = store.load_authority().unwrap();
        let loaded = load_credential(store.root_dir(), &parsed_cfg).unwrap();
        let active_cred = if auth.lifecycle == LifecycleState::Running
            && credential_generation(&loaded) == auth.credential_fp
        {
            loaded
        } else {
            None
        };
        let now_u = now_unix_secs();
        let runtime_cache = DaemonRuntimeCache::build(
            &parsed_cfg,
            &DestinationPolicy::LoopbackRelay(addr),
            store.root_dir_arc(),
            store.checkpoint_due_flag(),
            &auth.authority_uuid,
        )
        .unwrap();
        let d = Arc::new(TargetDaemon {
            canonical: canon.clone(),
            config: parsed_cfg,
            runtime_cache,
            custody: CustodyMode::TwoUid { agent_gid: alt_gid },
            controller_uid: op_uid,
            recovered_orphans: 0,
            started_instant: Instant::now(),
            next_traffic_seq: AtomicU64::new(1),
            active_agent_connections: AtomicUsize::new(0),
            active_admin_connections: AtomicUsize::new(0),
            pending_lifecycle_events_count: AtomicUsize::new(0),
            pinned_binding_fp: OnceLock::new(),
            drain_signal_name: OnceLock::new(),
            drain_deadline: OnceLock::new(),
            shutdown_wake: WakePipe::new().unwrap(),
            notify_shutdown_lock: Mutex::new(()),
            stderr_emit_lock: Mutex::new(false),
            state: Mutex::new(DaemonInner {
                store,
                credential: active_cred,
                binding_verified_this_boot: false,
                binding_epoch: 1,
                binding_probe: None,
                next_probe_ticket: 0,
                credential_rotations_since_start: 0,
                last_binding_verified_unix: None,
                clock_anchor_unix: now_u.max(auth.clock_high_water_unix),
                clock_anchor_mono_secs: 0,
                persisted_clock_discontinuity: auth.clock_discontinuity,
                traffic: TrafficGateState::from_persisted(
                    auth.breaker,
                    auth.server_not_before_unix,
                    auth.restriction_reason,
                    0,
                    now_u,
                    0,
                ),
                activity: RequestActivity::new(now_u),
                work_action_counts: WorkActionCounts::default(),
                work_action_counts_dirty: false,
                active_senders: HashMap::new(),
                active_reconciliations: HashSet::new(),
                failed_evidence_attempts: HashSet::new(),
                storage_fault: None,
                lifecycle_events_enabled: false,
                last_committed_lifecycle: LifecycleState::Unbound,
                pending_lifecycle_events: VecDeque::new(),
            }),
            attempt_condvar: Condvar::new(),
            sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
        });
        d.run_startup_binding_verify();
        d
    };

    let d = make_d();
    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );

    let r_pend = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-rot-aba".into()),
            params_json: r#"{"amount":80}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_pend.exit_code, 2);
    let rot_ref = r_pend.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    write_cred(secret_b);
    assert_eq!(
        d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "ping".into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 5,
            },
        )
        .exit_code,
        0
    );
    write_cred(secret_a);
    assert_eq!(
        d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "ping".into(),
                work_key: None,
                params_json: "{}".into(),
                wait_secs: 5,
            },
        )
        .exit_code,
        0
    );

    let insp_after_aba = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectApproval {
            approval_ref: rot_ref.clone(),
        },
    );
    assert_eq!(insp_after_aba.exit_code, 0);
    assert_eq!(
        insp_after_aba.data.as_ref().unwrap()["state"],
        json!("invalidated")
    );
    assert_eq!(
        insp_after_aba.data.as_ref().unwrap()["invalidation_reason"],
        json!("credential_drift")
    );

    let r_pend2 = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-echo-paused".into()),
            params_json: r#"{"amount":80}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r_pend2.exit_code, 2);
    let echo_ref = r_pend2.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        d.handle_admin_request(
            op_uid,
            AdminRequest::Pause {
                reason: Some("maint".into()),
            },
        )
        .exit_code,
        0
    );
    drop(d);

    let d2 = make_d();
    let pause_echo = d2.handle_admin_request(
        op_uid,
        AdminRequest::Pause {
            reason: Some(format!("leaked {secret_a}")),
        },
    );
    assert_eq!(pause_echo.exit_code, 3);
    assert_eq!(pause_echo.error_code(), Some("invalid_request"));
    assert!(
        pause_echo
            .error_message()
            .unwrap_or("")
            .contains("credential")
    );

    let deny_echo = d2.handle_admin_request(
        op_uid,
        AdminRequest::Deny {
            approval_ref: echo_ref,
            reason: format!("bad {secret_a}"),
        },
    );
    assert_eq!(deny_echo.exit_code, 3);
    assert_eq!(deny_echo.error_code(), Some("invalid_request"));
    assert!(
        deny_echo
            .error_message()
            .unwrap_or("")
            .contains("credential")
    );

    fs::remove_file(&cred_path).unwrap();
    let pause_unreadable = d2.handle_admin_request(
        op_uid,
        AdminRequest::Pause {
            reason: Some("custom_reason_while_cred_missing".into()),
        },
    );
    assert_eq!(pause_unreadable.exit_code, 3);
    assert_eq!(pause_unreadable.error_code(), Some("credential_unreadable"));
    let pause_default = d2.handle_admin_request(op_uid, AdminRequest::Pause { reason: None });
    assert_eq!(pause_default.exit_code, 0);

    drop(d2);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn daemon_runtime_refusal_withdraw_close_continuation_lookup_and_health_counts() {
    use crate::ipc::{AgentRequest, NextAction};
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::thread;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let post_mode = Arc::new(Mutex::new("ok".to_owned()));
    let lookup_mode = Arc::new(Mutex::new("201".to_owned()));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let id_hits = Arc::new(AtomicUsize::new(0));
    let read_hits = Arc::new(AtomicUsize::new(0));

    let st_c = Arc::clone(&stop);
    let pm_c = Arc::clone(&post_mode);
    let lm_c = Arc::clone(&lookup_mode);
    let ph_c = Arc::clone(&post_hits);
    let ih_c = Arc::clone(&id_hits);
    let rh_c = Arc::clone(&read_hits);

    let srv = thread::spawn(move || {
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
                    let Some(hdr_end) = hdr_end else {
                        continue;
                    };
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
                    let req_line = head.lines().next().unwrap_or("");
                    if req_line.starts_with("GET /me ") {
                        ih_c.fetch_add(1, Ordering::AcqRel);
                        let body = r#"{"id":"acct-w2"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    } else if req_line.starts_with("GET /ping ") {
                        rh_c.fetch_add(1, Ordering::AcqRel);
                        let body = r#"{"ok":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    } else if req_line.starts_with("GET /lookup/") {
                        let att = req_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .trim_start_matches("/lookup/");
                        let mode = lm_c.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"attempt":"{att}","exec_id":"ext-{att}","receipt":{{"ok":true}}}}"#
                        );
                        let status_line = if mode == "200" {
                            "200 OK"
                        } else {
                            "201 Created"
                        };
                        let resp = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    } else if req_line.starts_with("POST /pay ") {
                        ph_c.fetch_add(1, Ordering::AcqRel);
                        let mode = pm_c.lock().unwrap().clone();
                        match mode.as_str() {
                            "refuse_402" => {
                                let body = r#"{"error":{"type":"card_error","code":"insufficient_funds","payment_intent":{"status":"requires_payment_method","amount_received":0}}}"#;
                                let resp = format!(
                                    "HTTP/1.1 402 Payment Required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            }
                            "bad_402" => {
                                let body = r#"{"error":{"type":"card_error","payment_intent":{"status":"requires_payment_method","amount_received":50}}}"#;
                                let resp = format!(
                                    "HTTP/1.1 402 Payment Required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            }
                            "partial_402" => {
                                let resp = "HTTP/1.1 402 Payment Required\r\nContent-Type: application/json\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{\"error\":{\"type\":\"card_error\"";
                                let _ = sock.write_all(resp.as_bytes());
                            }
                            "unknown_500" => {
                                let body = r#"{"error":"boom"}"#;
                                let resp = format!(
                                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            }
                            _ => {
                                let body = r#"{"id":"pi_ok"}"#;
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = sock.write_all(resp.as_bytes());
                            }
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

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-daemon-rt-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    let my_gid = crate::os::egid();
    let alt_gid = std::process::Command::new("id")
        .arg("-G")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .filter_map(|s| s.parse::<u32>().ok())
                .find(|&g| g != my_gid)
        })
        .unwrap_or(my_gid);
    let two_uid_available = alt_gid != my_gid;
    if two_uid_available {
        crate::os::lchown_gid(&root, alt_gid).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();
    } else {
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();

    let ctrl_uid = euid().max(1);
    let op_uid = ctrl_uid;
    let agent_uid = op_uid.wrapping_add(100).max(1002);
    let cred_path = root.join("credential");
    let write_cred = |s: &str| {
        let tmp = root.join("credential.tmp");
        fs::write(&tmp, format!("{s}\n")).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(&tmp, &cred_path).unwrap();
    };
    write_cred("secret-rot-alpha-123456");

    let cfg_str = format!(
        "[target]\norigin = \"https://api.example.com\"\nidentity_path = \"/me\"\nidentity_pointer = \"/id\"\noperator_uid = {op_uid}\n\
         [target.auth]\nscheme = \"header\"\nheader = \"Authorization\"\nprefix = \"Bearer \"\ncredential_file = \"credential\"\nrotation_mode = \"verify_on_change\"\n\
         [target.limits]\nmax_work_keys = 200\nmax_unresolved_attempts = 10\nmax_attempts_per_work = 4\nmax_revisions_per_work = 2\nmax_local_aborts_per_revision = 2\nmin_spacing_ms = 250\nrequest_timeout_ms = 5000\n\
         [allowance.admissions]\nlimit = 200\n\
         [allowance.sum]\nfield = \"/payment/amount\"\nunit_field = \"/payment/currency\"\nunit_value = \"usd\"\nlimit = 50000\n\
         [routes.ping]\nkind = \"read\"\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\nsafe_read = true\n\
         [routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_required = [\"payment\"]\nbody_allowed = [\"payment\"]\n\
         success_statuses = [200]\nresponse = \"json\"\nreceipt_pointer = \"/id\"\n\
         [routes.pay.body_bounds]\n\"/payment/amount\" = {{ min_int = 1, max_int = 5000 }}\n\"/payment/currency\" = {{ enum = [\"usd\"] }}\n\
         [routes.pay.refusal]\nstatuses = [402]\n[routes.pay.refusal.assert_json]\n\"/error/type\" = \"card_error\"\n\"/error/payment_intent/status\" = \"requires_payment_method\"\n\"/error/payment_intent/amount_received\" = 0\n\
         [routes.pay.approval]\nabove = {{ field = \"/payment/amount\", value = 500 }}\nttl_secs = 600\n\
         [routes.pay.lookup]\npath = \"/lookup/{{attempt_ref}}\"\ncorrelation_header = \"X-Spent-Attempt\"\nmatch_attempt_ref_pointer = \"/attempt\"\nexecution_id_pointer = \"/exec_id\"\nreceipt_pointer = \"/receipt\"\nmax_lookups = 5\n"
    );
    fs::write(root.join("target.toml"), &cfg_str).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    let mut config = TargetConfig::parse_str(&cfg_str).unwrap();
    config.target.loopback_relay = Some(format!("http://{addr}"));
    let policy = DestinationPolicy::LoopbackRelay(addr);
    let pd = config.policy_digest().unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        &config.target.origin,
        "unbound",
        &pd,
        config.sum_domain_spec(),
        Some(&anchor),
    )
    .unwrap();
    fs::set_permissions(
        root.join("effects.sqlite3"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let auth = store.load_authority().unwrap();
    let now_u = now_unix_secs();
    let rt_cache = DaemonRuntimeCache::build(
        &config,
        &policy,
        store.root_dir_arc(),
        store.checkpoint_due_flag(),
        &auth.authority_uuid,
    )
    .unwrap();
    let d = Arc::new(TargetDaemon {
        canonical: canon,
        config,
        runtime_cache: rt_cache,
        custody: if two_uid_available {
            CustodyMode::TwoUid { agent_gid: alt_gid }
        } else {
            CustodyMode::SingleUid
        },
        controller_uid: ctrl_uid,
        recovered_orphans: 0,
        started_instant: Instant::now(),
        next_traffic_seq: AtomicU64::new(1),
        active_agent_connections: AtomicUsize::new(0),
        active_admin_connections: AtomicUsize::new(0),
        pending_lifecycle_events_count: AtomicUsize::new(0),
        pinned_binding_fp: OnceLock::new(),
        drain_signal_name: OnceLock::new(),
        drain_deadline: OnceLock::new(),
        shutdown_wake: WakePipe::new().unwrap(),
        notify_shutdown_lock: Mutex::new(()),
        stderr_emit_lock: Mutex::new(false),
        state: Mutex::new(DaemonInner {
            store,
            credential: None,
            binding_verified_this_boot: false,
            binding_epoch: 1,
            binding_probe: None,
            next_probe_ticket: 0,
            credential_rotations_since_start: 0,
            last_binding_verified_unix: None,
            clock_anchor_unix: now_u.max(auth.clock_high_water_unix),
            clock_anchor_mono_secs: 0,
            persisted_clock_discontinuity: auth.clock_discontinuity,
            traffic: TrafficGateState::from_persisted(
                auth.breaker,
                auth.server_not_before_unix,
                auth.restriction_reason,
                250,
                now_u,
                0,
            ),
            activity: RequestActivity::new(now_u),
            work_action_counts: WorkActionCounts::default(),
            work_action_counts_dirty: false,
            active_senders: HashMap::new(),
            active_reconciliations: HashSet::new(),
            failed_evidence_attempts: HashSet::new(),
            storage_fault: None,
            lifecycle_events_enabled: false,
            last_committed_lifecycle: auth.lifecycle,
            pending_lifecycle_events: VecDeque::new(),
        }),
        attempt_condvar: Condvar::new(),
        sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
    });

    let assert_action_counts_match_db = |daemon: &TargetDaemon| {
        let inner = daemon.state.lock().unwrap();
        let recomputed = inner
            .store
            .compute_work_action_counts(
                &daemon.config.target.limits,
                &inner.failed_evidence_attempts,
            )
            .unwrap();
        assert_eq!(inner.work_action_counts, recomputed);
    };

    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );
    thread::sleep(Duration::from_millis(260));

    *post_mode.lock().unwrap() = "refuse_402".into();
    let ref1 = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-refuse-402".into()),
            params_json: r#"{"payment":{"amount":100,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(ref1.exit_code, 3);
    assert_eq!(ref1.error_code(), Some("upstream_refused"));
    assert_eq!(ref1.next, NextAction::Done);
    assert_eq!(ref1.data.as_ref().unwrap()["replayed"], json!(false));
    assert_eq!(ref1.data.as_ref().unwrap()["http_status"], json!(402));
    assert_eq!(
        ref1.data.as_ref().unwrap()["disposition"],
        json!("http_refusal_validated")
    );
    let ref_att = ref1.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let ref2 = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-refuse-402".into()),
            params_json: r#"{"payment":{"amount":100,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(ref2.exit_code, 3);
    assert_eq!(ref2.error_code(), Some("upstream_refused"));
    assert_eq!(ref2.next, NextAction::Done);
    assert_eq!(ref2.data.as_ref().unwrap()["replayed"], json!(true));
    assert_eq!(ref2.data.as_ref().unwrap()["http_status"], json!(402));
    assert_eq!(post_hits.load(Ordering::Acquire), 1);

    let h_after_ref = d.handle_admin_request(op_uid, AdminRequest::Health);
    assert_eq!(h_after_ref.data.as_ref().unwrap()["health"], json!("ok"));
    assert_eq!(
        h_after_ref.data.as_ref().unwrap()["unresolved_attempts"],
        json!(0)
    );
    assert_eq!(
        h_after_ref.data.as_ref().unwrap()["allowance"]["sum"]["used"],
        json!(100)
    );
    assert_action_counts_match_db(&d);

    let rep_refused = d.handle_admin_request(
        op_uid,
        AdminRequest::ResolveReplace {
            attempt_ref: ref_att.clone(),
            params_json: r#"{"payment":{"amount":100,"currency":"usd"}}"#.into(),
            confirm: true,
            wait_secs: 5,
        },
    );
    assert_eq!(rep_refused.exit_code, 3);
    assert_eq!(rep_refused.error_code(), Some("replace_refused"));
    assert_eq!(rep_refused.next, NextAction::Done);
    assert!(
        !rep_refused
            .error_message()
            .unwrap()
            .contains("stale_attempt_for_replace")
    );
    assert_eq!(
        rep_refused.data.as_ref().unwrap()["disposition"],
        json!("http_refusal_validated")
    );
    assert_eq!(
        rep_refused.data.as_ref().unwrap()["attempt_ref"],
        json!(ref_att)
    );

    thread::sleep(Duration::from_millis(260));
    *post_mode.lock().unwrap() = "bad_402".into();
    let bad402 = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-bad-402".into()),
            params_json: r#"{"payment":{"amount":100,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(bad402.exit_code, 4);
    assert_eq!(bad402.error_code(), Some("outcome_unknown"));
    let bad402_att = bad402.data.as_ref().unwrap()["attempt_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let na_after_bad402 = d.handle_admin_request(
        op_uid,
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(50),
            cursor: None,
            scope: AdminListScope::NeedsAction,
        },
    );
    assert_eq!(na_after_bad402.exit_code, 0);
    let na_item = na_after_bad402.data.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["work_key"] == json!("wk-bad-402"))
        .expect("wk-bad-402 must appear in needs-action");
    assert_eq!(na_item["latest_attempt_ref"], json!(bad402_att));
    assert_action_counts_match_db(&d);

    thread::sleep(Duration::from_millis(260));
    *lookup_mode.lock().unwrap() = "201".into();
    let lk_201 = d.handle_admin_request(
        op_uid,
        AdminRequest::ResolveLookup {
            attempt_ref: bad402_att.clone(),
        },
    );
    assert_eq!(lk_201.exit_code, 4);
    assert_eq!(lk_201.error_code(), Some("outcome_unknown"));

    let close_while_unknown = d.op_resolve_close(op_uid, &bad402_att, "cannot close unknown", true);
    assert_eq!(close_while_unknown.exit_code, 3);
    assert_eq!(close_while_unknown.error_code(), Some("close_refused"));

    let atomic_close = d.op_resolve_not_executed(
        op_uid,
        &bad402_att,
        "verified absent and cancelled",
        true,
        true,
    );
    assert_eq!(atomic_close.exit_code, 0);
    assert_eq!(
        atomic_close.data.as_ref().unwrap()["disposition"],
        json!("not_executed_closed")
    );
    assert_eq!(atomic_close.next, NextAction::Done);
    assert_action_counts_match_db(&d);

    let closed_replay = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-bad-402".into()),
            params_json: r#"{"payment":{"amount":100,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(closed_replay.exit_code, 3);
    assert_eq!(closed_replay.error_code(), Some("work_closed"));
    assert_eq!(closed_replay.next, NextAction::Done);

    thread::sleep(Duration::from_millis(260));
    *lookup_mode.lock().unwrap() = "200".into();
    let lk_contradict_closed = d.handle_admin_request(
        op_uid,
        AdminRequest::ResolveLookup {
            attempt_ref: bad402_att.clone(),
        },
    );
    assert_eq!(lk_contradict_closed.exit_code, 4);
    assert_eq!(lk_contradict_closed.error_code(), Some("disputed"));
    assert_action_counts_match_db(&d);

    let pend_w = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-withdraw-me".into()),
            params_json: r#"{"payment":{"amount":700,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(pend_w.exit_code, 2);
    assert_eq!(pend_w.error_code(), Some("approval_pending"));
    let w_ref = pend_w.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let h_pend = d.handle_admin_request(op_uid, AdminRequest::Health);
    assert_eq!(
        h_pend.data.as_ref().unwrap()["health"],
        json!("needs_operator")
    );
    assert_eq!(
        h_pend.data.as_ref().unwrap()["actions"]["pending_approvals"],
        json!(1)
    );
    assert_eq!(
        h_pend.data.as_ref().unwrap()["capacity"]["reserved_work_keys"],
        json!(1)
    );

    let w1 = d.op_withdraw(agent_uid, "wk-withdraw-me", &w_ref);
    assert_eq!(w1.exit_code, 0);
    assert_eq!(w1.data.as_ref().unwrap()["state"], json!("withdrawn"));
    assert_eq!(w1.next, NextAction::Done);
    let w2 = d.op_withdraw(agent_uid, "wk-withdraw-me", &w_ref);
    assert_eq!(w2.exit_code, 0);
    assert_eq!(w2.data.as_ref().unwrap()["state"], json!("withdrawn"));
    let w_resubmit = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-withdraw-me".into()),
            params_json: r#"{"payment":{"amount":50,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(w_resubmit.exit_code, 3);
    assert_eq!(w_resubmit.error_code(), Some("approval_withdrawn"));
    assert_eq!(w_resubmit.next, NextAction::Done);

    let w_admitted = d.op_withdraw(agent_uid, "wk-refuse-402", &w_ref);
    assert_eq!(w_admitted.exit_code, 3);
    assert_eq!(w_admitted.error_code(), Some("withdraw_refused"));
    assert_eq!(w_admitted.next, NextAction::Inspect);

    let pend_rot = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-rot-inv".into()),
            params_json: r#"{"payment":{"amount":700,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(pend_rot.exit_code, 2);
    let posts_before_drift_replay = post_hits.load(Ordering::Acquire);
    let ids_before_drift_replay = id_hits.load(Ordering::Acquire);
    write_cred("secret-rot-beta-654321");

    let replay_during_drift = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-refuse-402".into()),
            params_json: r#"{"payment":{"amount":100,"currency":"usd"}}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(replay_during_drift.exit_code, 3);
    assert_eq!(replay_during_drift.error_code(), Some("upstream_refused"));
    assert_eq!(post_hits.load(Ordering::Acquire), posts_before_drift_replay);
    assert_eq!(id_hits.load(Ordering::Acquire), ids_before_drift_replay);

    thread::sleep(Duration::from_millis(260));
    let trig_read = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(
        trig_read.exit_code, 0,
        "triggering read after rotation probe must wait one continuation slot instead of min_spacing self-deferral: {trig_read:?}"
    );
    assert_eq!(id_hits.load(Ordering::Acquire), ids_before_drift_replay + 1);
    assert_eq!(read_hits.load(Ordering::Acquire), 1);

    let h_rot = d.handle_admin_request(op_uid, AdminRequest::Health);
    assert_eq!(
        h_rot.data.as_ref().unwrap()["credential_rotations_since_start"],
        json!(1)
    );
    assert!(
        h_rot.data.as_ref().unwrap()["last_binding_verified_unix"]
            .as_i64()
            .is_some()
    );
    let insp_inv = d.handle_agent_request(
        agent_uid,
        AgentRequest::InspectWork {
            work_key: "wk-rot-inv".into(),
        },
    );
    assert_eq!(insp_inv.exit_code, 0);
    assert_eq!(
        insp_inv.data.as_ref().unwrap()["approval"]["state"],
        json!("invalidated")
    );
    assert_eq!(
        insp_inv.data.as_ref().unwrap()["approval"]["invalidation_reason"],
        json!("credential_drift")
    );

    if two_uid_available {
        let pend_app_wait = d.handle_agent_request(
            agent_uid,
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("wk-approve-wait".into()),
                params_json: r#"{"payment":{"amount":800,"currency":"usd"}}"#.into(),
                wait_secs: 5,
            },
        );
        assert_eq!(pend_app_wait.exit_code, 2);
        let app_wait_ref = pend_app_wait.data.as_ref().unwrap()["approval_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        *post_mode.lock().unwrap() = "ok".into();
        thread::sleep(Duration::from_millis(260));
        let app_settled = d.op_approve(op_uid, &app_wait_ref, true, 5);
        assert_eq!(app_settled.exit_code, 0);
        assert_eq!(
            app_settled.data.as_ref().unwrap()["disposition"],
            json!("http_success_validated")
        );
        assert_eq!(app_settled.data.as_ref().unwrap()["replayed"], json!(false));
        assert_eq!(
            app_settled.data.as_ref().unwrap()["approval_ref"],
            json!(app_wait_ref)
        );
        assert_action_counts_match_db(&d);
    }

    drop(d);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn eight_projection_refinement_and_limit_edit_agreement() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-proj8-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let make_cfg = |max_att: u32, max_rev: u32, max_aborts: u32| -> String {
        format!(
            "[target]\norigin = \"https://api.example.com\"\n[target.limits]\nmax_attempts_per_work = {max_att}\nmax_revisions_per_work = {max_rev}\nmax_local_aborts_per_revision = {max_aborts}\nmax_unresolved_attempts = 50\n[routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_required = [\"amount\"]\nbody_allowed = [\"amount\"]\nsuccess_statuses = [201]\nresponse = \"json\"\nreceipt_pointer = \"/id\"\n[routes.pay.refusal]\nstatuses = [402]\nassert_json = {{ \"/error\" = \"declined\" }}\n"
        )
    };
    let cfg_initial = make_cfg(6, 3, 2);
    fs::write(root.join("target.toml"), &cfg_initial).unwrap();
    let parsed = TargetConfig::parse_str(&cfg_initial).unwrap();
    let pd = parsed.policy_digest().unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.example.com",
        "none",
        &pd,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let now = now_unix_secs();
    let conn = Connection::open(root.join("effects.sqlite3")).unwrap();
    let auth_uuid: String = conn
        .query_row(
            "SELECT authority_uuid FROM authority WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let (_, _, params_dig) =
        crate::route::canonicalize_params_and_digest(br#"{"amount":1}"#).unwrap();
    let route_snap = serde_json::to_string(&parsed.routes["pay"]).unwrap();
    let mut seq = 0i64;
    let mut insert_work = |wk: &str,
                           wid: &str,
                           rev: i64,
                           ab: &str,
                           ac: i64,
                           lac: i64,
                           closed_at: Option<i64>,
                           att_ref: &str,
                           att_state: &str,
                           receipt: Option<&str>| {
        seq += 1;
        conn.execute(
            "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, close_seal_seq, closed_at_unix, closed_by_uid, close_reason, close_attempt_ref, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES (?1, ?2, 'pay', 'none', ?3, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
            rusqlite::params![
                wid,
                wk,
                params_dig,
                rev,
                euid(),
                closed_at.map(|_| 1i64),
                closed_at,
                closed_at.map(|_| euid()),
                closed_at.map(|_| "closed"),
                closed_at.map(|_| att_ref),
                ab,
                ac,
                lac,
                now,
            ],
        )
        .unwrap();
        let nonexec_id = (att_state == "not_executed").then(|| format!("ne-{att_ref}"));
        conn.execute(
            "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, receipt_json, nonexec_id, created_at_unix, updated_at_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, '{\"amount\":1}', '/pay', 'POST', ?7, 0, ?8, ?9, ?10, ?10)",
            rusqlite::params![att_ref, wid, rev, seq, att_state, route_snap, pd, receipt, nonexec_id, now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO evidence (work_id, attempt_ref, kind, source, provenance, observed_at_unix, metadata_json) VALUES (?1, ?2, 'admitted', 'local', 'daemon', ?3, '{}')",
            rusqlite::params![wid, att_ref, now],
        )
        .unwrap();
    };

    insert_work(
        "wk-ok",
        "wid-ok",
        0,
        "settled",
        1,
        0,
        None,
        "att-ok",
        "http_success_validated",
        Some(r#"{"id":"1"}"#),
    );
    insert_work(
        "wk-ref",
        "wid-ref",
        0,
        "settled",
        1,
        0,
        None,
        "att-ref",
        "http_refusal_validated",
        Some(r#"{"error":"declined"}"#),
    );
    insert_work(
        "wk-unk",
        "wid-unk",
        0,
        "unresolved",
        1,
        0,
        None,
        "att-unk",
        "outcome_unknown",
        None,
    );
    insert_work(
        "wk-disp",
        "wid-disp",
        0,
        "unresolved",
        1,
        0,
        None,
        "att-disp",
        "disputed",
        None,
    );
    insert_work(
        "wk-ne",
        "wid-ne",
        0,
        "after_not_executed",
        2,
        0,
        None,
        "att-ne-0",
        "not_executed",
        None,
    );
    insert_work(
        "wk-la",
        "wid-la",
        0,
        "after_local_abort",
        2,
        2,
        None,
        "att-la",
        "aborted_local",
        None,
    );
    insert_work(
        "wk-fly", "wid-fly", 0, "admitted", 1, 0, None, "att-fly", "admitted", None,
    );
    insert_work(
        "wk-closed",
        "wid-closed",
        0,
        "settled",
        1,
        0,
        Some(now),
        "att-closed",
        "not_executed",
        None,
    );
    seq += 1;
    conn.execute(
        "UPDATE works SET current_revision = 1 WHERE work_id = 'wid-ne'",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, nonexec_id, created_at_unix, updated_at_unix) VALUES ('att-ne', 'wid-ne', 1, ?1, 'not_executed', ?2, '{\"amount\":1}', '/pay', 'POST', ?3, 0, 'ne-1', ?4, ?4)",
        rusqlite::params![seq, route_snap, pd, now],
    )
    .unwrap();
    seq += 1;
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES ('att-la-0', 'wid-la', 0, ?1, 'aborted_local', ?2, '{\"amount\":1}', '/pay', 'POST', ?3, 0, ?4, ?4)",
        rusqlite::params![seq, route_snap, pd, now],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO evidence (work_id, attempt_ref, kind, source, provenance, operator_uid, reason, observed_at_unix, metadata_json) VALUES ('wid-closed', 'att-closed', 'work_closed', 'operator_attestation', 'admin', ?1, 'closed', ?2, '{}')",
        rusqlite::params![euid(), now],
    )
    .unwrap();
    let genesis = crate::storage::seal_genesis_digest_for_test(&auth_uuid);
    let close_seal = crate::storage::closeout_seal_step_digest(
        &genesis,
        &crate::storage::CloseoutSealInput {
            seal_seq: 1,
            work_id: "wid-closed",
            work_key: "wk-closed",
            closed_at_unix: now,
            closed_by_uid: euid(),
            close_reason: "closed",
            close_attempt_ref: "att-closed",
        },
    );
    conn.execute(
        "UPDATE authority SET lifecycle_state = 'running', admission_seq = ?1, seal_seq = 1, seal_commitment = ?2 WHERE id = 1",
        rusqlite::params![seq, close_seal],
    )
    .unwrap();
    drop(conn);
    AuthorityStore::resync_witness_for_test(&canon.path, &anchor).unwrap();

    let verify_all_8 =
        |d: &Arc<TargetDaemon>, expect_ne: &str, expect_la: &str, expect_fly: &str| {
            let expected_map = [
                ("wk-ok", "http_success_validated"),
                ("wk-ref", "http_refusal_validated"),
                ("wk-unk", "outcome_unknown"),
                ("wk-disp", "disputed"),
                ("wk-ne", expect_ne),
                ("wk-la", expect_la),
                ("wk-fly", expect_fly),
                ("wk-closed", "not_executed_closed"),
            ];
            let health = d.handle_admin_request(euid(), AdminRequest::Health);
            assert_eq!(health.exit_code, 0);
            {
                let inner = d.state.lock().unwrap();
                let db_counts = inner
                    .store
                    .compute_work_action_counts(
                        &d.config.target.limits,
                        &inner.failed_evidence_attempts,
                    )
                    .unwrap();
                assert_eq!(inner.work_action_counts, db_counts);
            }
            let list_all = d.handle_admin_request(
                euid(),
                AdminRequest::List {
                    route: None,
                    since_unix: None,
                    limit: Some(50),
                    cursor: None,
                    scope: AdminListScope::Works,
                },
            );
            assert_eq!(list_all.exit_code, 0);
            let list_items = list_all.data.as_ref().unwrap()["items"].as_array().unwrap();
            assert_eq!(list_items.len(), expected_map.len());
            for (wk, exp_disp) in expected_map {
                let ag = d.handle_agent_request(
                    euid(),
                    AgentRequest::InspectWork {
                        work_key: wk.into(),
                    },
                );
                assert_eq!(ag.exit_code, 0, "agent inspect {wk}");
                let ad = d.handle_admin_request(
                    euid(),
                    AdminRequest::InspectWork {
                        work_key: wk.into(),
                        cursor: None,
                    },
                );
                assert_eq!(ad.exit_code, 0, "admin inspect {wk}");
                let ag_disp = ag.data.as_ref().unwrap()["work"]["disposition"]
                    .as_str()
                    .unwrap();
                let ad_disp = ad.data.as_ref().unwrap()["work"]["disposition"]
                    .as_str()
                    .unwrap();
                let li_disp = list_items
                    .iter()
                    .find(|v| v["work_key"] == json!(wk))
                    .unwrap()["disposition"]
                    .as_str()
                    .unwrap();
                assert_eq!(ag_disp, exp_disp, "agent inspect mismatch for {wk}");
                assert_eq!(ad_disp, exp_disp, "admin inspect mismatch for {wk}");
                assert_eq!(li_disp, exp_disp, "list mismatch for {wk}");
                assert_eq!(ag.next, ad.next, "next mismatch for {wk}");
            }
            let rep_ok = d.handle_agent_request(
                euid(),
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: Some("wk-ok".into()),
                    params_json: r#"{"amount":1}"#.into(),
                    wait_secs: 1,
                },
            );
            assert_eq!(rep_ok.exit_code, 0);
            assert_eq!(rep_ok.data.as_ref().unwrap()["replayed"], json!(true));
            let rep_ref = d.handle_agent_request(
                euid(),
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: Some("wk-ref".into()),
                    params_json: r#"{"amount":1}"#.into(),
                    wait_secs: 1,
                },
            );
            assert_eq!(rep_ref.exit_code, 3);
            assert_eq!(rep_ref.error_code(), Some("upstream_refused"));
            assert_eq!(rep_ref.data.as_ref().unwrap()["replayed"], json!(true));
            let rep_closed = d.handle_agent_request(
                euid(),
                AgentRequest::Call {
                    route: "pay".into(),
                    work_key: Some("wk-closed".into()),
                    params_json: r#"{"amount":1}"#.into(),
                    wait_secs: 1,
                },
            );
            assert_eq!(rep_closed.exit_code, 3);
            assert_eq!(rep_closed.error_code(), Some("work_closed"));
        };

    let d1 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    verify_all_8(
        &d1,
        "replacement_required",
        "local_abort_limit",
        "outcome_unknown",
    );
    {
        let mut inner = d1.state.lock().unwrap();
        let conn2 = Connection::open(root.join("effects.sqlite3")).unwrap();
        conn2
            .execute(
                "UPDATE attempts SET state = 'admitted' WHERE attempt_ref = 'att-fly'",
                [],
            )
            .unwrap();
        conn2
            .execute(
                "UPDATE works SET action_basis = 'admitted' WHERE work_id = 'wid-fly'",
                [],
            )
            .unwrap();
        drop(conn2);
        AuthorityStore::resync_witness_for_test(&canon.path, &anchor).unwrap();
        d1.recompute_work_action_counts(&mut inner).unwrap();
    }
    verify_all_8(
        &d1,
        "replacement_required",
        "local_abort_limit",
        "in_flight",
    );
    {
        let mut inner = d1.state.lock().unwrap();
        inner.failed_evidence_attempts.insert("att-fly".into());
        d1.recompute_work_action_counts(&mut inner).unwrap();
    }
    verify_all_8(
        &d1,
        "replacement_required",
        "local_abort_limit",
        "outcome_unknown",
    );
    drop(d1);

    fs::write(root.join("target.toml"), make_cfg(6, 2, 5)).unwrap();
    let d2 = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
    verify_all_8(&d2, "blocked_capacity", "eligible", "outcome_unknown");
    drop(d2);

    fs::write(root.join("target.toml"), make_cfg(2, 5, 5)).unwrap();
    let d3 = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    verify_all_8(
        &d3,
        "blocked_capacity",
        "blocked_capacity",
        "outcome_unknown",
    );
    drop(d3);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn cursor_paging_needs_action_and_admin_inspect_evidence_pagination() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-curp-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let cfg_str = "[target]\norigin = \"https://api.example.com\"\n[target.limits]\nmax_unresolved_attempts = 500\nmax_work_keys = 1000\n[routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/pay\"\nbody_required = [\"amount\"]\nbody_allowed = [\"amount\"]\nsuccess_statuses = [201]\nresponse = \"json\"\nreceipt_pointer = \"/id\"\n";
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    let pd = TargetConfig::parse_str(cfg_str)
        .unwrap()
        .policy_digest()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.example.com",
        "none",
        &pd,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let now = now_unix_secs();
    let parsed_cur = TargetConfig::parse_str(cfg_str).unwrap();
    let route_snap = serde_json::to_string(&parsed_cur.routes["pay"]).unwrap();
    let zero64 = "0".repeat(64);
    let conn = Connection::open(root.join("effects.sqlite3")).unwrap();
    conn.execute("BEGIN IMMEDIATE", []).unwrap();
    let mut adm_seq = 0i64;
    for i in 0..215usize {
        let wid = format!("wid-{i:04}");
        let wk = format!("wk-{i:04}");
        let att = format!("att-{i:04}");
        let (ab, st) = if i < 200 {
            ("settled", "http_success_validated")
        } else if i < 210 {
            ("unresolved", "outcome_unknown")
        } else if i < 213 {
            ("after_not_executed", "not_executed")
        } else {
            ("after_local_abort", "aborted_local")
        };
        let lac = if i >= 213 { 3 } else { 0 };
        let ac = if i >= 213 { 3 } else { 1 };
        let ts = now - (i as i64 % 7);
        conn.execute(
            "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES (?1, ?2, 'pay', 'none', ?3, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?8)",
            rusqlite::params![wid, wk, zero64, euid(), ab, ac, lac, ts],
        )
        .unwrap();
        let nonexec_id = (st == "not_executed").then(|| format!("ne-{att}"));
        adm_seq += 1;
        conn.execute(
            "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, receipt_json, nonexec_id, created_at_unix, updated_at_unix) VALUES (?1, ?2, 0, ?3, ?4, ?5, '{\"amount\":1}', '/pay', 'POST', ?6, 0, '{\"id\":1}', ?7, ?8, ?8)",
            rusqlite::params![att, wid, adm_seq, st, route_snap, pd, nonexec_id, ts],
        )
        .unwrap();
        if i >= 213 {
            for extra in 1..3usize {
                adm_seq += 1;
                conn.execute(
                    "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES (?1, ?2, 0, ?3, 'aborted_local', ?4, '{\"amount\":1}', '/pay', 'POST', ?5, 0, ?6, ?6)",
                    rusqlite::params![format!("{att}-x{extra}"), wid, adm_seq, route_snap, pd, ts],
                )
                .unwrap();
            }
        }
        let ev_count = if i == 200 { 112 } else { 1 };
        for e in 0..ev_count {
            conn.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, source, provenance, observed_at_unix, metadata_json) VALUES (?1, ?2, 'admitted', 'local', 'daemon', ?3, ?4)",
                rusqlite::params![wid, att, ts, format!("{{\"seq\":{e}}}")],
            )
            .unwrap();
        }
    }
    for j in 0..3usize {
        let aref = format!("apr-00000000-0000-4000-8000-00000000000{j}");
        let wk = format!("wk-pend-{j}");
        let ts = now - (j as i64);
        let frozen = crate::storage::FrozenRequest {
            work_id: format!("wid-pend-{j}"),
            revision: 0,
            prior_attempt_ref: None,
            binding_fp: "none".into(),
            credential_fp: "none".into(),
            intent_digest: zero64.clone(),
            sum_debit: 0,
            threshold: None,
            canonical_params: r#"{"amount":1}"#.into(),
            projection: crate::route::RequestProjection {
                method: "POST".into(),
                origin: "https://api.example.com".into(),
                resolved_path: "/pay".into(),
                headers: std::collections::BTreeMap::new(),
                body_encoding: crate::route::BodyEncoding::Json,
                wire_body: Some(r#"{"amount":1}"#.into()),
                idempotency_key: None,
            },
        };
        let (frozen_json, frozen_dig) = crate::storage::encode_frozen_request(&frozen).unwrap();
        conn.execute(
            "INSERT INTO approvals (approval_ref, work_key, route, caller_uid, params_digest, policy_digest, frozen_request_digest, frozen_request_json, state, created_at_unix, expires_at_unix) VALUES (?1, ?2, 'pay', ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)",
            rusqlite::params![aref, wk, euid(), zero64, pd, frozen_dig, frozen_json, ts, now + 900],
        )
        .unwrap();
    }
    conn.execute(
        "UPDATE authority SET lifecycle_state = 'running', admission_seq = ?1 WHERE id = 1",
        rusqlite::params![adm_seq],
    )
    .unwrap();
    conn.execute("COMMIT", []).unwrap();
    drop(conn);
    AuthorityStore::resync_witness_for_test(&canon.path, &anchor).unwrap();

    let d = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    {
        let inner = d.state.lock().unwrap();
        let db_counts = inner
            .store
            .compute_work_action_counts(&d.config.target.limits, &inner.failed_evidence_attempts)
            .unwrap();
        assert_eq!(inner.work_action_counts, db_counts);
    }

    let mut seen_works = std::collections::HashSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let resp = d.handle_admin_request(
            euid(),
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(50),
                cursor: cursor.clone(),
                scope: AdminListScope::Works,
            },
        );
        assert_eq!(resp.exit_code, 0);
        let data = resp.data.as_ref().unwrap();
        let items = data["items"].as_array().unwrap();
        for item in items {
            let wk = item["work_key"].as_str().unwrap().to_owned();
            assert!(seen_works.insert(wk), "duplicate work across cursor pages");
        }
        pages += 1;
        let has_more = data["has_more"].as_bool().unwrap();
        cursor = data["next_cursor"].as_str().map(str::to_owned);
        if !has_more {
            assert!(cursor.is_none());
            break;
        }
        assert!(cursor.is_some());
    }
    assert_eq!(seen_works.len(), 215);
    assert_eq!(pages, 5);

    let mut seen_action_ids = std::collections::HashSet::new();
    let mut na_cursor: Option<String> = None;
    let mut first_na_cursor: Option<String> = None;
    loop {
        let resp = d.handle_admin_request(
            euid(),
            AdminRequest::List {
                route: None,
                since_unix: None,
                limit: Some(4),
                cursor: na_cursor.clone(),
                scope: AdminListScope::NeedsAction,
            },
        );
        assert_eq!(resp.exit_code, 0);
        let data = resp.data.as_ref().unwrap();
        assert!(data["authority"].is_array());
        for item in data["items"].as_array().unwrap() {
            let key = match item["kind"].as_str().unwrap() {
                "work" => format!("w:{}", item["work_key"].as_str().unwrap()),
                "approval" => format!("a:{}", item["approval_ref"].as_str().unwrap()),
                other => panic!("unexpected kind {other}"),
            };
            assert!(seen_action_ids.insert(key), "duplicate needs_action item");
        }
        let has_more = data["has_more"].as_bool().unwrap();
        na_cursor = data["next_cursor"].as_str().map(str::to_owned);
        if first_na_cursor.is_none() {
            first_na_cursor = na_cursor.clone();
        }
        if !has_more {
            assert!(na_cursor.is_none());
            break;
        }
    }
    assert_eq!(seen_action_ids.len(), 18);

    let cur_tok = first_na_cursor.unwrap();
    let bad_scope = d.handle_admin_request(
        euid(),
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(4),
            cursor: Some(cur_tok.clone()),
            scope: AdminListScope::Works,
        },
    );
    assert_eq!(bad_scope.exit_code, 1);
    assert_eq!(bad_scope.error_code(), Some("invalid_cursor"));
    assert_eq!(bad_scope.next, NextAction::FixInput);

    let bad_filter = d.handle_admin_request(
        euid(),
        AdminRequest::List {
            route: Some("pay".into()),
            since_unix: None,
            limit: Some(4),
            cursor: Some(cur_tok.clone()),
            scope: AdminListScope::NeedsAction,
        },
    );
    assert_eq!(bad_filter.exit_code, 1);
    assert_eq!(bad_filter.error_code(), Some("invalid_cursor"));

    let bad_uid = d.handle_admin_request(
        euid().wrapping_add(1),
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(4),
            cursor: Some(cur_tok),
            scope: AdminListScope::NeedsAction,
        },
    );
    assert_eq!(bad_uid.exit_code, 1);
    assert_eq!(bad_uid.error_code(), Some("invalid_cursor"));

    let p1 = d.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "wk-0200".into(),
            cursor: None,
        },
    );
    assert_eq!(p1.exit_code, 0);
    let w1 = &p1.data.as_ref().unwrap()["work"];
    assert_eq!(w1["evidence"].as_array().unwrap().len(), 100);
    assert_eq!(w1["has_more_evidence"], json!(true));
    let ev_cur = w1["next_cursor"].as_str().unwrap().to_owned();

    let p2 = d.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "wk-0200".into(),
            cursor: Some(ev_cur.clone()),
        },
    );
    assert_eq!(p2.exit_code, 0);
    let w2 = &p2.data.as_ref().unwrap()["work"];
    assert_eq!(w2["evidence"].as_array().unwrap().len(), 12);
    assert_eq!(w2["has_more_evidence"], json!(false));
    assert!(w2.get("next_cursor").is_none());

    let wrong_wk = d.handle_admin_request(
        euid(),
        AdminRequest::InspectWork {
            work_key: "wk-0201".into(),
            cursor: Some(ev_cur),
        },
    );
    assert_eq!(wrong_wk.exit_code, 1);
    assert_eq!(wrong_wk.error_code(), Some("invalid_cursor"));

    drop(d);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn binding_probe_release_dirty_counts_continuation_settlement_and_headroom() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-w3r1-a-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_str = r#"
[target]
origin = "https://api.example.com"
[target.limits]
max_unresolved_attempts = 1
max_local_aborts_per_revision = 2
max_attempts_per_work = 6
min_spacing_ms = 200
[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"
[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_allowed = ["amount"]
body_required = ["amount"]
success_statuses = [200]
response = "json"
[routes.pay.refusal]
statuses = [402]
[routes.pay.refusal.assert_json]
"/error/code" = "declined"
"#;
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    let cfg = TargetConfig::parse_str(cfg_str).unwrap();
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

    let now = now_unix_secs();
    let zero64 = "0".repeat(64);
    let route_snap = serde_json::to_string(&cfg.routes["pay"]).unwrap();
    let conn = Connection::open(canon.path.join("effects.sqlite3")).unwrap();
    conn.execute("BEGIN IMMEDIATE", []).unwrap();
    conn.execute(
        "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES ('wid-cl', 'wk-cl', 'pay', 'none', ?1, ?1, 0, ?2, 'after_not_executed', 1, 0, ?3, ?3)",
        rusqlite::params![zero64, euid(), now],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, nonexec_id, created_at_unix, updated_at_unix) VALUES ('att-cl', 'wid-cl', 0, 1, 'not_executed', ?1, '{\"amount\":1}', '/pay', 'POST', ?2, 0, 'ne-1', ?3, ?3)",
        rusqlite::params![route_snap, pd, now],
    )
    .unwrap();
    let prep_ref = cfg.routes["pay"]
        .prepare_request("pay", "none", &cfg.target.headers, br#"{"amount":1}"#)
        .unwrap();
    conn.execute(
        "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES ('wid-ref', 'wk-ref', 'pay', 'none', ?1, ?2, 0, ?3, 'settled', 1, 0, ?4, ?4)",
        rusqlite::params![prep_ref.intent_digest, prep_ref.params_digest, euid(), now],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES ('att-ref', 'wid-ref', 0, 2, 'http_refusal_validated', ?1, '{\"amount\":1}', '/pay', 'POST', ?2, 0, ?3, ?3)",
        rusqlite::params![route_snap, pd, now],
    )
    .unwrap();
    conn.execute(
        "UPDATE authority SET lifecycle_state = 'running', admission_seq = 2 WHERE id = 1",
        [],
    )
    .unwrap();
    conn.execute("COMMIT", []).unwrap();
    drop(conn);
    AuthorityStore::resync_witness_for_test(&canon.path, &anchor).unwrap();

    let d = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();

    let close_resp = d.handle_admin_request(
        euid(),
        AdminRequest::ResolveClose {
            attempt_ref: "att-cl".into(),
            reason: "done with work".into(),
            confirm: true,
        },
    );
    assert_eq!(close_resp.exit_code, 0);

    {
        let mut inner = d.state.lock().unwrap();
        let conn2 = Connection::open(canon.path.join("effects.sqlite3")).unwrap();
        conn2
            .execute(
                "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES ('wid-fly', 'wk-fly', 'pay', 'none', ?1, ?1, 0, ?2, 'admitted', 1, 0, ?3, ?3)",
                rusqlite::params![zero64, euid(), now],
            )
            .unwrap();
        conn2
            .execute(
                "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES ('att-fly', 'wid-fly', 0, 3, 'admitted', ?1, '{\"amount\":1}', '/pay', 'POST', ?2, 0, ?3, ?3)",
                rusqlite::params![route_snap, pd, now],
            )
            .unwrap();
        conn2
            .execute("UPDATE authority SET admission_seq = 3 WHERE id = 1", [])
            .unwrap();
        drop(conn2);
        AuthorityStore::resync_witness_for_test(&canon.path, &anchor).unwrap();
        d.recompute_work_action_counts(&mut inner).unwrap();
    }

    let h_fly = d.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(h_fly.exit_code, 0);
    let hd = h_fly.data.as_ref().unwrap();
    assert_eq!(hd["health"], json!("waiting"), "hd={hd}");
    assert_eq!(hd["capacity"]["unresolved_attempts"], json!(0));
    assert_eq!(hd["capacity"]["in_flight_reservations"], json!(1));
    assert_eq!(hd["capacity"]["unresolved_headroom"], json!(0));
    let blockers = hd["actions"]["authority"].as_array().unwrap();
    assert!(
        !blockers
            .iter()
            .any(|b| b == "max_unresolved_attempts_reached")
    );

    {
        let mut inner = d.state.lock().unwrap();
        let before_epoch = inner.binding_epoch;
        inner.traffic.breaker.state = crate::traffic::BreakerState::HalfOpen;
        inner.traffic.breaker.owner = Some(77);
        inner.bump_binding_epoch_and_release_probe();
        assert_eq!(inner.binding_epoch, before_epoch + 1);
        assert_eq!(
            inner.traffic.breaker.state,
            crate::traffic::BreakerState::Open
        );
        assert_eq!(inner.traffic.breaker.owner, None);

        inner.work_action_counts.unresolved_works = 99;
        inner.work_action_counts_dirty = true;
    }
    let h_rebuilt = d.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(h_rebuilt.exit_code, 0);
    assert_eq!(
        h_rebuilt.data.as_ref().unwrap()["actions"]["unresolved_works"],
        json!(0)
    );
    {
        let mut inner = d.state.lock().unwrap();
        assert!(!inner.work_action_counts_dirty);
        inner.work_action_counts.blocked_works = 42;
        d.sync_work_action_bucket_by_id(&mut inner, "wid-fly", Err("injected".into()));
        assert_eq!(inner.work_action_counts.blocked_works, 0);
        assert!(!inner.work_action_counts_dirty);
    }

    std::thread::sleep(std::time::Duration::from_millis(5));
    {
        let mut inner = d.state.lock().unwrap();
        inner.traffic.breaker.state = crate::traffic::BreakerState::Open;
        inner.traffic.breaker.until_ms = 0;
        inner.traffic.breaker.owner = None;
        inner.traffic.last_dispatch_mono_ms = None;
    }
    let expired_slot = d.wait_for_continuation_slot(true, 0);
    assert!(expired_slot.is_err());
    drop(expired_slot);
    let non_probe_blocked = d.wait_for_continuation_slot(false, d.mono_ms().saturating_add(5_000));
    assert!(non_probe_blocked.is_err());
    drop(non_probe_blocked);
    let ok_probe_slot = d.wait_for_continuation_slot(true, d.mono_ms().saturating_add(5_000));
    assert!(ok_probe_slot.is_ok());
    drop(ok_probe_slot);

    let closed_settle = d.wait_for_attempt_settlement("wk-cl", "att-cl", 0, false);
    assert_eq!(closed_settle.exit_code, 3);
    assert_eq!(closed_settle.error_code(), Some("work_closed"));
    assert_eq!(closed_settle.next, NextAction::Done);
    assert_eq!(
        closed_settle.data.as_ref().unwrap()["disposition"],
        json!("not_executed_closed")
    );

    let ref_replay = d.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-ref".into()),
            params_json: r#"{"amount":1}"#.into(),
            wait_secs: 0,
        },
    );
    assert_eq!(ref_replay.exit_code, 3);
    assert_eq!(ref_replay.error_code(), Some("upstream_refused"));
    assert_eq!(ref_replay.next, NextAction::Done);
    assert_eq!(ref_replay.data.as_ref().unwrap()["replayed"], json!(true));

    drop(d);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn needs_action_sql_filter_since_approvals_withdraw_race_and_bounded_pages() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-w3r1-b-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_str = r#"
[target]
origin = "https://api.example.com"
[target.limits]
max_local_aborts_per_revision = 2
max_attempts_per_work = 6
[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_allowed = ["amount"]
body_required = ["amount"]
success_statuses = [200]
response = "json"
"#;
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    let cfg = TargetConfig::parse_str(cfg_str).unwrap();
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

    let now = now_unix_secs();
    let zero64 = "0".repeat(64);
    let route_snap = serde_json::to_string(&cfg.routes["pay"]).unwrap();
    let conn = Connection::open(canon.path.join("effects.sqlite3")).unwrap();
    conn.execute("BEGIN IMMEDIATE", []).unwrap();
    let mut adm_seq = 0i64;
    for i in 0..60usize {
        let wid = format!("wid-ret-{i:03}");
        let wk = format!("wk-ret-{i:03}");
        let att = format!("att-ret-{i:03}");
        let ts = now - 10 - (i as i64);
        adm_seq += 1;
        conn.execute(
            "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES (?1, ?2, 'pay', 'none', ?3, ?3, 0, ?4, 'after_local_abort', 1, 1, ?5, ?5)",
            rusqlite::params![wid, wk, zero64, euid(), ts],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES (?1, ?2, 0, ?3, 'aborted_local', ?4, '{\"amount\":1}', '/pay', 'POST', ?5, 0, ?6, ?6)",
            rusqlite::params![att, wid, adm_seq, route_snap, pd, ts],
        )
        .unwrap();
    }
    adm_seq += 1;
    conn.execute(
        "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES ('wid-lim', 'wk-lim', 'pay', 'none', ?1, ?1, 0, ?2, 'after_local_abort', 2, 2, ?3, ?3)",
        rusqlite::params![zero64, euid(), now - 900],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES ('att-lim-1', 'wid-lim', 0, ?1, 'aborted_local', ?2, '{\"amount\":1}', '/pay', 'POST', ?3, 0, ?4, ?4)",
        rusqlite::params![adm_seq, route_snap, pd, now - 900],
    )
    .unwrap();
    adm_seq += 1;
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES ('att-lim-2', 'wid-lim', 0, ?1, 'aborted_local', ?2, '{\"amount\":1}', '/pay', 'POST', ?3, 0, ?4, ?4)",
        rusqlite::params![adm_seq, route_snap, pd, now - 900],
    )
    .unwrap();

    adm_seq += 1;
    conn.execute(
        "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, action_basis, attempt_count, local_abort_count, created_at_unix, updated_at_unix) VALUES ('wid-mrev', 'wk-mrev', 'pay', 'none', ?1, ?1, 1, ?2, 'after_local_abort', 2, 1, ?3, ?3)",
        rusqlite::params![zero64, euid(), now - 500],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, nonexec_id, created_at_unix, updated_at_unix) VALUES ('att-mrev-0', 'wid-mrev', 0, ?1, 'not_executed', ?2, '{\"amount\":1}', '/pay', 'POST', ?3, 0, 'ne-mrev', ?4, ?4)",
        rusqlite::params![adm_seq, route_snap, pd, now - 501],
    )
    .unwrap();
    adm_seq += 1;
    conn.execute(
        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, created_at_unix, updated_at_unix) VALUES ('att-mrev-1', 'wid-mrev', 1, ?1, 'aborted_local', ?2, '{\"amount\":1}', '/pay', 'POST', ?3, 0, ?4, ?4)",
        rusqlite::params![adm_seq, route_snap, pd, now - 500],
    )
    .unwrap();

    let frozen = crate::storage::FrozenRequest {
        work_id: "wid-mrev".into(),
        revision: 1,
        prior_attempt_ref: None,
        binding_fp: "none".into(),
        credential_fp: "none".into(),
        intent_digest: zero64.clone(),
        sum_debit: 0,
        threshold: None,
        canonical_params: r#"{"amount":1}"#.into(),
        projection: crate::route::RequestProjection {
            method: "POST".into(),
            origin: "https://api.example.com".into(),
            resolved_path: "/pay".into(),
            headers: std::collections::BTreeMap::new(),
            body_encoding: crate::route::BodyEncoding::Json,
            wire_body: Some(r#"{"amount":1}"#.into()),
            idempotency_key: None,
        },
    };
    let (frozen_json, frozen_dig) = crate::storage::encode_frozen_request(&frozen).unwrap();
    conn.execute(
        "INSERT INTO approvals (approval_ref, work_key, route, caller_uid, params_digest, policy_digest, frozen_request_digest, frozen_request_json, state, created_at_unix, expires_at_unix) VALUES ('apr-00000000-0000-4000-8000-000000000099', 'wk-mrev', 'pay', ?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
        rusqlite::params![euid(), zero64, pd, frozen_dig, frozen_json, now - 2, now + 900],
    )
    .unwrap();

    conn.execute(
        "UPDATE attempts SET approval_ref = 'apr-00000000-0000-4000-8000-000000000088', approved_by_uid = ?1 WHERE attempt_ref = 'att-ret-000'",
        rusqlite::params![euid()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO evidence (work_id, attempt_ref, kind, source, provenance, value_id, operator_uid, observed_at_unix, metadata_json) VALUES ('wid-ret-000', 'att-ret-000', 'approval_consumed', 'local', 'operator', 'apr-00000000-0000-4000-8000-000000000088', ?1, ?2, '{}')",
        rusqlite::params![euid(), now - 10],
    )
    .unwrap();

    conn.execute(
        "UPDATE authority SET lifecycle_state = 'running', admission_seq = ?1 WHERE id = 1",
        rusqlite::params![adm_seq],
    )
    .unwrap();
    conn.execute("COMMIT", []).unwrap();
    drop(conn);
    AuthorityStore::resync_witness_for_test(&canon.path, &anchor).unwrap();

    let d = TargetDaemon::open(canon, Some(&anchor)).unwrap();

    let na = d.handle_admin_request(
        euid(),
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(50),
            cursor: None,
            scope: AdminListScope::NeedsAction,
        },
    );
    assert_eq!(na.exit_code, 0);
    let na_items = na.data.as_ref().unwrap()["items"].as_array().unwrap();
    assert!(na_items.iter().any(|it| it["work_key"] == json!("wk-lim")));
    assert!(
        !na_items
            .iter()
            .any(|it| it["work_key"] == json!("wk-ret-000"))
    );

    let na_since = d.handle_admin_request(
        euid(),
        AdminRequest::List {
            route: None,
            since_unix: Some(now - 30),
            limit: Some(50),
            cursor: None,
            scope: AdminListScope::NeedsAction,
        },
    );
    assert_eq!(na_since.exit_code, 0);
    let since_items = na_since.data.as_ref().unwrap()["items"].as_array().unwrap();
    assert!(since_items.iter().any(|it| {
        it["kind"] == json!("approval")
            && it["approval_ref"] == json!("apr-00000000-0000-4000-8000-000000000099")
    }));

    let all_works = d.handle_admin_request(
        euid(),
        AdminRequest::List {
            route: None,
            since_unix: None,
            limit: Some(100),
            cursor: None,
            scope: AdminListScope::Works,
        },
    );
    assert_eq!(all_works.exit_code, 0);
    let mrev_row = all_works.data.as_ref().unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["work_key"] == json!("wk-mrev"))
        .unwrap();
    assert_eq!(mrev_row["disposition"], json!("eligible"));

    let wd_consumed = d.handle_agent_request(
        euid(),
        AgentRequest::Withdraw {
            work_key: "wk-ret-000".into(),
            approval_ref: "apr-00000000-0000-4000-8000-000000000088".into(),
        },
    );
    assert_eq!(wd_consumed.exit_code, 3);
    assert_eq!(wd_consumed.error_code(), Some("approval_consumed"));
    assert_eq!(
        wd_consumed.data.as_ref().unwrap()["attempt_ref"],
        json!("att-ret-000")
    );

    let big_items: Vec<Value> = (0..10usize)
        .map(|i| {
            json!({
                "work_key": format!("wk-big-{i}"),
                "blob": "Z".repeat(crate::ipc::MAX_IPC_REPLY_BYTES / 4),
            })
        })
        .collect();
    let big_keys: Vec<crate::cursor::ListCursorKey> = (0..10usize)
        .map(|i| crate::cursor::ListCursorKey {
            kind_rank: 0,
            updated_at_unix: now - i as i64,
            item_id: format!("wid-big-{i}"),
        })
        .collect();
    let bounded = d.build_bounded_list_response(
        big_items,
        big_keys.clone(),
        false,
        None,
        "works",
        true,
        euid(),
        None,
        None,
    );
    assert_eq!(bounded.exit_code, 0);
    let bd = bounded.data.as_ref().unwrap();
    let delivered = bd["items"].as_array().unwrap();
    assert!(!delivered.is_empty() && delivered.len() < 10);
    assert_eq!(bd["has_more"], json!(true));
    let next_tok = bd["next_cursor"].as_str().unwrap();
    let decoded_key = crate::cursor::decode_list_cursor(
        next_tok,
        &crate::cursor::ListCursorExpected {
            authority_uuid: &d.runtime_cache.authority_uuid,
            mode: "works",
            viewer_is_admin: true,
            viewer_uid: euid(),
            route_filter: None,
            since_unix: None,
        },
    )
    .unwrap();
    assert_eq!(decoded_key, big_keys[delivered.len() - 1]);

    drop(d);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn backward_clock_jump_persists_across_restarts() {
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-clk-jump-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_str = r#"
[target]
origin = "https://api.example.test"
[routes.pay]
kind = "mutation"
method = "POST"
path = "/v1/pay"
body_allowed = ["amount"]
body_required = ["amount"]
success_statuses = [200]
response = "json"
"#;
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    let cfg = TargetConfig::parse_str(cfg_str).unwrap();
    let pd = cfg.policy_digest().unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    drop(
        AuthorityStore::init(
            &canon.path,
            &cfg.target.origin,
            "none",
            &pd,
            None,
            Some(&anchor),
        )
        .unwrap(),
    );
    {
        let db = Connection::open(canon.path.join("effects.sqlite3")).unwrap();
        let future_hw = now_unix_secs() + 3600;
        db.execute(
            "UPDATE authority SET lifecycle_state = 'running', clock_high_water_unix = ?1 WHERE id = 1",
            rusqlite::params![future_hw],
        )
        .unwrap();
    }
    AuthorityStore::resync_witness_for_test(&canon.path, &anchor).unwrap();

    for restart in 0..2usize {
        let d = TargetDaemon::open(canon.clone(), Some(&anchor)).unwrap();
        let h = d.handle_admin_request(euid(), AdminRequest::Health);
        assert_eq!(h.exit_code, 0);
        let hd = h.data.as_ref().unwrap();
        assert_eq!(hd["health"], json!("needs_operator"));
        assert!(hd["clock_discontinuity"].as_str().is_some());
        let blocked = d.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some(format!("wk-clk-{restart}")),
                params_json: r#"{"amount":10}"#.into(),
                wait_secs: 2,
            },
        );
        assert_eq!(blocked.exit_code, 3);
        assert_eq!(blocked.error_code(), Some("clock_discontinuity"));
        assert_eq!(blocked.next, NextAction::OperatorRequired);
        drop(d);
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn delayed_old_credential_echo_after_live_rotation_is_redacted_and_uncertain() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (rel_tx, rel_rx) = mpsc::channel::<String>();
    let rel_rx = Arc::new(Mutex::new(rel_rx));
    let stop_c = Arc::clone(&stop);
    let rel_c = Arc::clone(&rel_rx);
    listener.set_nonblocking(true).unwrap();
    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let rel_t = Arc::clone(&rel_c);
                    let ent_t = entered_tx.clone();
                    std::thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("GET /user ") {
                            let body = r#"{"id":"acct-rot"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
                            return;
                        }
                        if req.starts_with("GET /ping ") {
                            let body = r#"{"ok":true}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
                            return;
                        }
                        let _ = ent_t.send(());
                        let body = rel_t
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(10))
                            .unwrap();
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-rot-echo-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let old_secret = "sk_old_canary_99999999999999999999999999999";
    let new_secret = "sk_new_canary_88888888888888888888888888888";
    fs::write(root.join("cred.secret"), format!("{old_secret}\n")).unwrap();
    fs::set_permissions(root.join("cred.secret"), fs::Permissions::from_mode(0o600)).unwrap();

    let cfg_str = r#"
[target]
origin = "https://api.example.test"
identity_path = "/user"
identity_pointer = "/id"

[target.auth]
credential_file = "cred.secret"
rotation_mode = "verify_on_change"

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"

[routes.pay]
kind = "mutation"
method = "POST"
path = "/v1/pay"
body_allowed = ["amount"]
body_required = ["amount"]
success_statuses = [201]
response = "json"
receipt_pointer = "/id"
"#;
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    let mut cfg = TargetConfig::parse_str(cfg_str).unwrap();
    cfg.target.loopback_relay = Some(format!("http://{addr}"));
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
    let auth = store.load_authority().unwrap();
    let now_u = now_unix_secs();
    let rt = DaemonRuntimeCache::build(
        &cfg,
        &DestinationPolicy::LoopbackRelay(addr),
        store.root_dir_arc(),
        store.checkpoint_due_flag(),
        &auth.authority_uuid,
    )
    .unwrap();
    let d = Arc::new(TargetDaemon {
        canonical: canon.clone(),
        config: cfg,
        runtime_cache: rt,
        custody: CustodyMode::SingleUid,
        controller_uid: euid(),
        recovered_orphans: 0,
        started_instant: Instant::now(),
        next_traffic_seq: AtomicU64::new(1),
        active_agent_connections: AtomicUsize::new(0),
        active_admin_connections: AtomicUsize::new(0),
        pending_lifecycle_events_count: AtomicUsize::new(0),
        pinned_binding_fp: OnceLock::new(),
        drain_signal_name: OnceLock::new(),
        drain_deadline: OnceLock::new(),
        shutdown_wake: WakePipe::new().unwrap(),
        notify_shutdown_lock: Mutex::new(()),
        stderr_emit_lock: Mutex::new(false),
        state: Mutex::new(DaemonInner {
            store,
            credential: None,
            binding_verified_this_boot: false,
            binding_epoch: 1,
            binding_probe: None,
            next_probe_ticket: 0,
            credential_rotations_since_start: 0,
            last_binding_verified_unix: None,
            clock_anchor_unix: now_u.max(auth.clock_high_water_unix),
            clock_anchor_mono_secs: 0,
            persisted_clock_discontinuity: None,
            traffic: TrafficGateState::from_persisted(
                auth.breaker,
                auth.server_not_before_unix,
                auth.restriction_reason,
                0,
                now_u,
                0,
            ),
            activity: RequestActivity::new(now_u),
            work_action_counts: WorkActionCounts::default(),
            work_action_counts_dirty: false,
            active_senders: HashMap::new(),
            active_reconciliations: HashSet::new(),
            failed_evidence_attempts: HashSet::new(),
            storage_fault: None,
            lifecycle_events_enabled: false,
            last_committed_lifecycle: LifecycleState::Unbound,
            pending_lifecycle_events: VecDeque::new(),
        }),
        attempt_condvar: Condvar::new(),
        sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
    });

    let r0 = d.handle_admin_request(euid(), AdminRequest::Resume);
    assert_eq!(r0.exit_code, 0, "r0={r0:?}");

    let d_bg = Arc::clone(&d);
    let h_call = std::thread::spawn(move || {
        d_bg.handle_agent_request(
            euid(),
            AgentRequest::Call {
                route: "pay".into(),
                work_key: Some("wk-delayed-old-echo".into()),
                params_json: r#"{"amount":50}"#.into(),
                wait_secs: 10,
            },
        )
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    fs::write(root.join("cred.tmp"), format!("{new_secret}\n")).unwrap();
    fs::set_permissions(root.join("cred.tmp"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(root.join("cred.tmp"), root.join("cred.secret")).unwrap();
    let r1 = d.handle_agent_request(
        euid(),
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(r1.exit_code, 0, "live rotation read failed: {r1:?}");
    let h_rot = d.handle_admin_request(euid(), AdminRequest::Health);
    assert_eq!(
        h_rot.data.as_ref().unwrap()["credential_rotations_since_start"],
        json!(1)
    );

    rel_tx
        .send(format!(r#"{{"id":"ok-1","leaked":"{old_secret}"}}"#))
        .unwrap();
    let resp = h_call.join().unwrap();
    assert_eq!(resp.exit_code, 4);
    let js = serde_json::to_string(&resp).unwrap();
    assert!(!js.contains(old_secret));
    assert!(!js.contains(new_secret));
    let db_bytes = fs::read(root.join("effects.sqlite3")).unwrap();
    assert!(
        !db_bytes
            .windows(old_secret.len())
            .any(|w| w == old_secret.as_bytes())
    );
    assert!(
        !db_bytes
            .windows(new_secret.len())
            .any(|w| w == new_secret.as_bytes())
    );

    drop(d);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn live_custody_drift_cursor_uid_binding_and_tombstone_inspect_next() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::thread;

    let my_uid = euid();
    let my_gid = crate::os::egid();
    let groups_out = Command::new("id").arg("-G").output().unwrap();
    assert!(groups_out.status.success());
    let other_gid = String::from_utf8_lossy(&groups_out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .find(|&g| g != my_gid)
        .expect("need supplementary group");
    let op_uid = my_uid.saturating_add(1).max(1);
    let agent_uid = my_uid.saturating_add(2).max(2);

    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-cust-cur-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
    crate::os::lchown_gid(&root, other_gid).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let st_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        while !st_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf);
                    let body = r#"{"id":"ok-1"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let cfg_str = format!(
        r#"[target]
origin = "https://api.example.test"
loopback_relay = "http://127.0.0.1:{port}"
operator_uid = {op_uid}

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"

[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_required = ["amount"]
body_allowed = ["amount"]
success_statuses = [200]
response = "json"
receipt_pointer = "/id"

[routes.pay.body_bounds]
amount = {{ min_int = 1, max_int = 10000 }}

[routes.pay.approval]
above = {{ field = "amount", value = 500 }}
ttl_secs = 600

[routes.pay.lookup]
path = "/lookup/{{attempt_ref}}"
correlation_header = "X-Attempt-Ref"
match_attempt_ref_pointer = "/attempt_ref"
execution_id_pointer = "/id"
receipt_pointer = "/id"
max_lookups = 2
"#
    );
    fs::write(root.join("target.toml"), &cfg_str).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();

    let policy_digest = TargetConfig::parse_str(&cfg_str)
        .unwrap()
        .policy_digest()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.example.test",
        "none",
        &policy_digest,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let d = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    assert!(d.custody.is_isolated_multi_account());
    assert_eq!(
        d.handle_admin_request(op_uid, AdminRequest::Resume)
            .exit_code,
        0
    );

    assert!(
        verify_approval_custody(
            &d.canonical.path,
            &d.config,
            Some(&root.join("target.toml").join("bad-anchor")),
        )
        .is_err()
    );
    assert!(
        !inspect_custody_mode(
            &d.canonical.path,
            Some(op_uid),
            Some("target.toml/bad-cred")
        )
        .credential_custody
    );

    let wk_tomb = "wk-abort-then-deny";
    {
        let mut inner = d.state.lock().unwrap();
        let route = d.config.routes.get("pay").unwrap();
        let bfp = inner
            .store
            .load_authority()
            .unwrap()
            .binding_fp
            .unwrap_or_else(|| "none".into());
        let resolved = route.resolve_request_typed(br#"{"amount":1000}"#).unwrap();
        let prep = route
            .prepare_from_resolved("pay", &bfp, &d.config.target.headers, resolved, None)
            .unwrap();
        let adm = inner
            .store
            .admit_ordinary_mutation(crate::storage::OrdinaryAdmissionRequest {
                work_key: wk_tomb,
                caller_uid: agent_uid,
                effective_now: now_unix_secs(),
                binding_fp: &bfp,
                policy_digest: &d.runtime_cache.policy_digest,
                allowance: d.allowance_limits(),
                sum_debit: 0,
                prepared: &prep,
                route,
                limits: &d.config.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &HashSet::new(),
            })
            .unwrap();
        let att_ref = match adm {
            crate::storage::AdmissionDecision::Admitted { permit, .. } => {
                permit.consume().attempt_ref
            }
            other => panic!("expected admitted: {other:?}"),
        };
        inner
            .store
            .record_evidence(
                &att_ref,
                crate::storage::EvidenceInput::LocalAbort,
                "transport",
                "local_runtime",
                None,
                Some("simulated pre-send abort"),
                "{}",
            )
            .unwrap();
        inner
            .store
            .record_evidence(
                &att_ref,
                crate::storage::EvidenceInput::Uncertain,
                "upstream_http",
                "upstream_uncertain",
                None,
                Some("filler"),
                "{}",
            )
            .unwrap();
    }

    let wk_o1 = "wk-o1-abort-deny";
    {
        let mut inner = d.state.lock().unwrap();
        let route = d.config.routes.get("pay").unwrap();
        let bfp = inner
            .store
            .load_authority()
            .unwrap()
            .binding_fp
            .unwrap_or_else(|| "none".into());
        let resolved = route.resolve_request_typed(br#"{"amount":1000}"#).unwrap();
        let prep = route
            .prepare_from_resolved("pay", &bfp, &d.config.target.headers, resolved, None)
            .unwrap();
        let adm = inner
            .store
            .admit_ordinary_mutation(crate::storage::OrdinaryAdmissionRequest {
                work_key: wk_o1,
                caller_uid: agent_uid,
                effective_now: now_unix_secs(),
                binding_fp: &bfp,
                policy_digest: &d.runtime_cache.policy_digest,
                allowance: d.allowance_limits(),
                sum_debit: 0,
                prepared: &prep,
                route,
                limits: &d.config.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &HashSet::new(),
            })
            .unwrap();
        let att_ref = match adm {
            crate::storage::AdmissionDecision::Admitted { permit, .. } => {
                permit.consume().attempt_ref
            }
            other => panic!("expected admitted: {other:?}"),
        };
        inner
            .store
            .record_evidence(
                &att_ref,
                crate::storage::EvidenceInput::LocalAbort,
                "transport",
                "local_runtime",
                None,
                Some("simulated pre-send abort"),
                "{}",
            )
            .unwrap();
        let _ = d.recompute_work_action_counts(&mut inner);
    }

    let enq = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some(wk_o1.into()),
            params_json: r#"{"amount":1000}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(enq.exit_code, 2, "expected approval_pending: {enq:?}");
    let apr_o1 = enq.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    let den = d.handle_admin_request(
        op_uid,
        AdminRequest::Deny {
            approval_ref: apr_o1,
            reason: "denied after abort".into(),
        },
    );
    assert_eq!(den.exit_code, 0, "deny failed: {den:?}");
    let insp_o1_agent = d.handle_agent_request(
        agent_uid,
        AgentRequest::InspectWork {
            work_key: wk_o1.into(),
        },
    );
    assert_eq!(insp_o1_agent.exit_code, 0);
    assert_eq!(insp_o1_agent.next, NextAction::Done);
    let insp_o1_admin = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectWork {
            work_key: wk_o1.into(),
            cursor: None,
        },
    );
    assert_eq!(insp_o1_admin.exit_code, 0);
    assert_eq!(insp_o1_admin.next, NextAction::Done);

    let wid_tomb = {
        let inner = d.state.lock().unwrap();
        inner.store.lookup_work_id_by_key(wk_tomb).unwrap().unwrap()
    };
    let cursor_for_ctrl =
        crate::cursor::encode_inspect_cursor(&crate::cursor::InspectCursorPayload {
            v: crate::cursor::CURSOR_VERSION,
            authority_uuid: d.runtime_cache.authority_uuid.clone(),
            viewer_uid: my_uid,
            work_key: wk_tomb.into(),
            work_id: wid_tomb,
            last_evidence_id: 1,
        })
        .unwrap();
    let cross_uid = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectWork {
            work_key: wk_tomb.into(),
            cursor: Some(cursor_for_ctrl.clone()),
        },
    );
    assert_eq!(cross_uid.exit_code, 1);
    assert_eq!(cross_uid.error_code(), Some("invalid_cursor"));
    let same_uid = d.handle_admin_request(
        my_uid,
        AdminRequest::InspectWork {
            work_key: wk_tomb.into(),
            cursor: Some(cursor_for_ctrl),
        },
    );
    assert_eq!(same_uid.exit_code, 0);

    let wk_wd = "wk-drift-withdraw";
    let enq_wd = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some(wk_wd.into()),
            params_json: r#"{"amount":1000}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(enq_wd.exit_code, 2);
    let apr_wd = enq_wd.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let mut inner = d.state.lock().unwrap();
        let bfp_gen = credential_generation(&inner.credential);
        let ep = inner.binding_epoch;
        let pre_wire = d.evaluate_pre_wire_mutation_restriction(
            &mut inner,
            now_unix_secs(),
            d.mono_ms(),
            false,
            ep,
            &bfp_gen,
            0,
        );
        assert_eq!(pre_wire.as_deref(), Some("pre_send_custody_violation"));
    }
    let drift_call = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some("wk-drift-ordinary".into()),
            params_json: r#"{"amount":100}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(drift_call.exit_code, 3);
    assert_eq!(drift_call.error_code(), Some("custody_violation"));
    let drift_wd = d.handle_agent_request(
        agent_uid,
        AgentRequest::Withdraw {
            work_key: wk_wd.into(),
            approval_ref: apr_wd,
        },
    );
    assert_eq!(drift_wd.exit_code, 3);
    assert_eq!(drift_wd.error_code(), Some("custody_violation"));
    let drift_lookup = d.handle_admin_request(
        op_uid,
        AdminRequest::ResolveLookup {
            attempt_ref: "att-any".into(),
        },
    );
    assert_eq!(drift_lookup.exit_code, 3);
    assert_eq!(drift_lookup.error_code(), Some("unauthorized"));
    fs::set_permissions(&root, fs::Permissions::from_mode(0o710)).unwrap();

    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!inspect_custody_mode(&d.canonical.path, Some(op_uid), None).credential_custody);
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();

    let bad_anchor = base.join("a-setgid");
    fs::create_dir_all(&bad_anchor).unwrap();
    fs::set_permissions(&bad_anchor, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(verify_approval_custody(&d.canonical.path, &d.config, Some(&bad_anchor)).is_err());

    let wk_neg = "wk-o1-unknown-plus-denied";
    {
        let mut inner = d.state.lock().unwrap();
        let route = d.config.routes.get("pay").unwrap();
        let bfp = inner
            .store
            .load_authority()
            .unwrap()
            .binding_fp
            .unwrap_or_else(|| "none".into());
        let resolved = route.resolve_request_typed(br#"{"amount":1000}"#).unwrap();
        let prep = route
            .prepare_from_resolved("pay", &bfp, &d.config.target.headers, resolved, None)
            .unwrap();
        let adm = inner
            .store
            .admit_ordinary_mutation(crate::storage::OrdinaryAdmissionRequest {
                work_key: wk_neg,
                caller_uid: agent_uid,
                effective_now: now_unix_secs(),
                binding_fp: &bfp,
                policy_digest: &d.runtime_cache.policy_digest,
                allowance: d.allowance_limits(),
                sum_debit: 0,
                prepared: &prep,
                route,
                limits: &d.config.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &HashSet::new(),
            })
            .unwrap();
        let att_ref = match adm {
            crate::storage::AdmissionDecision::Admitted { permit, .. } => {
                permit.consume().attempt_ref
            }
            other => panic!("expected admitted: {other:?}"),
        };
        inner
            .store
            .record_evidence(
                &att_ref,
                crate::storage::EvidenceInput::LocalAbort,
                "transport",
                "local_runtime",
                None,
                Some("pre-send abort"),
                "{}",
            )
            .unwrap();
        let _ = d.recompute_work_action_counts(&mut inner);
    }
    let enq_neg = d.handle_agent_request(
        agent_uid,
        AgentRequest::Call {
            route: "pay".into(),
            work_key: Some(wk_neg.into()),
            params_json: r#"{"amount":1000}"#.into(),
            wait_secs: 5,
        },
    );
    assert_eq!(enq_neg.exit_code, 2);
    let apr_neg = enq_neg.data.as_ref().unwrap()["approval_ref"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        d.handle_admin_request(
            op_uid,
            AdminRequest::Deny {
                approval_ref: apr_neg,
                reason: "denied".into(),
            },
        )
        .exit_code,
        0
    );
    {
        let mut inner = d.state.lock().unwrap();
        let db = Connection::open(root.join("effects.sqlite3")).unwrap();
        db.execute(
            "UPDATE attempts SET state = 'outcome_unknown' WHERE work_id = (SELECT work_id FROM works WHERE work_key = ?1)",
            rusqlite::params![wk_neg],
        )
        .unwrap();
        db.execute(
            "UPDATE works SET action_basis = 'unresolved' WHERE work_key = ?1",
            rusqlite::params![wk_neg],
        )
        .unwrap();
        let _ = d.recompute_work_action_counts(&mut inner);
    }
    let insp_neg = d.handle_admin_request(
        op_uid,
        AdminRequest::InspectWork {
            work_key: wk_neg.into(),
            cursor: None,
        },
    );
    assert_eq!(insp_neg.exit_code, 0);
    assert_eq!(insp_neg.next, NextAction::OperatorRequired);

    drop(d);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn storage_fault_read_fallback_and_reconcile_return_exit_4() {
    let my_uid = euid();
    let id = random_uuid_v4().unwrap();
    let base = PathBuf::from(format!("/tmp/spent-sf-fb-{}", &id[..8]));
    let root = base.join("r");
    let anchor = base.join("a");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&anchor).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_str = r#"[target]
origin = "https://api.example.test"

[routes.ping]
kind = "read"
safe_read = true
method = "GET"
path = "/ping"
success_statuses = [200]
response = "json"
"#;
    fs::write(root.join("target.toml"), cfg_str).unwrap();
    fs::set_permissions(root.join("target.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    let policy_digest = TargetConfig::parse_str(cfg_str)
        .unwrap()
        .policy_digest()
        .unwrap();
    let canon = canonicalize_root_and_check_sockets(&root).unwrap();
    let store = AuthorityStore::init(
        &canon.path,
        "https://api.example.test",
        "none",
        &policy_digest,
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let d = TargetDaemon::open(canon, Some(&anchor)).unwrap();
    {
        let mut inner = d.state.lock().unwrap();
        inner.storage_fault = Some("injected_storage_fault".into());
    }
    let sf_read_fast = d.handle_agent_request(
        my_uid,
        AgentRequest::Call {
            route: "ping".into(),
            work_key: None,
            params_json: "{}".into(),
            wait_secs: 5,
        },
    );
    assert_eq!(sf_read_fast.exit_code, 4);
    assert_eq!(sf_read_fast.error_code(), Some("storage_fault"));
    assert_eq!(sf_read_fast.next, NextAction::OperatorRequired);

    let compiled_ping = d.runtime_cache.routes.get("ping").unwrap();
    let sf_read_fb = d.execute_read_route_fallback(compiled_ping, "{}");
    assert_eq!(sf_read_fb.exit_code, 4);
    assert_eq!(sf_read_fb.error_code(), Some("storage_fault"));
    assert_eq!(sf_read_fb.next, NextAction::OperatorRequired);

    let sf_resume = d.handle_admin_request(my_uid, AdminRequest::Resume);
    assert_eq!(sf_resume.exit_code, 4);
    assert_eq!(sf_resume.error_code(), Some("storage_fault"));
    assert_eq!(sf_resume.next, NextAction::OperatorRequired);

    for req in [
        AdminRequest::ResolveExecuted {
            attempt_ref: "att-x".into(),
            reason: "r".into(),
            execution_id: None,
            confirm: true,
        },
        AdminRequest::ResolveNotExecuted {
            attempt_ref: "att-x".into(),
            reason: "r".into(),
            close: false,
            confirm: true,
        },
        AdminRequest::ResolveClose {
            attempt_ref: "att-x".into(),
            reason: "r".into(),
            confirm: true,
        },
        AdminRequest::ResolveLookup {
            attempt_ref: "att-x".into(),
        },
    ] {
        let resp = d.handle_admin_request(my_uid, req);
        assert_eq!(
            resp.exit_code, 4,
            "expected exit 4 on storage_fault: {resp:?}"
        );
        assert_eq!(resp.error_code(), Some("storage_fault"));
        assert_eq!(resp.next, NextAction::OperatorRequired);
    }

    drop(d);
    let _ = fs::remove_dir_all(&base);
}
