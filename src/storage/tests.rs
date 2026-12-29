#![forbid(unsafe_code)]

use super::*;
use crate::json_strict::sha256_hex_parts;
use crate::route::{BodyEncoding, FieldThreshold, RequestProjection, TargetConfig, TargetLimits};
use crate::storage::witness::read_witness;
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::PermissionsExt;

fn make_temp_pair(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!(
        "spent-storage-{tag}-{}-{}",
        std::process::id(),
        now_unix_secs()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let anchor = base.join("anchor");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&anchor).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();
    (base, root, anchor)
}

fn sample_config(max_work_keys: u64, max_unresolved: u32) -> TargetConfig {
    let toml = format!(
        "[target]\norigin = \"https://api.example.test\"\n\
         identity_path = \"/v1/account\"\nidentity_pointer = \"/id\"\noperator_uid = 2002\n\
         [target.auth]\nscheme = \"header\"\nheader = \"Authorization\"\nprefix = \"Bearer \"\ncredential_file = \"credential\"\n\
         [target.limits]\nmax_work_keys = {max_work_keys}\nmax_unresolved_attempts = {max_unresolved}\n\
         max_attempts_per_work = 4\nmax_revisions_per_work = 2\nmax_local_aborts_per_revision = 2\n\
         [allowance.admissions]\nlimit = 100\n\
         [allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = 10000\n\
         [routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/v1/pay\"\n\
         body_allowed = [\"amount\", \"currency\"]\nbody_required = [\"amount\", \"currency\"]\n\
         success_statuses = [200]\nresponse = \"json\"\n\
         [routes.pay.body_bounds]\namount = {{ min_int = 1, max_int = 5000 }}\ncurrency = {{ enum = [\"usd\"] }}\n\
         [routes.pay.approval]\nabove = {{ field = \"amount\", value = 100 }}\nttl_secs = 600\n"
    );
    TargetConfig::parse_str(&toml).unwrap()
}

fn make_frozen(work_id: &str, amount: i64) -> FrozenRequest {
    FrozenRequest {
        work_id: work_id.to_owned(),
        revision: 0,
        prior_attempt_ref: None,
        binding_fp: "binding-fp-1".into(),
        credential_fp: "cred-fp-1".into(),
        intent_digest: "intent-1".into(),
        sum_debit: amount,
        threshold: Some(FieldThreshold {
            field: "amount".into(),
            value: 100,
        }),
        canonical_params: format!("{{\"amount\":{amount},\"currency\":\"usd\"}}"),
        projection: RequestProjection {
            method: "POST".into(),
            origin: "https://api.example.test".into(),
            resolved_path: "/v1/pay".into(),
            headers: BTreeMap::new(),
            body_encoding: BodyEncoding::Json,
            wire_body: Some(format!("{{\"amount\":{amount},\"currency\":\"usd\"}}")),
            idempotency_key: None,
        },
    }
}

#[test]
fn schema_sql_sha256_change_guard_is_pinned() {
    let digest = sha256_hex_parts(&[SCHEMA_SQL.as_bytes()]);
    assert_eq!(
        digest,
        "6f2362c0e6a68ef9e688873d2e781de3c9daa4046e041de442830d5fcc0232c6"
    );
    assert_eq!(EFFECTS_VERSION, 3);
    assert!(!SCHEMA_SQL.contains("--"));
    assert!(!SCHEMA_SQL.contains("IF NOT EXISTS"));
    assert!(!SCHEMA_SQL.contains("AUTOINCREMENT"));
}

#[test]
fn unified_2a_seal_chain_tombstones_closeouts_and_tamper_rejection() {
    let (base, root, anchor) = make_temp_pair("seals");
    let cfg = sample_config(20, 10);
    let route = cfg.routes.get("pay").unwrap();
    let policy_digest = cfg.policy_digest().unwrap();
    let cred_fp = sha256_hex_parts(&[b"cred-fp-1"]);
    let bfp = sha256_hex_parts(&[b"binding-fp-1"]);
    let pd1 = sha256_hex_parts(&[b"pd-1"]);
    let pd2 = sha256_hex_parts(&[b"pd-2"]);
    let agent_uid = 2001u32;
    let op_uid = 2002u32;
    let allowance = AllowanceLimits {
        admissions: Some(100),
        sum: Some(10000),
    };
    let empty_set: HashSet<String> = HashSet::new();

    let mut store = AuthorityStore::init(
        &root,
        &cfg.target.origin,
        &cred_fp,
        &policy_digest,
        cfg.sum_domain_spec(),
        Some(&anchor),
    )
    .unwrap();
    store
        .update_binding("acct-1", &cred_fp, &bfp, false)
        .unwrap();
    store.set_lifecycle(LifecycleState::Running, None).unwrap();
    let now = store.load_authority().unwrap().clock_high_water_unix + 10;

    let route_snap = serde_json::to_string(route).unwrap();
    let frozen = make_frozen(&route_snap, 200);

    let created_w = store
        .create_or_reuse_pending_approval(PendingApprovalRequest {
            work_key: "wk-withdraw",
            route: "pay",
            caller_uid: agent_uid,
            params_digest: &pd1,
            policy_digest: &policy_digest,
            binding_fp: &bfp,
            credential_fp: &cred_fp,
            frozen: &frozen,
            allowance,
            effective_now: now,
            ttl_secs: 600,
            limits: &cfg.target.limits,
            failed_evidence_attempts: &empty_set,
            reconciling_works: &empty_set,
        })
        .unwrap();
    let w_ref = match created_w {
        ApprovalCreateOutcome::Created { approval_ref, .. } => approval_ref,
        other => panic!("expected Created, got {other:?}"),
    };
    let w_out = store
        .withdraw_approval("wk-withdraw", &w_ref, agent_uid, now + 1)
        .unwrap();
    match w_out {
        ApprovalWithdrawOutcome::Withdrawn { seal_seq, .. } => assert_eq!(seal_seq, 1),
        other => panic!("expected Withdrawn, got {other:?}"),
    }
    assert_eq!(store.load_authority().unwrap().seal_seq, 1);

    let created_d = store
        .create_or_reuse_pending_approval(PendingApprovalRequest {
            work_key: "wk-deny",
            route: "pay",
            caller_uid: agent_uid,
            params_digest: &pd2,
            policy_digest: &policy_digest,
            binding_fp: &bfp,
            credential_fp: &cred_fp,
            frozen: &frozen,
            allowance,
            effective_now: now + 2,
            ttl_secs: 600,
            limits: &cfg.target.limits,
            failed_evidence_attempts: &empty_set,
            reconciling_works: &empty_set,
        })
        .unwrap();
    let d_ref = match created_d {
        ApprovalCreateOutcome::Created { approval_ref, .. } => approval_ref,
        other => panic!("expected Created, got {other:?}"),
    };
    let d_out = store
        .deny_approval(&d_ref, Some(op_uid), op_uid, "denied", now + 3)
        .unwrap();
    match d_out {
        ApprovalDenyOutcome::Denied { seal_seq, .. } => assert_eq!(seal_seq, 2),
        other => panic!("expected Denied, got {other:?}"),
    }
    assert_eq!(store.load_authority().unwrap().seal_seq, 2);

    let resolved = route
        .resolve_request_typed(br#"{"amount":50,"currency":"usd"}"#)
        .unwrap();
    let prep = route
        .prepare_from_resolved("pay", &bfp, &cfg.target.headers, resolved, None)
        .unwrap();
    let adm = store
        .admit_ordinary_mutation(OrdinaryAdmissionRequest {
            work_key: "wk-close",
            caller_uid: agent_uid,
            effective_now: now + 4,
            binding_fp: &bfp,
            policy_digest: &policy_digest,
            allowance,
            sum_debit: 50,
            prepared: &prep,
            route,
            limits: &cfg.target.limits,
            traffic_deferral: None,
            active_senders_at_limit: false,
            reconciling_works: &empty_set,
        })
        .unwrap();
    let att_ref = match adm {
        AdmissionDecision::Admitted { permit, .. } => permit.attempt().attempt_ref.clone(),
        other => panic!("expected Admitted, got {other:?}"),
    };
    store
        .record_evidence(
            &att_ref,
            EvidenceInput::Uncertain,
            "transport",
            "upstream_uncertain",
            None,
            Some("timeout"),
            "{}",
        )
        .unwrap();

    let refused_active = store
        .close_work_by_attempt(
            &att_ref,
            true,
            Some("ne-1"),
            op_uid,
            "closing while sender active",
            now + 5,
            &cfg.target.limits,
            true,
            false,
            &empty_set,
        )
        .unwrap();
    assert!(matches!(refused_active, CloseWorkOutcome::Refused(_)));
    assert_eq!(
        store.load_attempt_by_ref(&att_ref).unwrap().unwrap().state,
        "outcome_unknown"
    );

    let closed = store
        .close_work_by_attempt(
            &att_ref,
            true,
            Some("ne-1"),
            op_uid,
            "operator confirmed not executed and closed",
            now + 6,
            &cfg.target.limits,
            false,
            false,
            &empty_set,
        )
        .unwrap();
    match closed {
        CloseWorkOutcome::Closed { seal_seq, .. } => assert_eq!(seal_seq, 3),
        other => panic!("expected Closed, got {other:?}"),
    }
    assert_eq!(
        store
            .inspect_work_disposition("wk-close", &cfg.target.limits)
            .unwrap()
            .as_deref(),
        Some("not_executed_closed")
    );
    let counts_closed = store
        .compute_work_action_counts(&cfg.target.limits, &empty_set)
        .unwrap();
    assert_eq!(counts_closed.unresolved_works, 0);
    assert_eq!(counts_closed.replacement_required, 0);

    store
        .record_evidence(
            &att_ref,
            EvidenceInput::ExecutionConfirmedOperator {
                execution_id: Some("exec-late"),
            },
            "operator_resolve_executed",
            "operator_attestation",
            Some(op_uid),
            Some("late contradiction"),
            "{}",
        )
        .unwrap();
    assert_eq!(
        store
            .inspect_work_disposition("wk-close", &cfg.target.limits)
            .unwrap()
            .as_deref(),
        Some("disputed")
    );
    let counts_disputed = store
        .compute_work_action_counts(&cfg.target.limits, &empty_set)
        .unwrap();
    assert_eq!(counts_disputed.unresolved_works, 1);

    drop(store);
    let (reopened, _) = AuthorityStore::open_existing(&root, Some(&anchor)).unwrap();
    assert_eq!(reopened.load_authority().unwrap().seal_seq, 3);
    let snap = reopened.verify_continuity_for_health(|_| now + 10).unwrap();
    assert_eq!(snap.committed_disjoint_tombstones, 2);
    drop(reopened);

    let raw_conn = Connection::open(root.join("effects.sqlite3")).unwrap();
    raw_conn
        .execute(
            "UPDATE work_tombstones SET reason = 'tampered' WHERE work_key = 'wk-deny'",
            [],
        )
        .unwrap();
    drop(raw_conn);

    let Err(err) = AuthorityStore::open_existing(&root, Some(&anchor)) else {
        panic!("expected open_existing to reject tampered seal chain");
    };
    assert!(
        err.contains("seal chain commitment mismatch"),
        "unexpected error on seal tamper: {err}"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn occupied_keys_reservations_pessimistic_risk_and_cplus_limit_derivation() {
    let (base, root, anchor) = make_temp_pair("capacity");
    let cfg = sample_config(2, 1);
    let route = cfg.routes.get("pay").unwrap();
    let policy_digest = cfg.policy_digest().unwrap();
    let cred_fp = sha256_hex_parts(&[b"cred-fp-1"]);
    let bfp = sha256_hex_parts(&[b"binding-fp-1"]);
    let pd_res = sha256_hex_parts(&[b"pd-res"]);
    let agent_uid = 2001u32;
    let allowance = AllowanceLimits {
        admissions: Some(100),
        sum: Some(10000),
    };
    let empty_set: HashSet<String> = HashSet::new();

    let mut store = AuthorityStore::init(
        &root,
        &cfg.target.origin,
        &cred_fp,
        &policy_digest,
        cfg.sum_domain_spec(),
        Some(&anchor),
    )
    .unwrap();
    store
        .update_binding("acct-1", &cred_fp, &bfp, false)
        .unwrap();
    store.set_lifecycle(LifecycleState::Running, None).unwrap();
    let now = store.load_authority().unwrap().clock_high_water_unix + 10;

    let route_snap = serde_json::to_string(route).unwrap();
    let frozen = make_frozen(&route_snap, 200);
    for k in ["wk-res-1", "wk-res-2"] {
        let out = store
            .create_or_reuse_pending_approval(PendingApprovalRequest {
                work_key: k,
                route: "pay",
                caller_uid: agent_uid,
                params_digest: &pd_res,
                policy_digest: &policy_digest,
                binding_fp: &bfp,
                credential_fp: &cred_fp,
                frozen: &frozen,
                allowance,
                effective_now: now,
                ttl_secs: 60,
                limits: &cfg.target.limits,
                failed_evidence_attempts: &empty_set,
                reconciling_works: &empty_set,
            })
            .unwrap();
        assert!(matches!(out, ApprovalCreateOutcome::Created { .. }));
    }

    let resolved = route
        .resolve_request_typed(br#"{"amount":50,"currency":"usd"}"#)
        .unwrap();
    let prep = route
        .prepare_from_resolved("pay", &bfp, &cfg.target.headers, resolved, None)
        .unwrap();

    let blocked_by_res = store
        .admit_ordinary_mutation(OrdinaryAdmissionRequest {
            work_key: "wk-third",
            caller_uid: agent_uid,
            effective_now: now + 1,
            binding_fp: &bfp,
            policy_digest: &policy_digest,
            allowance,
            sum_debit: 50,
            prepared: &prep,
            route,
            limits: &cfg.target.limits,
            traffic_deferral: None,
            active_senders_at_limit: false,
            reconciling_works: &empty_set,
        })
        .unwrap();
    assert!(matches!(
        blocked_by_res,
        AdmissionDecision::TargetGated { ref status, .. } if status == "max_work_keys_reached"
    ));

    let admitted_after_ttl = store
        .admit_ordinary_mutation(OrdinaryAdmissionRequest {
            work_key: "wk-third",
            caller_uid: agent_uid,
            effective_now: now + 61,
            binding_fp: &bfp,
            policy_digest: &policy_digest,
            allowance,
            sum_debit: 50,
            prepared: &prep,
            route,
            limits: &cfg.target.limits,
            traffic_deferral: None,
            active_senders_at_limit: false,
            reconciling_works: &empty_set,
        })
        .unwrap();
    let att_ref = match admitted_after_ttl {
        AdmissionDecision::Admitted { permit, .. } => permit.attempt().attempt_ref.clone(),
        other => panic!("expected Admitted after TTL expiry, got {other:?}"),
    };

    let blocked_by_pessimistic_risk = store
        .admit_ordinary_mutation(OrdinaryAdmissionRequest {
            work_key: "wk-fourth",
            caller_uid: agent_uid,
            effective_now: now + 62,
            binding_fp: &bfp,
            policy_digest: &policy_digest,
            allowance,
            sum_debit: 50,
            prepared: &prep,
            route,
            limits: &cfg.target.limits,
            traffic_deferral: None,
            active_senders_at_limit: false,
            reconciling_works: &empty_set,
        })
        .unwrap();
    assert!(matches!(
        blocked_by_pessimistic_risk,
        AdmissionDecision::TargetGated { ref status, .. } if status == "max_unresolved_attempts_reached"
    ));

    store
        .record_evidence(
            &att_ref,
            EvidenceInput::LocalAbort,
            "local",
            "local_abort",
            None,
            Some("pre-wire"),
            "{}",
        )
        .unwrap();

    let tight_limits = TargetLimits {
        max_local_aborts_per_revision: 1,
        ..cfg.target.limits.clone()
    };
    let loose_limits = TargetLimits {
        max_local_aborts_per_revision: 5,
        ..cfg.target.limits.clone()
    };
    let tight_counts = store
        .compute_work_action_counts(&tight_limits, &empty_set)
        .unwrap();
    assert_eq!(tight_counts.blocked_works, 1);
    assert_eq!(tight_counts.retryable_works, 0);

    let loose_counts = store
        .compute_work_action_counts(&loose_limits, &empty_set)
        .unwrap();
    assert_eq!(loose_counts.blocked_works, 0);
    assert_eq!(loose_counts.retryable_works, 1);

    let witness = read_witness(&store.anchor_dir, &store.witness_filename)
        .unwrap()
        .unwrap();
    assert_eq!(
        witness.authority_uuid,
        store.load_authority().unwrap().authority_uuid
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn storage_invariants_and_schema_regressions() {
    let (base, root, anchor) = make_temp_pair("w1gate");
    let cfg = sample_config(1, 5);
    let route = cfg.routes.get("pay").unwrap();
    let policy_digest = cfg.policy_digest().unwrap();
    let cred_fp = sha256_hex_parts(&[b"cred-fp-1"]);
    let bfp = sha256_hex_parts(&[b"binding-fp-1"]);
    let pd1 = sha256_hex_parts(&[b"pd-gate-1"]);
    let agent_uid = 2001u32;
    let op_uid = 2002u32;
    let allowance = AllowanceLimits {
        admissions: Some(100),
        sum: Some(10000),
    };
    let empty_set: HashSet<String> = HashSet::new();

    let mut store = AuthorityStore::init(
        &root,
        &cfg.target.origin,
        &cred_fp,
        &policy_digest,
        cfg.sum_domain_spec(),
        Some(&anchor),
    )
    .unwrap();
    store
        .update_binding("acct-1", &cred_fp, &bfp, false)
        .unwrap();
    store.set_lifecycle(LifecycleState::Running, None).unwrap();
    let now = store.load_authority().unwrap().clock_high_water_unix + 10;

    let frozen_a = make_frozen("wrk-a", 200);
    let created_a = store
        .create_or_reuse_pending_approval(PendingApprovalRequest {
            work_key: "wk-a",
            route: "pay",
            caller_uid: agent_uid,
            params_digest: &pd1,
            policy_digest: &policy_digest,
            binding_fp: &bfp,
            credential_fp: &cred_fp,
            frozen: &frozen_a,
            allowance,
            effective_now: now,
            ttl_secs: 10,
            limits: &cfg.target.limits,
            failed_evidence_attempts: &empty_set,
            reconciling_works: &empty_set,
        })
        .unwrap();
    let ref_a = match created_a {
        ApprovalCreateOutcome::Created { approval_ref, .. } => approval_ref,
        other => panic!("expected Created, got {other:?}"),
    };

    let resolved = route
        .resolve_request_typed(br#"{"amount":50,"currency":"usd"}"#)
        .unwrap();
    let prep = route
        .prepare_from_resolved("pay", &bfp, &cfg.target.headers, resolved, None)
        .unwrap();
    let adm_b = store
        .admit_ordinary_mutation(OrdinaryAdmissionRequest {
            work_key: "wk-b",
            caller_uid: agent_uid,
            effective_now: now + 10,
            binding_fp: &bfp,
            policy_digest: &policy_digest,
            allowance,
            sum_debit: 50,
            prepared: &prep,
            route,
            limits: &cfg.target.limits,
            traffic_deferral: None,
            active_senders_at_limit: false,
            reconciling_works: &empty_set,
        })
        .unwrap();
    let (att_b, work_id_b) = match adm_b {
        AdmissionDecision::Admitted { permit, work_id } => {
            (permit.attempt().attempt_ref.clone(), work_id)
        }
        other => panic!("expected Admitted for wk-b at TTL boundary, got {other:?}"),
    };

    let stale_deny = store
        .deny_approval(&ref_a, Some(op_uid), op_uid, "stale-time deny", now + 9)
        .unwrap();
    assert!(
        matches!(stale_deny, ApprovalDenyOutcome::Expired { .. }),
        "H1: stale effective_now must respect durable clock_high_water_unix: {stale_deny:?}"
    );

    let unauth_lookup = store.record_evidence(
        &att_b,
        EvidenceInput::ExecutionConfirmedLookup {
            execution_id: "exec-1",
            receipt_fp: None,
            receipt_json: None,
        },
        "lookup",
        "upstream_lookup",
        None,
        None,
        "{}",
    );
    assert!(
        unauth_lookup.is_err(),
        "H4: unauthorized lookup must be rejected"
    );
    assert_eq!(
        store.load_attempt_by_ref(&att_b).unwrap().unwrap().state,
        "admitted"
    );

    store
        .record_evidence(
            &att_b,
            EvidenceInput::LocalAbort,
            "local",
            "local_runtime",
            None,
            Some("pre-wire"),
            "{}",
        )
        .unwrap();
    let counts_before_deny = store
        .compute_work_action_counts(&cfg.target.limits, &empty_set)
        .unwrap();
    assert_eq!(counts_before_deny.retryable_works, 1);

    let mut frozen_b_retry = make_frozen(&work_id_b, 200);
    frozen_b_retry.intent_digest = prep.intent_digest.clone();
    frozen_b_retry.prior_attempt_ref = Some(att_b.clone());
    let created_b_retry = store
        .create_or_reuse_pending_approval(PendingApprovalRequest {
            work_key: "wk-b",
            route: "pay",
            caller_uid: agent_uid,
            params_digest: &prep.params_digest,
            policy_digest: &policy_digest,
            binding_fp: &bfp,
            credential_fp: &cred_fp,
            frozen: &frozen_b_retry,
            allowance,
            effective_now: now + 11,
            ttl_secs: 60,
            limits: &cfg.target.limits,
            failed_evidence_attempts: &empty_set,
            reconciling_works: &empty_set,
        })
        .unwrap();
    let ref_b_retry = match created_b_retry {
        ApprovalCreateOutcome::Created { approval_ref, .. } => approval_ref,
        other => panic!("expected retry approval Created, got {other:?}"),
    };
    let passive_exp_view = store
        .inspect_approval_admin(
            &ref_b_retry,
            now + 71,
            Some("usd"),
            &cfg.target.limits,
            &empty_set,
        )
        .unwrap()
        .unwrap();
    assert_eq!(passive_exp_view["state"], serde_json::json!("expired"));
    assert!(
        passive_exp_view.get("request").is_none(),
        "L2: passively expired approval must not expose frozen request"
    );

    let deny_b = store
        .deny_approval(
            &ref_b_retry,
            Some(op_uid),
            op_uid,
            "denied-after-abort",
            now + 12,
        )
        .unwrap();
    assert!(matches!(deny_b, ApprovalDenyOutcome::Denied { .. }));
    let counts_after_deny = store
        .compute_work_action_counts(&cfg.target.limits, &empty_set)
        .unwrap();
    assert_eq!(
        counts_after_deny.retryable_works, 0,
        "M4: denied work after aborted_local must not remain actionable"
    );
    let agent_view = store
        .inspect_work_agent("wk-b", agent_uid, false, &cfg.target.limits, &empty_set)
        .unwrap()
        .unwrap();
    assert_eq!(agent_view.next, crate::ipc::NextAction::Done);

    let mut reconciling_set = HashSet::new();
    reconciling_set.insert(work_id_b.clone());
    let blocked_replace = store.admit_operator_replacement(ReplacementAdmissionRequest {
        prior_attempt_ref: &att_b,
        operator_uid: op_uid,
        configured_operator_uid: Some(op_uid),
        confirmed: true,
        binding_fp: &bfp,
        policy_digest: &policy_digest,
        allowance,
        sum_debit: 50,
        approved_by_uid: Some(op_uid),
        prepared: &prep,
        route,
        limits: &cfg.target.limits,
        traffic_deferral: None,
        active_senders_at_limit: false,
        reconciling_works: &reconciling_set,
    });
    assert!(
        matches!(blocked_replace, Err(ReplacementError::Refused(ref m)) if m.contains("reconciliation_in_progress")),
        "H2: replacement must serialize against active reconciliation: {blocked_replace:?}"
    );

    drop(store);
    let (reopened, _) = AuthorityStore::open_existing(&root, Some(&anchor)).unwrap();
    drop(reopened);

    let raw_conn = Connection::open(root.join("effects.sqlite3")).unwrap();
    raw_conn
        .execute(
            "INSERT INTO works (
                work_id, work_key, route, binding_fp, intent_digest, params_digest,
                current_revision, caller_uid, close_seal_seq, closed_at_unix, closed_by_uid,
                close_reason, close_attempt_ref, action_basis, attempt_count, local_abort_count,
                created_at_unix, updated_at_unix
             ) VALUES ('wrk-empty', 'wk-empty', 'pay', ?1, ?2, ?3, 1, 2001, NULL, NULL, NULL, NULL, NULL, 'after_local_abort', 0, 0, ?4, ?4)",
            params![bfp, pd1, pd1, now],
        )
        .unwrap();
    drop(raw_conn);
    let Err(empty_err) = AuthorityStore::open_existing(&root, Some(&anchor)) else {
        panic!("M1: open_existing must reject empty work history");
    };
    assert!(
        empty_err.contains("has zero attempts"),
        "unexpected M1 error: {empty_err}"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn symlink_sqlite_sidecar_fails_closed_on_open() {
    let (base, root, anchor) = make_temp_pair("symlink-sidecar");
    let store = AuthorityStore::init(
        &root,
        "https://api.example.test",
        "none",
        &"a".repeat(64),
        None,
        Some(&anchor),
    )
    .unwrap();
    drop(store);

    let decoy = base.join("decoy");
    std::fs::write(&decoy, b"decoy").unwrap();
    let wal_path = root.join("effects.sqlite3-wal");
    let _ = std::fs::remove_file(&wal_path);
    std::os::unix::fs::symlink(&decoy, &wal_path).unwrap();

    let err = match AuthorityStore::open_existing(&root, Some(&anchor)) {
        Ok(_) => panic!("open_existing must reject symlinked sqlite sidecar"),
        Err(e) => e,
    };
    assert!(
        err.contains("effects.sqlite3-wal") || err.contains("regular file"),
        "unexpected symlink sidecar error: {err}"
    );

    let _ = std::fs::remove_file(&wal_path);
    {
        let raw = Connection::open(root.join("effects.sqlite3")).unwrap();
        raw.execute_batch("PRAGMA user_version = 2;").unwrap();
    }
    let _ = std::fs::remove_file(&wal_path);
    std::fs::write(&wal_path, b"compat-wal").unwrap();
    std::fs::set_permissions(&wal_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let mismatch = AuthorityStore::open_existing(&root, Some(&anchor));
    assert!(mismatch.is_err());
    let mode_after = std::fs::symlink_metadata(&wal_path).unwrap().mode() & 0o7777;
    assert_eq!(mode_after, 0o400);

    let _ = std::fs::remove_dir_all(&base);
}
