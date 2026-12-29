use serde_json::Value;
use std::collections::BTreeSet;

const CONTRACT_V1_RAW: &str = include_str!("fixtures/contract_v1.json");
const SELECTORS_RAW: &str = include_str!("fixtures/strict_json_and_selectors.json");
const LIFECYCLE_RAW: &str = include_str!("fixtures/lifecycle_and_phase2.json");

fn load_fixture(name: &str, raw: &str) -> Value {
    spent::json_strict::decode_strict_object(raw.as_bytes(), None)
        .unwrap_or_else(|e| panic!("fixture {name} failed strict JSON decode: {e}"))
}

#[test]
fn golden_fixtures_are_strict_json_and_brand_neutral() {
    let fixtures = [
        ("contract_v1.json", CONTRACT_V1_RAW),
        ("strict_json_and_selectors.json", SELECTORS_RAW),
        ("lifecycle_and_phase2.json", LIFECYCLE_RAW),
    ];
    let forbidden_terms = [
        "stripe",
        "github",
        "shopify",
        "adyen",
        "square",
        "pagerduty",
        "jira",
        "twilio",
        "slack",
        "paypal",
    ];
    for (name, raw) in fixtures {
        let _ = load_fixture(name, raw);
        let lower = raw.to_ascii_lowercase();
        for term in forbidden_terms {
            assert!(
                !lower.contains(term),
                "fixture {name} leaked vendor term '{term}'"
            );
        }
    }
}

#[test]
fn contract_v1_table_and_vocabularies_are_complete() {
    let v = load_fixture("contract_v1.json", CONTRACT_V1_RAW);
    assert_eq!(v["contract_version"].as_u64(), Some(1));

    let outcomes = v["machine_outcomes_44"].as_array().expect("outcomes array");
    assert_eq!(
        outcomes.len(),
        44,
        "must freeze exactly 44 machine outcomes"
    );

    let valid_next: BTreeSet<&str> = v["vocabularies"]["next_actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(valid_next.len(), 5);

    for (idx, row) in outcomes.iter().enumerate() {
        assert_eq!(row["id"].as_u64(), Some((idx + 1) as u64));
        let exit_code = row["exit_code"].as_u64().unwrap();
        assert!(
            exit_code <= 4,
            "exit code out of 0..=4 range at row {}",
            idx + 1
        );
        for n in row["next"].as_array().unwrap() {
            let ns = n.as_str().unwrap();
            assert!(valid_next.contains(ns), "unknown .next '{ns}'");
        }
    }

    assert_eq!(
        v["vocabularies"]["attempt_states"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        v["vocabularies"]["work_dispositions"]
            .as_array()
            .unwrap()
            .len(),
        11
    );
    assert_eq!(
        v["vocabularies"]["approval_states"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
    assert_eq!(
        v["vocabularies"]["stored_approval_states"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        v["vocabularies"]["tombstone_states"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        v["vocabularies"]["execution_sources"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        v["vocabularies"]["action_basis_states"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        v["vocabularies"]["health_action_buckets"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
    assert_eq!(
        v["vocabularies"]["authority_blockers"]
            .as_array()
            .unwrap()
            .len(),
        14
    );
}

#[test]
fn selector_and_lifecycle_fixtures_preserve_raw_inputs_and_coverage() {
    let sel = load_fixture("strict_json_and_selectors.json", SELECTORS_RAW);
    assert_eq!(sel["origin"].as_str(), Some("https://api.example.test"));
    let strict_cases = sel["strict_json_cases"].as_array().unwrap();
    assert!(strict_cases.len() >= 14);
    for case in strict_cases {
        assert!(
            case["raw_input"].is_string(),
            "strict_json case '{}' must keep raw_input as string",
            case["label"]
        );
    }

    let refusal_cases = sel["refusal_402_cases"]["responses"].as_array().unwrap();
    assert!(refusal_cases.len() >= 8);
    for case in refusal_cases {
        assert!(case["raw_body"].is_string());
    }

    let life = load_fixture("lifecycle_and_phase2.json", LIFECYCLE_RAW);
    assert_eq!(life["origin"].as_str(), Some("https://api.example.test"));
    let matrix = life["disposition_and_action_basis_matrix"]
        .as_array()
        .unwrap();
    let covered_dispositions: BTreeSet<&str> = matrix
        .iter()
        .map(|row| row["expected_disposition"].as_str().unwrap())
        .collect();
    assert_eq!(
        covered_dispositions.len(),
        11,
        "disposition_and_action_basis_matrix must cover all 11 work dispositions"
    );
    assert_eq!(
        life["eight_projection_refinement_stages"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert!(life["phase2_regression_vectors"].as_array().unwrap().len() >= 9);
}

#[test]
fn strict_json_and_selector_vectors_match_implementation() {
    use spent::json_strict::{StrictJsonError, canonical_json, decode_strict, strict_i64};
    use spent::policy_core::is_allowed_refusal_http_status;
    use spent::selector::{
        CompiledObjectTree, CompiledPointer, CompiledRefusalContract,
        check_structured_param_collisions, is_credential_shaped_header_name,
        parse_structured_param_name, validate_path_placeholder_name,
    };

    let sel = load_fixture("strict_json_and_selectors.json", SELECTORS_RAW);

    for case in sel["strict_json_cases"].as_array().unwrap() {
        let label = case["label"].as_str().unwrap();
        let raw = case["raw_input"].as_str().unwrap();
        let expect_ok = case["expect_ok"].as_bool().unwrap();
        let res = decode_strict(raw.as_bytes(), None);
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "strict_json case '{label}': {res:?}"
        );
        if let Some(expected_canon) = case.get("canonical").and_then(Value::as_str) {
            assert_eq!(
                canonical_json(&res.unwrap()),
                expected_canon,
                "canonical '{label}'"
            );
        } else if !expect_ok {
            let err = res.unwrap_err();
            match case["error_kind"].as_str().unwrap() {
                "depth_exceeded" => assert!(
                    matches!(err, StrictJsonError::DepthExceeded),
                    "{label}: {err}"
                ),
                "duplicate_key" => assert!(
                    matches!(err, StrictJsonError::DuplicateKey),
                    "{label}: {err}"
                ),
                "trailing_bytes" => assert!(
                    matches!(err, StrictJsonError::TrailingBytes),
                    "{label}: {err}"
                ),
                "integer_out_of_range" => assert!(
                    matches!(err, StrictJsonError::IntegerOutOfRange),
                    "{label}: {err}"
                ),
                other => panic!("unexpected error_kind {other}"),
            }
        }
    }

    for case in sel["strict_i64_cases"].as_array().unwrap() {
        let raw = case["raw_input"].as_str().unwrap();
        let expected = case["expected"].as_i64();
        let parsed = decode_strict(raw.as_bytes(), None);
        let actual = parsed.ok().and_then(|v| strict_i64(&v));
        assert_eq!(actual, expected, "strict_i64 raw={raw}");
    }

    for case in sel["pointer_compile_cases"].as_array().unwrap() {
        let ptr = case["pointer"].as_str().unwrap();
        let expect_ok = case["expect_ok"].as_bool().unwrap();
        let res = CompiledPointer::compile(ptr);
        assert_eq!(res.is_ok(), expect_ok, "pointer '{ptr}': {res:?}");
        if expect_ok {
            let expected_tokens: Vec<&str> = case["tokens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap())
                .collect();
            let compiled = res.unwrap();
            let actual_tokens: Vec<&str> = compiled.tokens().iter().map(String::as_str).collect();
            assert_eq!(actual_tokens, expected_tokens, "pointer tokens '{ptr}'");
        }
    }

    for case in sel["closed_nested_object_cases"].as_array().unwrap() {
        let label = case["label"].as_str().unwrap();
        let expect_ok = case["expect_ok"].as_bool().unwrap();
        let allowed: BTreeSet<String> = case["body_allowed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        let sum_field = case.get("sum_field").and_then(Value::as_str);
        let bounds_map = case["body_bounds"].as_object().unwrap();
        let selector_entries: Vec<(&str, bool, bool)> = bounds_map
            .keys()
            .map(|k| (k.as_str(), sum_field == Some(k.as_str()), true))
            .collect();
        let is_form = case.get("body_encoding").and_then(Value::as_str) == Some("form_urlencoded");
        let static_roots: BTreeSet<String> = case
            .get("static_body")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let compiled_tree =
            CompiledObjectTree::compile(selector_entries, &allowed, &static_roots, is_form);
        if case.get("config_check_only").and_then(Value::as_bool) == Some(true) {
            assert_eq!(
                compiled_tree.is_ok(),
                expect_ok,
                "config case '{label}': {compiled_tree:?}"
            );
            continue;
        }
        let tree = compiled_tree.unwrap();
        let raw = case["raw_input"].as_str().unwrap();
        let parsed = decode_strict(raw.as_bytes(), None).unwrap();
        let obj = parsed.as_object().unwrap();
        let shape_ok = tree.validate_and_extract(obj).is_ok();
        let sum_ok = match sum_field {
            Some(sf) => {
                let ptr = CompiledPointer::compile_request_selector(sf).unwrap();
                ptr.select_object_only(&parsed)
                    .and_then(strict_i64)
                    .is_some()
            }
            None => true,
        };
        assert_eq!(
            shape_ok && sum_ok,
            expect_ok,
            "nested object case '{label}'"
        );
    }

    let sp = &sel["structured_param_cases"];
    for case in sp["query_and_form_names"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let expect_ok = case["expect_ok"].as_bool().unwrap();
        assert_eq!(
            parse_structured_param_name(name).is_ok(),
            expect_ok,
            "structured param '{name}'"
        );
    }
    for case in sp["path_placeholders"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let expect_ok = case["expect_ok"].as_bool().unwrap();
        assert_eq!(
            validate_path_placeholder_name(name).is_ok(),
            expect_ok,
            "path placeholder '{name}'"
        );
    }
    for case in sp["collision_rejections"].as_array().unwrap() {
        if let Some(arr) = case.get("params").and_then(Value::as_array) {
            let names: Vec<_> = arr
                .iter()
                .map(|v| parse_structured_param_name(v.as_str().unwrap()).unwrap())
                .collect();
            assert!(
                check_structured_param_collisions(&names, None).is_err(),
                "expected collision for {names:?}"
            );
        } else {
            let qa = case["query_auth"].as_str().unwrap();
            let param = parse_structured_param_name(case["param"].as_str().unwrap()).unwrap();
            assert!(
                check_structured_param_collisions(&[param], Some(qa)).is_err(),
                "expected query_auth collision for {qa}"
            );
        }
    }

    let refusal = &sel["refusal_402_cases"];
    for st in refusal["forbidden_config_statuses"].as_array().unwrap() {
        let code = st.as_u64().unwrap() as u16;
        assert!(
            !is_allowed_refusal_http_status(code),
            "status {code} must be forbidden"
        );
    }
    assert!(is_allowed_refusal_http_status(402));
    let mut assertions = std::collections::BTreeMap::new();
    for (k, v) in refusal["route_refusal_config"]["assert_json"]
        .as_object()
        .unwrap()
    {
        assertions.insert(k.clone(), v.clone());
    }
    let contract = CompiledRefusalContract::compile(&[402], &assertions).unwrap();
    let mut array_assert = std::collections::BTreeMap::new();
    array_assert.insert(
        "/errors/0/code".to_owned(),
        Value::String("payment_required".to_owned()),
    );
    let array_contract = CompiledRefusalContract::compile(&[402], &array_assert).unwrap();
    let arr_body = decode_strict(br#"{"errors":[{"code":"payment_required"}]}"#, None).unwrap();
    assert!(array_contract.matches_response(402, &arr_body));

    let closed_leaf_allowed: BTreeSet<String> = ["payment".to_owned()].into_iter().collect();
    let closed_leaf_tree = CompiledObjectTree::compile(
        [("/payment/amount", true, true)],
        &closed_leaf_allowed,
        &BTreeSet::new(),
        false,
    )
    .unwrap();
    let compound_leaf =
        decode_strict(br#"{"payment":{"amount":{"unexpected":true}}}"#, None).unwrap();
    assert!(
        closed_leaf_tree
            .validate_and_extract(compound_leaf.as_object().unwrap())
            .is_err()
    );
    for case in refusal["responses"].as_array().unwrap() {
        let label = case["label"].as_str().unwrap();
        let http_status = case["http_status"].as_u64().unwrap() as u16;
        let complete = case["complete"].as_bool().unwrap();
        let raw_body = case["raw_body"].as_str().unwrap();
        let expected_state = case["expected_state"].as_str().unwrap();
        let matched = complete
            && decode_strict(raw_body.as_bytes(), None)
                .ok()
                .is_some_and(|v| contract.matches_response(http_status, &v));
        let actual_state = if matched {
            "http_refusal_validated"
        } else {
            "outcome_unknown"
        };
        assert_eq!(actual_state, expected_state, "402 refusal case '{label}'");
    }

    for case in sel["credential_header_warning_cases"].as_array().unwrap() {
        let h = case["header"].as_str().unwrap();
        let expect_warn = case["expect_warning"].as_bool().unwrap();
        assert_eq!(
            is_credential_shaped_header_name(h),
            expect_warn,
            "header warning case '{h}'"
        );
    }
}

#[test]
fn lifecycle_and_action_basis_vectors_match_implementation() {
    use spent::ipc::{exit_code_for_disposition, next_action_for_disposition};
    use spent::work::{
        ActionBasis, AttemptState, Evidence, ExecutionSource, WorkSummary, apply_evidence,
        derive_action_basis, evaluate_action_bucket_from_basis, evaluate_closeout_eligibility,
        evaluate_work_disposition,
    };

    let life = load_fixture("lifecycle_and_phase2.json", LIFECYCLE_RAW);

    let parse_state = |s: &str| match s {
        "admitted" => AttemptState::Admitted,
        "aborted_local" => AttemptState::AbortedLocal,
        "outcome_unknown" => AttemptState::OutcomeUnknown,
        "http_success_validated" => AttemptState::HttpSuccessValidated {
            receipt_fp: Some(1),
        },
        "http_refusal_validated" => AttemptState::HttpRefusalValidated,
        "execution_confirmed" => AttemptState::ExecutionConfirmed {
            execution_id: Some(1),
            receipt_fp: None,
            source: ExecutionSource::OperatorAttestation,
        },
        "not_executed" => AttemptState::NotExecuted { nonexec_id: 1 },
        "disputed" => AttemptState::Disputed,
        other => panic!("unknown state {other}"),
    };
    let parse_ev = |s: &str| match s {
        "local_abort" => Evidence::LocalAbort,
        "uncertain" => Evidence::Uncertain,
        "http_success_validated" => Evidence::HttpSuccessValidated {
            receipt_fp: Some(1),
        },
        "http_refusal_validated" => Evidence::HttpRefusalValidated,
        "execution_confirmed_operator" => Evidence::ExecutionConfirmed {
            execution_id: Some(1),
            receipt_fp: None,
            source: ExecutionSource::OperatorAttestation,
        },
        "execution_confirmed_lookup" => Evidence::ExecutionConfirmed {
            execution_id: Some(1),
            receipt_fp: None,
            source: ExecutionSource::RouteLookup,
        },
        "not_executed" => Evidence::NotExecuted { nonexec_id: 1 },
        other => panic!("unknown evidence {other}"),
    };

    for case in life["evidence_lattice_cases"].as_array().unwrap() {
        let from = parse_state(case["from"].as_str().unwrap());
        let ev = parse_ev(case["evidence"].as_str().unwrap());
        let allows = case["route_allows_lookup"].as_bool().unwrap();
        let next = apply_evidence(from, ev, allows);
        assert_eq!(
            next.as_str(),
            case["to"].as_str().unwrap(),
            "lattice {from:?} + {ev:?} (lookup={allows})"
        );
    }

    for row in life["disposition_and_action_basis_matrix"]
        .as_array()
        .unwrap()
    {
        let label = row["label"].as_str().unwrap();
        let failed_overlay = row
            .get("failed_evidence_overlay")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let max_att = row
            .get("max_attempts_per_work")
            .and_then(Value::as_u64)
            .unwrap_or(8) as u32;
        let max_rev = row
            .get("max_revisions_per_work")
            .and_then(Value::as_u64)
            .unwrap_or(3) as u32;
        let max_ab = row
            .get("max_local_aborts_per_revision")
            .and_then(Value::as_u64)
            .unwrap_or(3) as u32;
        let total_att = row
            .get("total_attempts")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32;
        let revs = row
            .get("revisions_used")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32;
        let aborts = row
            .get("current_rev_local_aborts")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;

        let persisted_summary = WorkSummary {
            exists: true,
            is_closed: row
                .get("is_closed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            is_tombstoned: false,
            total_attempts: total_att,
            revisions_used: revs,
            max_attempts_per_work: max_att,
            max_revisions_per_work: max_rev,
            current_rev_attempts: total_att,
            current_rev_local_aborts: aborts,
            max_local_aborts_per_revision: max_ab,
            any_disputed: row
                .get("any_disputed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            any_in_flight: row
                .get("any_in_flight")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            any_unknown: row
                .get("any_unknown")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            any_execution_confirmed: row
                .get("any_execution_confirmed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            any_http_success_validated: row
                .get("any_http_success_validated")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            any_http_refusal_validated: row
                .get("any_http_refusal_validated")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            current_rev_not_executed: row
                .get("current_rev_not_executed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let basis = derive_action_basis(persisted_summary);
        assert_eq!(
            basis,
            ActionBasis::parse(row["action_basis"].as_str().unwrap()).unwrap(),
            "action_basis '{label}'"
        );

        let effective_summary = WorkSummary {
            any_in_flight: persisted_summary.any_in_flight && !failed_overlay,
            any_unknown: persisted_summary.any_unknown
                || (persisted_summary.any_in_flight && failed_overlay),
            ..persisted_summary
        };
        let disp = evaluate_work_disposition(effective_summary);
        assert_eq!(
            disp.as_str(),
            row["expected_disposition"].as_str().unwrap(),
            "disposition '{label}'"
        );
        assert_eq!(
            exit_code_for_disposition(disp) as u64,
            row["expected_exit_code"].as_u64().unwrap(),
            "exit_code '{label}'"
        );
        let next_json = serde_json::to_value(next_action_for_disposition(disp)).unwrap();
        assert_eq!(
            next_json.as_str().unwrap(),
            row["expected_next"].as_str().unwrap(),
            "next '{label}'"
        );
        let bucket = evaluate_action_bucket_from_basis(
            basis,
            revs,
            total_att,
            aborts,
            failed_overlay,
            max_att,
            max_rev,
            max_ab,
        );
        let expected_bucket = row["expected_health_bucket"].as_str();
        assert_eq!(
            bucket.map(|b| b.as_str()),
            expected_bucket,
            "health_bucket '{label}'"
        );
    }

    for case in life["closeout_eligibility_cases"].as_array().unwrap() {
        let label = case["label"].as_str().unwrap();
        let ne = case["current_rev_not_executed"].as_bool().unwrap();
        let all_ab = case["all_current_rev_aborted_local"].as_bool().unwrap();
        let at_cap = case
            .get("at_capacity_limit")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_pending = case["has_pending_approval"].as_bool().unwrap();
        let has_sender = case["has_live_sender"].as_bool().unwrap();
        let has_conflict = case["has_disputed_or_unknown_or_positive"]
            .as_bool()
            .unwrap();
        let summary = WorkSummary {
            exists: true,
            is_closed: false,
            is_tombstoned: false,
            total_attempts: if at_cap { 4 } else { 1 },
            revisions_used: if at_cap { 2 } else { 1 },
            max_attempts_per_work: 4,
            max_revisions_per_work: 2,
            current_rev_attempts: 1,
            current_rev_local_aborts: if all_ab { 1 } else { 0 },
            max_local_aborts_per_revision: 1,
            any_disputed: false,
            any_in_flight: false,
            any_unknown: has_conflict,
            any_execution_confirmed: false,
            any_http_success_validated: false,
            any_http_refusal_validated: false,
            current_rev_not_executed: ne,
        };
        assert_eq!(
            evaluate_closeout_eligibility(summary, false, has_pending, has_sender, false, false),
            case["eligible"].as_bool().unwrap(),
            "closeout case '{label}'"
        );
    }
}

#[test]
fn cli_grammar_envelope_and_examples_match_contract_v1() {
    use std::process::Command;

    let v = load_fixture("contract_v1.json", CONTRACT_V1_RAW);
    let bin = env!("CARGO_BIN_EXE_spent");
    let forbidden_top: Vec<&str> = v["envelope_rules"]["forbidden_top_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    let required_top: Vec<&str> = v["envelope_rules"]["required_top_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();

    let assert_envelope = |raw: &[u8], label: &str| -> Value {
        let parsed = spent::json_strict::decode_strict_object(raw, None)
            .unwrap_or_else(|e| panic!("invalid JSON envelope for {label}: {e}"));
        let obj = parsed.as_object().unwrap();
        for req in &required_top {
            assert!(
                obj.contains_key(*req),
                "{label}: missing required key {req}"
            );
        }
        for forb in &forbidden_top {
            assert!(
                !obj.contains_key(*forb),
                "{label}: forbidden top key {forb}"
            );
        }
        assert_eq!(
            obj["contract_version"].as_u64(),
            Some(1),
            "{label}: contract_version"
        );
        parsed
    };

    for case in v["cli_grammar_cases"]["rejected"].as_array().unwrap() {
        let reason = case["reason"].as_str().unwrap();
        let argv: Vec<&str> = case["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let out = Command::new(bin)
            .arg("--root")
            .arg("/tmp/spent-golden-nonexistent")
            .args(&argv)
            .output()
            .expect("spawn spent");
        assert_eq!(
            out.status.code(),
            Some(1),
            "rejected CLI case '{reason}' must exit 1, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let env = assert_envelope(&out.stdout, reason);
        assert_eq!(env["exit_code"].as_u64(), Some(1), "{reason}");
        assert_eq!(env["next"].as_str(), Some("fix_input"), "{reason}");
        assert_eq!(
            env["error"]["code"].as_str(),
            Some("invalid_arguments"),
            "{reason}"
        );
    }

    for (idx, argv_val) in v["cli_grammar_cases"]["accepted"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let argv: Vec<&str> = argv_val
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        if argv.contains(&"--stdin") {
            continue;
        }
        let label = format!("accepted[{idx}]:{}", argv.join(" "));
        let out = Command::new(bin)
            .arg("--root")
            .arg("/tmp/spent-golden-nonexistent")
            .args(&argv)
            .output()
            .expect("spawn spent");
        let env = assert_envelope(&out.stdout, &label);
        assert_ne!(
            env["error"]["code"].as_str(),
            Some("invalid_arguments"),
            "accepted CLI case failed grammar parsing: {label} -> {env}"
        );
    }

    for (name, raw) in [
        ("github", include_str!("../examples/github.toml")),
        ("stripe", include_str!("../examples/stripe.toml")),
    ] {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::PathBuf::from(format!(
            "/tmp/spent-golden-ex-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(dir.join("target.toml"), raw).unwrap();
        std::fs::set_permissions(
            dir.join("target.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::write(dir.join("credential"), "test_secret_token_1234:").unwrap();
        std::fs::set_permissions(
            dir.join("credential"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        let out = Command::new(bin)
            .arg("--root")
            .arg(&dir)
            .arg("check")
            .output()
            .expect("spawn spent check");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            out.status.code(),
            Some(0),
            "example {name}.toml failed spent check: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let env = assert_envelope(&out.stdout, name);
        assert!(
            env["data"]["warnings"]
                .as_array()
                .is_some_and(|w| w.is_empty()),
            "example {name}.toml unexpectedly emitted warnings: {env}"
        );
    }

    {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::path::PathBuf::from(format!("/tmp/spent-golden-warn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let warn_cfg = "[target]\norigin = \"https://api.example.test\"\n[target.headers]\nX-API-Key = \"literal-not-recommended\"\n[routes.ping]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ping\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        std::fs::write(dir.join("target.toml"), warn_cfg).unwrap();
        std::fs::set_permissions(
            dir.join("target.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let out = Command::new(bin)
            .arg("--root")
            .arg(&dir)
            .arg("check")
            .output()
            .expect("spawn spent check warn");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(out.status.code(), Some(0));
        let env = assert_envelope(&out.stdout, "static_header_warning");
        let warnings = env["data"]["warnings"].as_array().unwrap();
        assert!(
            !warnings.is_empty(),
            "expected static credential header warning: {env}"
        );
    }
}
