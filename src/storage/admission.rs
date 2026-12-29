#![forbid(unsafe_code)]

use crate::os::{available_bytes, now_unix_secs, random_uuid_v4};
use crate::policy_core::{
    AllowanceCheckCore, can_acquire_key_slot_core, can_admit_risk_slot_core,
    check_allowance_debit_core, is_approval_expired_core, occupied_keys_core,
};
use crate::route::{
    IdempotencyKeyInput, PreparedRequest, RouteConfig, TargetLimits, derive_idempotency_key,
};
use crate::storage::approval::{
    ApprovalRow, FrozenRequest, consumed_approval_metadata_json, decode_and_verify_frozen_request,
    load_approval_by_ref, load_approval_by_work_key, load_tombstone_by_ref,
    load_tombstone_by_work_key, lookup_consumed_approval,
};
use crate::storage::query::{load_attempts_tx, summarize_work};
use crate::storage::{
    AdmissionDecision, AdmissionError, AttemptRecord, AuthorityRow, AuthorityStore,
    ClockWaterUpdate, LifecycleState, ReplacementError, WitnessedAction, WitnessedError,
    apply_failed_evidence_overlay, recompute_and_update_work_projection_tx,
};
use crate::work::{
    ApprovalActionCore, ApprovalLifecycleCore, ApprovalTransitionInputCore, AttemptStateKind,
    WorkDisposition, apply_approval_transition_core, evaluate_work_disposition,
};
use rusqlite::{OptionalExtension, Transaction, params};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug)]
pub struct DispatchPermit {
    attempt: AttemptRecord,
}

impl DispatchPermit {
    fn issue_after_durable_commit_and_witness(attempt: AttemptRecord) -> Self {
        Self { attempt }
    }

    pub fn attempt(&self) -> &AttemptRecord {
        &self.attempt
    }

    pub fn consume(self) -> AttemptRecord {
        self.attempt
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AllowanceLimits {
    pub admissions: Option<i64>,
    pub sum: Option<i64>,
}

pub(crate) struct OrdinaryAdmissionRequest<'a> {
    pub work_key: &'a str,
    pub caller_uid: u32,
    pub effective_now: i64,
    pub binding_fp: &'a str,
    pub policy_digest: &'a str,
    pub allowance: AllowanceLimits,
    pub sum_debit: i64,
    pub prepared: &'a PreparedRequest,
    pub route: &'a RouteConfig,
    pub limits: &'a TargetLimits,
    pub traffic_deferral: Option<(u64, String)>,
    pub active_senders_at_limit: bool,
    pub reconciling_works: &'a HashSet<String>,
}

pub(crate) struct ReplacementAdmissionRequest<'a> {
    pub prior_attempt_ref: &'a str,
    pub operator_uid: u32,
    pub configured_operator_uid: Option<u32>,
    pub confirmed: bool,
    pub binding_fp: &'a str,
    pub policy_digest: &'a str,
    pub allowance: AllowanceLimits,
    pub sum_debit: i64,
    pub approved_by_uid: Option<u32>,
    pub prepared: &'a PreparedRequest,
    pub route: &'a RouteConfig,
    pub limits: &'a TargetLimits,
    pub traffic_deferral: Option<(u64, String)>,
    pub active_senders_at_limit: bool,
    pub reconciling_works: &'a HashSet<String>,
}

pub(crate) struct ApprovedAdmissionRequest<'a> {
    pub approval_ref: &'a str,
    pub operator_uid: u32,
    pub configured_operator_uid: Option<u32>,
    pub effective_now: i64,
    pub live_binding_fp: &'a str,
    pub live_credential_fp: &'a str,
    pub loaded_policy_digest: &'a str,
    pub allowance: AllowanceLimits,
    pub limits: &'a TargetLimits,
    pub traffic_deferral: Option<(u64, String)>,
    pub active_senders_at_limit: bool,
    pub reconciling_works: &'a HashSet<String>,
    pub failed_evidence_attempts: &'a HashSet<String>,
}

struct AttemptInsert<'a> {
    attempt_ref: &'a str,
    work_id: &'a str,
    work_key: Cow<'a, str>,
    route: Cow<'a, str>,
    revision: u32,
    next_seq: u64,
    route_snapshot_json: Cow<'a, str>,
    request_canonical_json: Cow<'a, str>,
    resolved_path: Cow<'a, str>,
    method: Cow<'a, str>,
    idempotency_key: Option<String>,
    policy_digest: &'a str,
    sum_debit: i64,
    approval_ref: Option<&'a str>,
    approved_by_uid: Option<u32>,
    now: i64,
}

fn map_witnessed_admission_error(err: WitnessedError<String>) -> AdmissionError {
    match err {
        WitnessedError::PreCommit(m) | WitnessedError::Continuity(m) => {
            AdmissionError::PreCommit(m)
        }
        WitnessedError::PostCommit {
            detail,
            attempt_ref,
        } => AdmissionError::PostCommitWitnessFailed {
            attempt_ref: attempt_ref.unwrap_or_default(),
            message: detail,
        },
    }
}

pub(super) fn count_risk_slots_used_tx(tx: &Transaction<'_>) -> Result<u32, String> {
    let used: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM attempts WHERE state IN ('admitted', 'outcome_unknown', 'disputed')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("count risk slots: {e}"))?;
    u32::try_from(used).map_err(|_| format!("invalid risk slots count: {used}"))
}

pub(super) fn count_disjoint_live_pending_tx(
    tx: &Transaction<'_>,
    effective_now: i64,
) -> Result<u64, String> {
    let cnt: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM approvals a
             WHERE a.state = 'pending'
               AND a.expires_at_unix > ?1
               AND NOT EXISTS (SELECT 1 FROM works w WHERE w.work_key = a.work_key)",
            params![effective_now],
            |r| r.get(0),
        )
        .map_err(|e| format!("count disjoint live pending approvals: {e}"))?;
    u64::try_from(cnt).map_err(|_| format!("invalid pending reservation count: {cnt}"))
}

struct AdmissionGateContext<'a> {
    auth: &'a AuthorityRow,
    binding_fp: &'a str,
    limits: &'a TargetLimits,
    traffic_deferral: Option<(u64, String)>,
    free_bytes: u64,
    key_already_counted: bool,
    occupied_keys: u64,
    active_senders_at_limit: bool,
}

fn check_target_admission_gates(
    tx: &Transaction<'_>,
    ctx: AdmissionGateContext<'_>,
) -> Result<Option<(String, Option<String>, u64)>, String> {
    if ctx.auth.lifecycle != LifecycleState::Running {
        return Ok(Some((
            ctx.auth.lifecycle.as_str().to_owned(),
            ctx.auth.pause_reason.clone(),
            5,
        )));
    }
    if ctx.auth.binding_fp.as_deref() != Some(ctx.binding_fp) {
        return Ok(Some(("binding_changed_retry".into(), None, 1)));
    }
    if ctx.active_senders_at_limit {
        return Ok(Some(("sender_limit".into(), None, 1)));
    }
    if let Some((retry_after, reason)) = ctx.traffic_deferral {
        return Ok(Some((reason, None, retry_after)));
    }
    let risk_slots = count_risk_slots_used_tx(tx)?;
    if !can_admit_risk_slot_core(risk_slots, 0, ctx.limits.max_unresolved_attempts) {
        return Ok(Some(("max_unresolved_attempts_reached".into(), None, 30)));
    }
    if !can_acquire_key_slot_core(
        ctx.key_already_counted,
        ctx.occupied_keys,
        ctx.limits.max_work_keys,
    ) {
        return Ok(Some(("max_work_keys_reached".into(), None, 60)));
    }
    if ctx.free_bytes < ctx.limits.min_free_disk_bytes {
        return Ok(Some(("insufficient_free_disk_reserve".into(), None, 60)));
    }
    Ok(None)
}

pub(super) fn check_allowance_gate_tx(
    tx: &Transaction<'_>,
    auth: &AuthorityRow,
    allowance: AllowanceLimits,
    sum_debit: i64,
) -> Result<Option<(&'static str, String)>, String> {
    let adm_seq = i64::try_from(auth.admission_seq)
        .map_err(|_| "authority.admission_seq exceeds i64::MAX".to_owned())?;
    let sum_used: i64 = tx
        .query_row("SELECT sum_used FROM allowance WHERE id = 1", [], |r| {
            r.get(0)
        })
        .map_err(|e| format!("allowance sum_used lookup: {e}"))?;
    match check_allowance_debit_core(
        adm_seq,
        allowance.admissions,
        sum_used,
        allowance.sum,
        sum_debit,
    ) {
        AllowanceCheckCore::Allowed { .. } => Ok(None),
        AllowanceCheckCore::AdmissionLimitExceeded => Ok(Some((
            "admission_limit_exceeded",
            format!(
                "admission allowance exhausted (used={adm_seq}, limit={})",
                allowance.admissions.unwrap_or(i64::MAX)
            ),
        ))),
        AllowanceCheckCore::SumLimitExceeded => Ok(Some((
            "sum_limit_exceeded",
            format!(
                "sum allowance exceeded (used={sum_used}, debit={sum_debit}, limit={})",
                allowance.sum.unwrap_or(i64::MAX)
            ),
        ))),
    }
}

fn insert_admitted_attempt_tx(
    tx: &Transaction<'_>,
    ins: AttemptInsert<'_>,
) -> Result<AttemptRecord, String> {
    let next_seq_i64 =
        i64::try_from(ins.next_seq).map_err(|_| "admission_seq exceeds i64::MAX".to_owned())?;
    tx.execute(
        "UPDATE authority SET admission_seq = ?1 WHERE id = 1",
        params![next_seq_i64],
    )
    .map_err(|e| format!("admission_seq advance: {e}"))?;

    if ins.sum_debit > 0 {
        tx.execute(
            "UPDATE allowance SET sum_used = sum_used + ?1 WHERE id = 1",
            params![ins.sum_debit],
        )
        .map_err(|e| format!("allowance sum_used advance: {e}"))?;
    }

    tx.execute(
        "INSERT INTO attempts (
            attempt_ref, work_id, revision, admission_seq, state,
            route_snapshot_json, request_canonical_json, resolved_path, method,
            idempotency_key, policy_digest, sum_debit, approval_ref, approved_by_uid,
            receipt_fp, receipt_json, execution_id, execution_source, nonexec_id,
            lookup_count, created_at_unix, updated_at_unix
         ) VALUES (?1, ?2, ?3, ?4, 'admitted', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, NULL, NULL, NULL, NULL, 0, ?14, ?14)",
        params![
            ins.attempt_ref,
            ins.work_id,
            ins.revision,
            next_seq_i64,
            ins.route_snapshot_json.as_ref(),
            ins.request_canonical_json.as_ref(),
            ins.resolved_path.as_ref(),
            ins.method.as_ref(),
            ins.idempotency_key.as_deref(),
            ins.policy_digest,
            ins.sum_debit,
            ins.approval_ref,
            ins.approved_by_uid,
            ins.now
        ],
    )
    .map_err(|e| format!("attempt insert: {e}"))?;

    recompute_and_update_work_projection_tx(tx, ins.work_id, ins.now)?;

    Ok(AttemptRecord {
        attempt_ref: ins.attempt_ref.to_owned(),
        work_id: ins.work_id.to_owned(),
        work_key: ins.work_key.into_owned(),
        route: ins.route.into_owned(),
        revision: ins.revision,
        admission_seq: ins.next_seq,
        state: "admitted".into(),
        route_snapshot_json: ins.route_snapshot_json.into_owned(),
        request_canonical_json: ins.request_canonical_json.into_owned(),
        resolved_path: ins.resolved_path.into_owned(),
        method: ins.method.into_owned(),
        idempotency_key: ins.idempotency_key,
        policy_digest: ins.policy_digest.to_owned(),
        sum_debit: ins.sum_debit,
        approval_ref: ins.approval_ref.map(str::to_owned),
        approved_by_uid: ins.approved_by_uid,
        receipt_fp: None,
        receipt_json: None,
        execution_id: None,
        execution_source: None,
        nonexec_id: None,
        lookup_count: 0,
        created_at_unix: ins.now,
        updated_at_unix: ins.now,
    })
}

impl AuthorityStore {
    pub(crate) fn admit_ordinary_mutation(
        &mut self,
        req: OrdinaryAdmissionRequest<'_>,
    ) -> Result<AdmissionDecision, AdmissionError> {
        let root_path = self.root_path.clone();
        let (committed_works, committed_disjoint_tombstones) = self
            .committed_works_and_disjoint_tombstones()
            .map_err(AdmissionError::PreCommit)?;
        enum Outcome {
            Admitted {
                attempt: AttemptRecord,
                work_id: String,
                inserted_new_work: bool,
            },
            Other(AdmissionDecision),
        }

        let res = self.run_witnessed_tx::<Outcome, String, _>(|tx, auth| {
            type ExistingWorkRow = (String, String, String, String, String, u32, u32, Option<i64>);
            let existing: Option<ExistingWorkRow> = tx
                .query_row(
                    "SELECT work_id, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, close_seal_seq
                     FROM works WHERE work_key = ?1",
                    params![req.work_key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| format!("work lookup: {e}"))?;

            let (summary, work_id_opt, attempts_for_work, stored_intent) = if let Some((
                wid,
                ref rname,
                ref bfp,
                ref idig,
                ref pdig,
                cur_rev,
                stored_uid,
                close_seq,
            )) = existing
            {
                if stored_uid != req.caller_uid {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        AdmissionDecision::Unauthorized,
                    )));
                }
                if rname != &req.prepared.route || pdig != &req.prepared.params_digest {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        AdmissionDecision::WorkBindingConflict(format!(
                            "work_key '{}' already bound to route '{rname}' with different parameters; inspect the original work before changing intent",
                            req.work_key
                        )),
                    )));
                }
                let atts = load_attempts_tx(tx, &wid, req.work_key, rname)?;
                let sum = summarize_work(true, close_seq.is_some(), cur_rev, &atts, req.limits)?;
                (
                    sum,
                    Some((wid, cur_rev)),
                    atts,
                    Some((bfp.clone(), idig.clone())),
                )
            } else {
                let sum = summarize_work(false, false, 0, &[], req.limits)?;
                (sum, None, Vec::new(), None)
            };

            let disposition = evaluate_work_disposition(summary);

            if matches!(
                disposition,
                WorkDisposition::ExecutionConfirmed | WorkDisposition::HttpSuccessValidated
            ) {
                let winning = attempts_for_work
                    .into_iter()
                    .rev()
                    .find(|a| {
                        a.state == "execution_confirmed"
                            || (disposition == WorkDisposition::HttpSuccessValidated
                                && a.state == "http_success_validated")
                    })
                    .ok_or_else(|| "missing positive attempt for settled work".to_owned())?;
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::ReplayedSuccess {
                        disposition,
                        attempt: winning,
                    },
                )));
            }

            if disposition == WorkDisposition::HttpRefusalValidated {
                let refusing = attempts_for_work
                    .into_iter()
                    .rev()
                    .find(|a| a.state == "http_refusal_validated")
                    .ok_or_else(|| "missing refusal attempt for refused work".to_owned())?;
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::ReplayedRefusal { attempt: refusing },
                )));
            }

            if !crate::work::permits_ordinary_admission(disposition) {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::BlockedDisposition {
                        disposition,
                        latest_attempt: attempts_for_work.into_iter().last(),
                    },
                )));
            }

            if let Some((ref stored_bfp, ref stored_idig)) = stored_intent
                && (stored_bfp != req.binding_fp || stored_idig != &req.prepared.intent_digest)
            {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::WorkIntentMismatch(format!(
                        "current route projection for work_key '{}' no longer matches the prior revision's intent",
                        req.work_key
                    )),
                )));
            }

            if let Some(tomb) = load_tombstone_by_work_key(tx, req.work_key)? {
                if tomb.caller_uid != req.caller_uid {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        AdmissionDecision::Unauthorized,
                    )));
                }
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::Tombstoned {
                        state: tomb.state,
                        approval_ref: tomb.approval_ref,
                    },
                )));
            }

            let tx_now = req.effective_now.max(auth.clock_high_water_unix);

            if let Some(existing_app) = load_approval_by_work_key(tx, req.work_key)? {
                let expired = is_approval_expired_core(tx_now, existing_app.expires_at_unix);
                if existing_app.state == "pending" && !expired {
                    if existing_app.caller_uid != req.caller_uid {
                        return Ok(WitnessedAction::NoChange(Outcome::Other(
                            AdmissionDecision::Unauthorized,
                        )));
                    }
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        AdmissionDecision::WorkBindingConflict(format!(
                            "work_key '{}' already has a pending approval for route '{}' with different parameters",
                            req.work_key, existing_app.route
                        )),
                    )));
                }
            }

            if let Some(ref disc) = auth.clock_discontinuity {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::ClockDiscontinuity(disc.clone()),
                )));
            }

            if let Some((ref wid, _)) = work_id_opt
                && req.reconciling_works.contains(wid)
            {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::TargetGated {
                        status: "reconciliation_in_progress".into(),
                        detail: None,
                        retry_after_secs: 1,
                    },
                )));
            }

            if auth.lifecycle == LifecycleState::Running
                && auth.binding_fp.as_deref() == Some(req.binding_fp)
                && let Some((status, detail)) =
                    check_allowance_gate_tx(tx, auth, req.allowance, req.sum_debit)?
            {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::AllowanceExceeded { status, detail },
                )));
            }

            let free_bytes = available_bytes(&root_path)
                .map_err(|e| format!("statvfs free disk check failed: {e}"))?;
            let disjoint_pending = count_disjoint_live_pending_tx(tx, tx_now)?;
            let occupied_keys = occupied_keys_core(
                committed_works,
                committed_disjoint_tombstones,
                disjoint_pending,
            );

            if let Some((status, detail, retry_after_secs)) = check_target_admission_gates(
                tx,
                AdmissionGateContext {
                    auth,
                    binding_fp: req.binding_fp,
                    limits: req.limits,
                    traffic_deferral: req.traffic_deferral,
                    free_bytes,
                    key_already_counted: work_id_opt.is_some(),
                    occupied_keys,
                    active_senders_at_limit: req.active_senders_at_limit,
                },
            )? {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::TargetGated {
                        status,
                        detail,
                        retry_after_secs,
                    },
                )));
            }

            let now = tx_now;
            let next_seq = auth
                .admission_seq
                .checked_add(1)
                .ok_or_else(|| "admission_seq overflow".to_owned())?;
            let attempt_ref = format!(
                "att-{}",
                random_uuid_v4().map_err(|e| format!("entropy: {e}"))?
            );

            let inserted_new_work = work_id_opt.is_none();
            let (work_id, revision) = match work_id_opt {
                Some((wid, rev)) => {
                    tx.execute(
                        "UPDATE works SET updated_at_unix = ?1 WHERE work_id = ?2",
                        params![now, wid],
                    )
                    .map_err(|e| format!("work touch: {e}"))?;
                    (wid, rev)
                }
                None => {
                    let wid = format!(
                        "wrk-{}",
                        random_uuid_v4().map_err(|e| format!("entropy: {e}"))?
                    );
                    tx.execute(
                        "INSERT INTO works (
                            work_id, work_key, route, binding_fp, intent_digest, params_digest,
                            current_revision, caller_uid,
                            close_seal_seq, closed_at_unix, closed_by_uid, close_reason, close_attempt_ref,
                            action_basis, attempt_count, local_abort_count,
                            created_at_unix, updated_at_unix
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, NULL, NULL, NULL, NULL, NULL, 'admitted', 0, 0, ?8, ?8)",
                        params![
                            wid,
                            req.work_key,
                            req.prepared.route,
                            req.binding_fp,
                            req.prepared.intent_digest,
                            req.prepared.params_digest,
                            req.caller_uid,
                            now
                        ],
                    )
                    .map_err(|e| format!("work insert: {e}"))?;
                    (wid, 0)
                }
            };

            let idempotency_key = req.route.idempotency_key_header.as_ref().map(|_| {
                derive_idempotency_key(IdempotencyKeyInput {
                    authority_uuid: &auth.authority_uuid,
                    work_id: &work_id,
                    revision,
                })
            });

            let attempt = insert_admitted_attempt_tx(
                tx,
                AttemptInsert {
                    attempt_ref: &attempt_ref,
                    work_id: &work_id,
                    work_key: Cow::Borrowed(req.work_key),
                    route: Cow::Borrowed(&req.prepared.route),
                    revision,
                    next_seq,
                    route_snapshot_json: Cow::Borrowed(&req.prepared.route_snapshot_json),
                    request_canonical_json: Cow::Borrowed(&req.prepared.canonical_body),
                    resolved_path: Cow::Borrowed(&req.prepared.resolved_path),
                    method: Cow::Borrowed(&req.prepared.method),
                    idempotency_key,
                    policy_digest: req.policy_digest,
                    sum_debit: req.sum_debit,
                    approval_ref: None,
                    approved_by_uid: None,
                    now,
                },
            )?;

            Ok(WitnessedAction::Commit {
                value: Outcome::Admitted {
                    attempt,
                    work_id,
                    inserted_new_work,
                },
                clock: ClockWaterUpdate::Max(now),
                attempt_ref: Some(attempt_ref),
            })
        });

        match res {
            Ok(Outcome::Admitted {
                attempt,
                work_id,
                inserted_new_work,
            }) => {
                if inserted_new_work && let Some(ref mut n) = self.committed_works {
                    *n = n.saturating_add(1);
                }
                Ok(AdmissionDecision::Admitted {
                    permit: DispatchPermit::issue_after_durable_commit_and_witness(attempt),
                    work_id,
                })
            }
            Ok(Outcome::Other(dec)) => Ok(dec),
            Err(err) => {
                if matches!(err, WitnessedError::PostCommit { .. }) {
                    self.committed_works = self.count_works().ok();
                }
                Err(map_witnessed_admission_error(err))
            }
        }
    }

    pub(crate) fn admit_operator_replacement(
        &mut self,
        req: ReplacementAdmissionRequest<'_>,
    ) -> Result<AdmissionDecision, ReplacementError> {
        let free_bytes = available_bytes(&self.root_path).map_err(|e| {
            ReplacementError::StorageFault(format!("statvfs free disk check failed: {e}"))
        })?;
        let (committed_works, committed_disjoint_tombstones) = self
            .committed_works_and_disjoint_tombstones()
            .map_err(ReplacementError::StorageFault)?;

        enum Outcome {
            Admitted {
                attempt: AttemptRecord,
                work_id: String,
            },
            Other(AdmissionDecision),
        }

        let res = self.run_witnessed_tx::<Outcome, ReplacementError, _>(|tx, auth| {
            let (work_id, work_key, route_name, cur_rev, work_caller_uid, close_seq, prior_state, prior_rev): (
                String,
                String,
                String,
                u32,
                u32,
                Option<i64>,
                String,
                u32,
            ) = tx
                .query_row(
                    "SELECT w.work_id, w.work_key, w.route, w.current_revision, w.caller_uid, w.close_seal_seq, a.state, a.revision
                     FROM attempts a JOIN works w ON a.work_id = w.work_id
                     WHERE a.attempt_ref = ?1",
                    params![req.prior_attempt_ref],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| {
                    ReplacementError::StorageFault(format!("lookup attempt for replace: {e}"))
                })?
                .ok_or_else(|| {
                    ReplacementError::Refused(format!(
                        "attempt '{}' not found",
                        req.prior_attempt_ref
                    ))
                })?;

            if req.route.approval.is_some() {
                if req.operator_uid == work_caller_uid || req.approved_by_uid == Some(work_caller_uid)
                {
                    return Err(ReplacementError::Refused(
                        "operator cannot replace their own work on an approval-gated route".into(),
                    ));
                }
                if req.operator_uid == 0
                    || req.configured_operator_uid != Some(req.operator_uid)
                    || req.approved_by_uid != Some(req.operator_uid)
                {
                    return Err(ReplacementError::Refused(
                        "replacement on an approval-gated route requires configured non-zero operator_uid distinct from the original caller".into(),
                    ));
                }
            } else if let Some(op_uid) = req.approved_by_uid {
                if op_uid == work_caller_uid {
                    return Err(ReplacementError::Refused(
                        "operator cannot replace their own work on an approval-gated route".into(),
                    ));
                }
                if op_uid == 0 || req.configured_operator_uid != Some(op_uid) {
                    return Err(ReplacementError::Refused(
                        "replacement approval metadata requires configured non-zero operator_uid"
                            .into(),
                    ));
                }
            }
            if let Some(ref disc) = auth.clock_discontinuity {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::ClockDiscontinuity(disc.clone()),
                )));
            }

            if !req.confirmed {
                return Err(ReplacementError::Refused(
                    "replacement admission requires explicit operator confirmation".into(),
                ));
            }
            if req.reconciling_works.contains(&work_id) {
                return Err(ReplacementError::Refused(format!(
                    "reconciliation_in_progress: cannot admit replacement while work '{work_key}' is being reconciled"
                )));
            }

            if load_tombstone_by_work_key(tx, &work_key)
                .map_err(ReplacementError::StorageFault)?
                .is_some()
            {
                return Err(ReplacementError::Refused(
                    "replacement not permitted on a permanently tombstoned work".into(),
                ));
            }

            let parsed_prior =
                AttemptStateKind::parse(&prior_state).map_err(ReplacementError::StorageFault)?;
            if prior_rev != cur_rev {
                return Err(ReplacementError::Refused(format!(
                    "stale_attempt_for_replace: attempt '{}' (rev {prior_rev}) is not the current revision ({cur_rev})",
                    req.prior_attempt_ref
                )));
            }

            let atts = load_attempts_tx(tx, &work_id, &work_key, &route_name)
                .map_err(ReplacementError::StorageFault)?;
            let summary = summarize_work(true, close_seq.is_some(), cur_rev, &atts, req.limits)
                .map_err(ReplacementError::StorageFault)?;
            let disposition = evaluate_work_disposition(summary);

            if !crate::work::permits_replacement_admission(disposition, req.confirmed) {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::BlockedDisposition {
                        disposition,
                        latest_attempt: atts.into_iter().last(),
                    },
                )));
            }

            if parsed_prior != AttemptStateKind::NotExecuted {
                return Err(ReplacementError::Refused(format!(
                    "attempt '{}' (rev {prior_rev}, state '{prior_state}') is not in state 'not_executed'",
                    req.prior_attempt_ref
                )));
            }

            if route_name != req.prepared.route {
                return Err(ReplacementError::Refused(format!(
                    "replacement route mismatch: work bound to '{route_name}', got '{}'",
                    req.prepared.route
                )));
            }

            if auth.lifecycle == LifecycleState::Running
                && auth.binding_fp.as_deref() == Some(req.binding_fp)
                && let Some((status, detail)) =
                    check_allowance_gate_tx(tx, auth, req.allowance, req.sum_debit)
                        .map_err(ReplacementError::StorageFault)?
            {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::AllowanceExceeded { status, detail },
                )));
            }

            let now = now_unix_secs().max(auth.clock_high_water_unix);
            let disjoint_pending =
                count_disjoint_live_pending_tx(tx, now).map_err(ReplacementError::StorageFault)?;
            let occupied_keys = occupied_keys_core(
                committed_works,
                committed_disjoint_tombstones,
                disjoint_pending,
            );

            if let Some((status, detail, retry_after_secs)) = check_target_admission_gates(
                tx,
                AdmissionGateContext {
                    auth,
                    binding_fp: req.binding_fp,
                    limits: req.limits,
                    traffic_deferral: req.traffic_deferral,
                    free_bytes,
                    key_already_counted: true,
                    occupied_keys,
                    active_senders_at_limit: req.active_senders_at_limit,
                },
            )
            .map_err(ReplacementError::StorageFault)?
            {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    AdmissionDecision::TargetGated {
                        status,
                        detail,
                        retry_after_secs,
                    },
                )));
            }

            let next_seq = auth
                .admission_seq
                .checked_add(1)
                .ok_or_else(|| ReplacementError::StorageFault("admission_seq overflow".to_owned()))?;
            let next_rev = cur_rev
                .checked_add(1)
                .ok_or_else(|| ReplacementError::StorageFault("revision overflow".to_owned()))?;
            let attempt_ref = format!(
                "att-{}",
                random_uuid_v4()
                    .map_err(|e| ReplacementError::StorageFault(format!("entropy: {e}")))?
            );

            let idempotency_key = req.route.idempotency_key_header.as_ref().map(|_| {
                derive_idempotency_key(IdempotencyKeyInput {
                    authority_uuid: &auth.authority_uuid,
                    work_id: &work_id,
                    revision: next_rev,
                })
            });

            tx.execute(
                "UPDATE works
                 SET binding_fp = ?1, intent_digest = ?2, params_digest = ?3,
                     current_revision = ?4, updated_at_unix = ?5
                 WHERE work_id = ?6",
                params![
                    req.binding_fp,
                    req.prepared.intent_digest,
                    req.prepared.params_digest,
                    next_rev,
                    now,
                    work_id
                ],
            )
            .map_err(|e| ReplacementError::StorageFault(format!("work replacement update: {e}")))?;

            let attempt = insert_admitted_attempt_tx(
                tx,
                AttemptInsert {
                    attempt_ref: &attempt_ref,
                    work_id: &work_id,
                    work_key: Cow::Owned(work_key),
                    route: Cow::Owned(route_name),
                    revision: next_rev,
                    next_seq,
                    route_snapshot_json: Cow::Borrowed(&req.prepared.route_snapshot_json),
                    request_canonical_json: Cow::Borrowed(&req.prepared.canonical_body),
                    resolved_path: Cow::Borrowed(&req.prepared.resolved_path),
                    method: Cow::Borrowed(&req.prepared.method),
                    idempotency_key,
                    policy_digest: req.policy_digest,
                    sum_debit: req.sum_debit,
                    approval_ref: None,
                    approved_by_uid: req.approved_by_uid,
                    now,
                },
            )
            .map_err(ReplacementError::StorageFault)?;

            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, 'replacement_admitted', ?3, 'operator_replace', 'operator_attestation', ?4, 'operator_confirmed_replacement', ?5, '{}')",
                params![work_id, req.prior_attempt_ref, attempt_ref, req.operator_uid, now],
            )
            .map_err(|e| {
                ReplacementError::StorageFault(format!("replacement audit insert: {e}"))
            })?;

            Ok(WitnessedAction::Commit {
                value: Outcome::Admitted { attempt, work_id },
                clock: ClockWaterUpdate::Max(now),
                attempt_ref: Some(attempt_ref),
            })
        });

        match res {
            Ok(Outcome::Admitted { attempt, work_id }) => Ok(AdmissionDecision::Admitted {
                permit: DispatchPermit::issue_after_durable_commit_and_witness(attempt),
                work_id,
            }),
            Ok(Outcome::Other(dec)) => Ok(dec),
            Err(WitnessedError::PreCommit(e)) => Err(e),
            Err(WitnessedError::Continuity(message)) => {
                Err(ReplacementError::StorageFault(message))
            }
            Err(WitnessedError::PostCommit {
                detail,
                attempt_ref,
            }) => Err(ReplacementError::PostCommitUncertain {
                attempt_ref,
                message: detail,
            }),
        }
    }

    pub(crate) fn admit_approved_mutation<F>(
        &mut self,
        req: ApprovedAdmissionRequest<'_>,
        reverify: F,
    ) -> Result<ApprovalConsumeOutcome, AdmissionError>
    where
        F: FnOnce(
            &ApprovalRow,
            &FrozenRequest,
        ) -> Result<Option<(PreparedRequest, Arc<RouteConfig>)>, String>,
    {
        let root_path = self.root_path.clone();
        let (committed_works, committed_disjoint_tombstones) = self
            .committed_works_and_disjoint_tombstones()
            .map_err(AdmissionError::PreCommit)?;
        let mut reverify_opt = Some(reverify);

        enum Outcome {
            Admitted {
                attempt: Box<AttemptRecord>,
                work_id: String,
                route: Arc<RouteConfig>,
                wire_body: Option<Vec<u8>>,
                inserted_new_work: bool,
            },
            Other(ApprovalConsumeOutcome),
        }

        let res = self.run_witnessed_tx::<Outcome, String, _>(|tx, auth| {
            if req.operator_uid == 0 || req.configured_operator_uid != Some(req.operator_uid) {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::Unauthorized,
                )));
            }

            if let Some(tomb) = load_tombstone_by_ref(tx, req.approval_ref)? {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    if tomb.state == "denied" {
                        ApprovalConsumeOutcome::Denied {
                            work_key: tomb.work_key,
                        }
                    } else {
                        ApprovalConsumeOutcome::Withdrawn {
                            work_key: tomb.work_key,
                        }
                    },
                )));
            }

            let Some(row) = load_approval_by_ref(tx, req.approval_ref)? else {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    match lookup_consumed_approval(tx, req.approval_ref)? {
                        Some((attempt_ref, work_key)) => ApprovalConsumeOutcome::AlreadyConsumed {
                            approval_ref: req.approval_ref.to_owned(),
                            work_key,
                            attempt_ref,
                        },
                        None => ApprovalConsumeOutcome::NotFound,
                    },
                )));
            };

            if row.caller_uid == req.operator_uid {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::Unauthorized,
                )));
            }

            if let Some(ref disc) = auth.clock_discontinuity {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::ClockDiscontinuity(disc.clone()),
                )));
            }

            match row.state.as_str() {
                "invalidated" => {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalConsumeOutcome::Invalidated {
                            work_key: row.work_key,
                        },
                    )));
                }
                "expired" => {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalConsumeOutcome::Expired {
                            work_key: row.work_key,
                        },
                    )));
                }
                "pending" => {}
                other => return Err(format!("invalid approval state '{other}'")),
            }

            let tx_now = req.effective_now.max(auth.clock_high_water_unix);

            if is_approval_expired_core(tx_now, row.expires_at_unix) {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'expired',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = NULL
                     WHERE approval_ref = ?2 AND state = 'pending'",
                    params![tx_now, req.approval_ref],
                )
                .map_err(|e| format!("materialize expired approval on approve: {e}"))?;
                return Ok(WitnessedAction::Commit {
                    value: Outcome::Other(ApprovalConsumeOutcome::Expired {
                        work_key: row.work_key,
                    }),
                    clock: ClockWaterUpdate::Max(tx_now),
                    attempt_ref: None,
                });
            }

            if auth.lifecycle != LifecycleState::Running {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::TargetGated {
                        status: auth.lifecycle.as_str().to_owned(),
                        detail: auth.pause_reason.clone(),
                        retry_after_secs: 5,
                        work_key: row.work_key,
                    },
                )));
            }
            if auth.binding_fp.as_deref() != Some(req.live_binding_fp)
                || auth.credential_fp != req.live_credential_fp
            {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::TargetGated {
                        status: "binding_unverified".into(),
                        detail: None,
                        retry_after_secs: 1,
                        work_key: row.work_key,
                    },
                )));
            }

            let (Some(raw_frozen), Some(dig_frozen)) = (
                row.frozen_request_json.as_deref(),
                row.frozen_request_digest.as_deref(),
            ) else {
                return Err(format!(
                    "pending approval '{}' missing frozen payload",
                    req.approval_ref
                ));
            };
            let frozen = decode_and_verify_frozen_request(raw_frozen, dig_frozen)?;

            let mut invalidation_reason: Option<&'static str> = None;
            if frozen.credential_fp != req.live_credential_fp {
                invalidation_reason = Some("credential_drift");
            } else if row.policy_digest != req.loaded_policy_digest
                || frozen.binding_fp != req.live_binding_fp
            {
                invalidation_reason = Some("policy_drift");
            }

            let mut verified_prep: Option<(PreparedRequest, Arc<RouteConfig>)> = None;
            if invalidation_reason.is_none() {
                let f = reverify_opt
                    .take()
                    .ok_or_else(|| "reverify callback exhausted".to_owned())?;
                match f(&row, &frozen)? {
                    Some(pair) => verified_prep = Some(pair),
                    None => invalidation_reason = Some("policy_drift"),
                }
            }

            let existing_work: Option<(String, String, u32, u32, Option<i64>)> = tx
                .query_row(
                    "SELECT work_id, route, current_revision, caller_uid, close_seal_seq FROM works WHERE work_key = ?1",
                    params![row.work_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(|e| format!("approve work check: {e}"))?;

            if invalidation_reason.is_none() {
                match (&frozen.prior_attempt_ref, &existing_work) {
                    (None, None) => {}
                    (Some(prior_att), Some((wid, rname, cur_rev, w_uid, close_seq))) => {
                        if wid != &frozen.work_id
                            || rname != &row.route
                            || *w_uid != row.caller_uid
                            || i64::from(*cur_rev) != frozen.revision
                            || close_seq.is_some()
                        {
                            invalidation_reason = Some("work_state_drift");
                        } else {
                            let mut atts = load_attempts_tx(tx, wid, &row.work_key, rname)?;
                            apply_failed_evidence_overlay(&mut atts, req.failed_evidence_attempts);
                            let sum = summarize_work(true, false, *cur_rev, &atts, req.limits)?;
                            let disp = evaluate_work_disposition(sum);
                            let latest_ok =
                                atts.last().is_some_and(|a| a.attempt_ref == *prior_att);
                            if disp != WorkDisposition::Eligible || !latest_ok {
                                invalidation_reason = Some("work_state_drift");
                            }
                        }
                    }
                    _ => invalidation_reason = Some("work_state_drift"),
                }
            }

            if let Some(inv_reason) = invalidation_reason {
                let tr = apply_approval_transition_core(ApprovalTransitionInputCore {
                    state: ApprovalLifecycleCore::Pending,
                    work_exists: existing_work.is_some(),
                    approval_ref_matches: true,
                    caller_matches: false,
                    expired: false,
                    operator_distinct: row.caller_uid != req.operator_uid,
                    policy_and_digest_match: false,
                    credential_matches: false,
                    allowance_ok: true,
                    risk_headroom_ok: true,
                    lifecycle_running: auth.lifecycle == LifecycleState::Running,
                    clock_discontinuity: auth.clock_discontinuity.is_some(),
                    action: ApprovalActionCore::InvalidateDrift,
                });
                if !tr.mutated {
                    return Err("drift invalidation transition guard failed".into());
                }
                tx.execute(
                    "UPDATE approvals
                     SET state = 'invalidated',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = ?2
                     WHERE approval_ref = ?3 AND state = 'pending'",
                    params![tx_now, inv_reason, req.approval_ref],
                )
                .map_err(|e| format!("invalidate drifted approval: {e}"))?;
                return Ok(WitnessedAction::Commit {
                    value: Outcome::Other(ApprovalConsumeOutcome::Invalidated {
                        work_key: row.work_key,
                    }),
                    clock: ClockWaterUpdate::Max(tx_now),
                    attempt_ref: None,
                });
            }

            let (prepared, route_arc) = verified_prep
                .ok_or_else(|| "missing verified prepared request after drift check".to_owned())?;

            if req.reconciling_works.contains(&frozen.work_id) {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::TargetGated {
                        status: "reconciliation_in_progress".into(),
                        detail: None,
                        retry_after_secs: 1,
                        work_key: row.work_key,
                    },
                )));
            }

            if let Some((status, detail)) =
                check_allowance_gate_tx(tx, auth, req.allowance, frozen.sum_debit)?
            {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::AllowanceExceeded {
                        status,
                        detail,
                        work_key: row.work_key,
                    },
                )));
            }

            let free_bytes = available_bytes(&root_path)
                .map_err(|e| format!("statvfs free disk check failed: {e}"))?;
            let disjoint_pending = count_disjoint_live_pending_tx(tx, tx_now)?;
            let occupied_keys = occupied_keys_core(
                committed_works,
                committed_disjoint_tombstones,
                disjoint_pending,
            );
            if let Some((status, detail, retry_after_secs)) = check_target_admission_gates(
                tx,
                AdmissionGateContext {
                    auth,
                    binding_fp: req.live_binding_fp,
                    limits: req.limits,
                    traffic_deferral: req.traffic_deferral,
                    free_bytes,
                    key_already_counted: true,
                    occupied_keys,
                    active_senders_at_limit: req.active_senders_at_limit,
                },
            )? {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalConsumeOutcome::TargetGated {
                        status,
                        detail,
                        retry_after_secs,
                        work_key: row.work_key,
                    },
                )));
            }

            let transition = apply_approval_transition_core(ApprovalTransitionInputCore {
                state: ApprovalLifecycleCore::Pending,
                work_exists: existing_work.is_some(),
                approval_ref_matches: true,
                caller_matches: false,
                expired: is_approval_expired_core(tx_now, row.expires_at_unix),
                operator_distinct: row.caller_uid != req.operator_uid,
                policy_and_digest_match: true,
                credential_matches: true,
                allowance_ok: true,
                risk_headroom_ok: true,
                lifecycle_running: auth.lifecycle == LifecycleState::Running,
                clock_discontinuity: auth.clock_discontinuity.is_some(),
                action: ApprovalActionCore::Approve,
            });
            if !transition.permitted_consumption {
                return Err("approval transition guard rejected consumption".into());
            }

            let deleted = tx
                .execute(
                    "DELETE FROM approvals
                     WHERE approval_ref = ?1
                       AND state = 'pending'
                       AND policy_digest = ?2
                       AND frozen_request_digest = ?3
                       AND caller_uid <> ?4
                       AND expires_at_unix > ?5",
                    params![
                        req.approval_ref,
                        req.loaded_policy_digest,
                        dig_frozen,
                        req.operator_uid,
                        tx_now
                    ],
                )
                .map_err(|e| format!("guarded approval consumption delete: {e}"))?;
            if deleted != 1 {
                return Err("guarded approval consumption affected unexpected row count".into());
            }

            let next_seq = auth
                .admission_seq
                .checked_add(1)
                .ok_or_else(|| "admission_seq overflow".to_owned())?;
            let attempt_ref = format!(
                "att-{}",
                random_uuid_v4().map_err(|e| format!("entropy: {e}"))?
            );
            let revision = u32::try_from(frozen.revision)
                .map_err(|_| format!("invalid revision {}", frozen.revision))?;
            let work_id = frozen.work_id.clone();

            let inserted_new_work = existing_work.is_none();
            if existing_work.is_some() {
                tx.execute(
                    "UPDATE works SET updated_at_unix = ?1 WHERE work_id = ?2",
                    params![tx_now, work_id],
                )
                .map_err(|e| format!("approved work touch: {e}"))?;
            } else {
                tx.execute(
                    "INSERT INTO works (
                        work_id, work_key, route, binding_fp, intent_digest, params_digest,
                        current_revision, caller_uid,
                        close_seal_seq, closed_at_unix, closed_by_uid, close_reason, close_attempt_ref,
                        action_basis, attempt_count, local_abort_count,
                        created_at_unix, updated_at_unix
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, NULL, NULL, NULL, 'admitted', 0, 0, ?9, ?9)",
                    params![
                        work_id,
                        row.work_key,
                        row.route,
                        req.live_binding_fp,
                        prepared.intent_digest,
                        prepared.params_digest,
                        revision,
                        row.caller_uid,
                        tx_now
                    ],
                )
                .map_err(|e| format!("approved work insert: {e}"))?;
            }

            let meta_json = consumed_approval_metadata_json(&row, &frozen)?;
            let idempotency_key = frozen.projection.idempotency_key;
            let attempt = insert_admitted_attempt_tx(
                tx,
                AttemptInsert {
                    attempt_ref: &attempt_ref,
                    work_id: &work_id,
                    work_key: Cow::Owned(row.work_key),
                    route: Cow::Owned(row.route),
                    revision,
                    next_seq,
                    route_snapshot_json: Cow::Owned(prepared.route_snapshot_json),
                    request_canonical_json: Cow::Owned(prepared.canonical_body),
                    resolved_path: Cow::Owned(prepared.resolved_path),
                    method: Cow::Owned(prepared.method),
                    idempotency_key,
                    policy_digest: req.loaded_policy_digest,
                    sum_debit: frozen.sum_debit,
                    approval_ref: Some(req.approval_ref),
                    approved_by_uid: Some(req.operator_uid),
                    now: tx_now,
                },
            )?;

            tx.execute(
                "INSERT INTO evidence (
                    work_id, attempt_ref, kind, value_id, source, provenance, operator_uid,
                    reason, observed_at_unix, metadata_json
                 ) VALUES (?1, ?2, 'approval_consumed', ?3, 'operator_approve', 'operator_attestation', ?4, NULL, ?5, ?6)",
                params![
                    work_id,
                    attempt_ref,
                    req.approval_ref,
                    req.operator_uid,
                    tx_now,
                    meta_json
                ],
            )
            .map_err(|e| format!("approval_consumed evidence insert: {e}"))?;

            Ok(WitnessedAction::Commit {
                value: Outcome::Admitted {
                    attempt: Box::new(attempt),
                    work_id,
                    route: route_arc,
                    wire_body: prepared.wire_body,
                    inserted_new_work,
                },
                clock: ClockWaterUpdate::Max(tx_now),
                attempt_ref: Some(attempt_ref),
            })
        });

        match res {
            Ok(Outcome::Admitted {
                attempt,
                work_id,
                route,
                wire_body,
                inserted_new_work,
            }) => {
                if inserted_new_work && let Some(ref mut n) = self.committed_works {
                    *n = n.saturating_add(1);
                }
                Ok(ApprovalConsumeOutcome::Admitted {
                    permit: Box::new(DispatchPermit::issue_after_durable_commit_and_witness(
                        *attempt,
                    )),
                    work_id,
                    route,
                    wire_body,
                })
            }
            Ok(Outcome::Other(outcome)) => Ok(outcome),
            Err(err) => {
                if matches!(err, WitnessedError::PostCommit { .. }) {
                    self.committed_works = self.count_works().ok();
                }
                Err(map_witnessed_admission_error(err))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum ApprovalConsumeOutcome {
    Admitted {
        permit: Box<DispatchPermit>,
        work_id: String,
        route: Arc<RouteConfig>,
        wire_body: Option<Vec<u8>>,
    },
    NotFound,
    AlreadyConsumed {
        approval_ref: String,
        work_key: String,
        attempt_ref: String,
    },
    Denied {
        work_key: String,
    },
    Withdrawn {
        work_key: String,
    },
    Invalidated {
        work_key: String,
    },
    Expired {
        work_key: String,
    },
    Unauthorized,
    ClockDiscontinuity(String),
    AllowanceExceeded {
        status: &'static str,
        detail: String,
        work_key: String,
    },
    TargetGated {
        status: String,
        detail: Option<String>,
        retry_after_secs: u64,
        work_key: String,
    },
}
