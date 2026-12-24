#![forbid(unsafe_code)]

use crate::os::{available_bytes, now_unix_secs, random_uuid_v4};
use crate::route::{PreparedRequest, RouteConfig, TargetLimits, derive_idempotency_key};
use crate::storage::query::{load_attempts_tx, summarize_work};
use crate::storage::witness::write_witness_atomic;
use crate::storage::{
    AdmissionDecision, AdmissionError, AttemptRecord, AuthorityRow, AuthorityStore, LifecycleState,
    ReplacementError, WITNESS_SCHEMA_VERSION, WitnessRecord,
};
use crate::work::{AttemptStateKind, WorkDisposition, evaluate_work_disposition};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::HashSet;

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

struct AdmissionGateContext<'a> {
    auth: &'a AuthorityRow,
    binding_fp: &'a str,
    limits: &'a TargetLimits,
    traffic_deferral: Option<(u64, String)>,
    free_bytes: u64,
    check_new_work_capacity: bool,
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
    let unresolved: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM attempts WHERE state IN ('unknown', 'disputed')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("count unresolved: {e}"))?;
    let unresolved = u32::try_from(unresolved)
        .map_err(|_| format!("invalid unresolved attempt count: {unresolved}"))?;
    if unresolved >= ctx.limits.max_unresolved_attempts {
        return Ok(Some(("max_unresolved_attempts_reached".into(), None, 30)));
    }
    if ctx.check_new_work_capacity {
        let total_works: i64 = tx
            .query_row("SELECT COUNT(*) FROM works", [], |r| r.get(0))
            .map_err(|e| format!("count works: {e}"))?;
        let total_works =
            u64::try_from(total_works).map_err(|_| format!("invalid work count: {total_works}"))?;
        if total_works >= ctx.limits.max_work_keys {
            return Ok(Some(("max_work_keys_reached".into(), None, 60)));
        }
    }
    if ctx.free_bytes < ctx.limits.min_free_disk_bytes {
        return Ok(Some(("insufficient_free_disk_reserve".into(), None, 60)));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn insert_admitted_attempt_tx(
    tx: &Transaction<'_>,
    attempt_ref: &str,
    work_id: &str,
    intent_revision: u32,
    next_seq: u64,
    prepared: &PreparedRequest,
    idempotency_key: Option<&str>,
    now: i64,
) -> Result<(), String> {
    tx.execute(
        "UPDATE authority SET dispatch_seq = ?1 WHERE id = 1",
        params![next_seq],
    )
    .map_err(|e| format!("dispatch_seq advance: {e}"))?;

    tx.execute(
        "INSERT INTO attempts (
            attempt_ref, work_id, intent_revision, dispatch_seq, state,
            route_snapshot_json, request_canonical_json, resolved_path, method,
            idempotency_key, receipt_fp, receipt_json, acceptance_id, nonexec_id,
            lookup_count, created_at_unix, updated_at_unix
         ) VALUES (?1, ?2, ?3, ?4, 'admitted', ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL, NULL, 0, ?10, ?10)",
        params![
            attempt_ref,
            work_id,
            intent_revision,
            next_seq,
            prepared.route_snapshot_json,
            prepared.canonical_body,
            prepared.resolved_path,
            prepared.method,
            idempotency_key,
            now
        ],
    )
    .map_err(|e| format!("attempt insert: {e}"))?;
    Ok(())
}

impl AuthorityStore {
    #[allow(clippy::too_many_arguments)]
    pub fn admit_ordinary_mutation(
        &mut self,
        work_key: &str,
        caller_uid: u32,
        binding_fp: &str,
        prepared: &PreparedRequest,
        route: &RouteConfig,
        limits: &TargetLimits,
        traffic_deferral: Option<(u64, String)>,
        active_senders_at_limit: bool,
        reconciling_works: &HashSet<String>,
    ) -> Result<AdmissionDecision, AdmissionError> {
        let auth = self
            .verify_continuity()
            .map_err(AdmissionError::PreCommit)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| AdmissionError::PreCommit(format!("admission txn: {e}")))?;

        let existing: Option<(String, String, String, String, u32, u32)> = tx
            .query_row(
                "SELECT work_id, route_name, binding_fp, intent_digest, current_revision, revisions_used
                 FROM works WHERE work_key = ?1",
                params![work_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(|e| AdmissionError::PreCommit(format!("work lookup: {e}")))?;

        let (summary, work_id_opt, attempts_for_work) = if let Some((
            wid,
            ref rname,
            ref bfp,
            ref idig,
            cur_rev,
            revs_used,
        )) = existing
        {
            if rname != &prepared.route_name || bfp != binding_fp || idig != &prepared.intent_digest
            {
                return Ok(AdmissionDecision::WorkBindingConflict(format!(
                    "work_key '{work_key}' already bound to route '{rname}' with different binding or intent; inspect the original work before changing intent"
                )));
            }
            let atts =
                load_attempts_tx(&tx, &wid, work_key, rname).map_err(AdmissionError::PreCommit)?;
            let sum = summarize_work(true, cur_rev, revs_used, &atts, limits)
                .map_err(AdmissionError::PreCommit)?;
            (sum, Some((wid, cur_rev)), atts)
        } else {
            let sum =
                summarize_work(false, 0, 0, &[], limits).map_err(AdmissionError::PreCommit)?;
            (sum, None, Vec::new())
        };

        let disposition = evaluate_work_disposition(summary);

        if matches!(
            disposition,
            WorkDisposition::Accepted | WorkDisposition::DispatchedUnverified
        ) {
            let winning = attempts_for_work
                .into_iter()
                .rev()
                .find(|a| {
                    a.state == "accepted"
                        || (disposition == WorkDisposition::DispatchedUnverified
                            && a.state == "dispatched_unverified")
                })
                .ok_or_else(|| {
                    AdmissionError::PreCommit("missing positive attempt for settled work".into())
                })?;
            return Ok(AdmissionDecision::ReplayedSuccess {
                disposition,
                attempt: winning,
            });
        }

        if !crate::work::permits_ordinary_admission(disposition) {
            return Ok(AdmissionDecision::BlockedDisposition {
                disposition,
                latest_attempt: attempts_for_work.into_iter().last(),
            });
        }

        if let Some((ref wid, _)) = work_id_opt
            && reconciling_works.contains(wid)
        {
            return Ok(AdmissionDecision::TargetGated {
                status: "reconciliation_in_progress".into(),
                detail: None,
                retry_after_secs: 1,
            });
        }

        let free_bytes = available_bytes(&self.root_path).map_err(|e| {
            AdmissionError::PreCommit(format!("statvfs free disk check failed: {e}"))
        })?;

        if let Some((status, detail, retry_after_secs)) = check_target_admission_gates(
            &tx,
            AdmissionGateContext {
                auth: &auth,
                binding_fp,
                limits,
                traffic_deferral,
                free_bytes,
                check_new_work_capacity: work_id_opt.is_none(),
                active_senders_at_limit,
            },
        )
        .map_err(AdmissionError::PreCommit)?
        {
            return Ok(AdmissionDecision::TargetGated {
                status,
                detail,
                retry_after_secs,
            });
        }

        let now = now_unix_secs();
        let next_seq = auth
            .dispatch_seq
            .checked_add(1)
            .ok_or_else(|| AdmissionError::PreCommit("dispatch_seq overflow".into()))?;
        let attempt_ref = format!(
            "att-{}",
            random_uuid_v4().map_err(|e| AdmissionError::PreCommit(format!("entropy: {e}")))?
        );

        let (work_id, intent_revision) = match work_id_opt {
            Some((wid, rev)) => {
                tx.execute(
                    "UPDATE works SET updated_at_unix = ?1 WHERE work_id = ?2",
                    params![now, wid],
                )
                .map_err(|e| AdmissionError::PreCommit(format!("work touch: {e}")))?;
                (wid, rev)
            }
            None => {
                let wid = format!(
                    "wrk-{}",
                    random_uuid_v4()
                        .map_err(|e| AdmissionError::PreCommit(format!("entropy: {e}")))?
                );
                tx.execute(
                    "INSERT INTO works (
                        work_id, work_key, route_name, binding_fp, intent_digest,
                        current_revision, revisions_used, caller_uid, created_at_unix, updated_at_unix
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, ?6, ?7, ?7)",
                    params![
                        wid,
                        work_key,
                        prepared.route_name,
                        binding_fp,
                        prepared.intent_digest,
                        caller_uid,
                        now
                    ],
                )
                .map_err(|e| AdmissionError::PreCommit(format!("work insert: {e}")))?;
                (wid, 0)
            }
        };

        let idempotency_key = route
            .idempotency_key_header
            .as_ref()
            .map(|_| derive_idempotency_key(&auth.authority_uuid, &work_id, intent_revision));

        insert_admitted_attempt_tx(
            &tx,
            &attempt_ref,
            &work_id,
            intent_revision,
            next_seq,
            prepared,
            idempotency_key.as_deref(),
            now,
        )
        .map_err(AdmissionError::PreCommit)?;

        tx.commit()
            .map_err(|e| AdmissionError::PostCommitWitnessFailed {
                attempt_ref: attempt_ref.clone(),
                message: format!("admission commit: {e}"),
            })?;

        write_witness_atomic(
            &self.anchor_dir,
            &self.witness_filename,
            &WitnessRecord {
                schema: WITNESS_SCHEMA_VERSION,
                authority_uuid: auth.authority_uuid,
                dispatch_seq: next_seq,
            },
        )
        .map_err(|message| AdmissionError::PostCommitWitnessFailed {
            attempt_ref: attempt_ref.clone(),
            message,
        })?;
        self.note_write_committed();

        let attempt = AttemptRecord {
            attempt_ref,
            work_id: work_id.clone(),
            work_key: work_key.to_owned(),
            route_name: prepared.route_name.clone(),
            intent_revision,
            dispatch_seq: next_seq,
            state: "admitted".into(),
            route_snapshot_json: prepared.route_snapshot_json.clone(),
            request_canonical_json: prepared.canonical_body.clone(),
            resolved_path: prepared.resolved_path.clone(),
            method: prepared.method.clone(),
            idempotency_key,
            receipt_fp: None,
            receipt_json: None,
            acceptance_id: None,
            nonexec_id: None,
            lookup_count: 0,
            created_at_unix: now,
            updated_at_unix: now,
        };

        Ok(AdmissionDecision::Admitted {
            permit: DispatchPermit::issue_after_durable_commit_and_witness(attempt),
            work_id,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn admit_operator_replacement(
        &mut self,
        prior_attempt_ref: &str,
        operator_uid: u32,
        binding_fp: &str,
        prepared: &PreparedRequest,
        route: &RouteConfig,
        limits: &TargetLimits,
        traffic_deferral: Option<(u64, String)>,
        active_senders_at_limit: bool,
    ) -> Result<AdmissionDecision, ReplacementError> {
        let auth =
            self.verify_continuity()
                .map_err(|message| ReplacementError::PostCommitUncertain {
                    attempt_ref: None,
                    message,
                })?;
        let free_bytes = available_bytes(&self.root_path).map_err(|e| {
            ReplacementError::Refused(format!("statvfs free disk check failed: {e}"))
        })?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplacementError::Refused(format!("replacement txn: {e}")))?;

        let (work_id, work_key, route_name, cur_rev, revs_used, prior_state, prior_rev): (
            String,
            String,
            String,
            u32,
            u32,
            String,
            u32,
        ) = tx
            .query_row(
                "SELECT w.work_id, w.work_key, w.route_name, w.current_revision, w.revisions_used, a.state, a.intent_revision
                 FROM attempts a JOIN works w ON a.work_id = w.work_id
                 WHERE a.attempt_ref = ?1",
                params![prior_attempt_ref],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| ReplacementError::Refused(format!("lookup attempt for replace: {e}")))?
            .ok_or_else(|| {
                ReplacementError::Refused(format!("attempt '{prior_attempt_ref}' not found"))
            })?;

        let parsed_prior = AttemptStateKind::parse(&prior_state).map_err(|message| {
            ReplacementError::PostCommitUncertain {
                attempt_ref: None,
                message,
            }
        })?;
        if prior_rev != cur_rev || parsed_prior != AttemptStateKind::NotExecuted {
            return Err(ReplacementError::Refused(format!(
                "stale_attempt_for_replace: attempt '{prior_attempt_ref}' (rev {prior_rev}, state '{prior_state}') is not the current revision ({cur_rev}) not_executed attempt"
            )));
        }

        if route_name != prepared.route_name {
            return Err(ReplacementError::Refused(format!(
                "replacement route mismatch: work bound to '{route_name}', got '{}'",
                prepared.route_name
            )));
        }

        let atts = load_attempts_tx(&tx, &work_id, &work_key, &route_name).map_err(|message| {
            ReplacementError::PostCommitUncertain {
                attempt_ref: None,
                message,
            }
        })?;
        let summary =
            summarize_work(true, cur_rev, revs_used, &atts, limits).map_err(|message| {
                ReplacementError::PostCommitUncertain {
                    attempt_ref: None,
                    message,
                }
            })?;
        let disposition = evaluate_work_disposition(summary);

        if !crate::work::permits_replacement_admission(disposition, true) {
            return Ok(AdmissionDecision::BlockedDisposition {
                disposition,
                latest_attempt: atts.into_iter().last(),
            });
        }

        if let Some((status, detail, retry_after_secs)) = check_target_admission_gates(
            &tx,
            AdmissionGateContext {
                auth: &auth,
                binding_fp,
                limits,
                traffic_deferral,
                free_bytes,
                check_new_work_capacity: false,
                active_senders_at_limit,
            },
        )
        .map_err(ReplacementError::Refused)?
        {
            return Ok(AdmissionDecision::TargetGated {
                status,
                detail,
                retry_after_secs,
            });
        }

        let now = now_unix_secs();
        let next_seq = auth
            .dispatch_seq
            .checked_add(1)
            .ok_or_else(|| ReplacementError::Refused("dispatch_seq overflow".to_owned()))?;
        let next_rev = cur_rev
            .checked_add(1)
            .ok_or_else(|| ReplacementError::Refused("intent_revision overflow".to_owned()))?;
        let next_revs_used = revs_used.saturating_add(1);
        let attempt_ref = format!(
            "att-{}",
            random_uuid_v4().map_err(|e| ReplacementError::Refused(format!("entropy: {e}")))?
        );

        let idempotency_key = route
            .idempotency_key_header
            .as_ref()
            .map(|_| derive_idempotency_key(&auth.authority_uuid, &work_id, next_rev));

        tx.execute(
            "UPDATE works
             SET binding_fp = ?1, intent_digest = ?2, current_revision = ?3,
                 revisions_used = ?4, updated_at_unix = ?5
             WHERE work_id = ?6",
            params![
                binding_fp,
                prepared.intent_digest,
                next_rev,
                next_revs_used,
                now,
                work_id
            ],
        )
        .map_err(|e| ReplacementError::Refused(format!("work replacement update: {e}")))?;

        insert_admitted_attempt_tx(
            &tx,
            &attempt_ref,
            &work_id,
            next_rev,
            next_seq,
            prepared,
            idempotency_key.as_deref(),
            now,
        )
        .map_err(ReplacementError::Refused)?;

        tx.execute(
            "INSERT INTO evidence (attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
             VALUES (?1, 'replacement_admitted', ?2, 'operator_replace', 'operator_attestation', ?3, 'operator_confirmed_replacement', ?4, '{}')",
            params![prior_attempt_ref, attempt_ref, operator_uid, now],
        )
        .map_err(|e| ReplacementError::Refused(format!("replacement audit insert: {e}")))?;

        tx.commit()
            .map_err(|e| ReplacementError::PostCommitUncertain {
                attempt_ref: Some(attempt_ref.clone()),
                message: format!("replacement commit: {e}"),
            })?;

        write_witness_atomic(
            &self.anchor_dir,
            &self.witness_filename,
            &WitnessRecord {
                schema: WITNESS_SCHEMA_VERSION,
                authority_uuid: auth.authority_uuid,
                dispatch_seq: next_seq,
            },
        )
        .map_err(|message| ReplacementError::PostCommitUncertain {
            attempt_ref: Some(attempt_ref.clone()),
            message,
        })?;
        self.note_write_committed();

        let attempt = AttemptRecord {
            attempt_ref,
            work_id: work_id.clone(),
            work_key,
            route_name,
            intent_revision: next_rev,
            dispatch_seq: next_seq,
            state: "admitted".into(),
            route_snapshot_json: prepared.route_snapshot_json.clone(),
            request_canonical_json: prepared.canonical_body.clone(),
            resolved_path: prepared.resolved_path.clone(),
            method: prepared.method.clone(),
            idempotency_key,
            receipt_fp: None,
            receipt_json: None,
            acceptance_id: None,
            nonexec_id: None,
            lookup_count: 0,
            created_at_unix: now,
            updated_at_unix: now,
        };

        Ok(AdmissionDecision::Admitted {
            permit: DispatchPermit::issue_after_durable_commit_and_witness(attempt),
            work_id,
        })
    }
}
