#![forbid(unsafe_code)]

use crate::json_strict::fingerprint_u64;
use crate::os::now_unix_secs;
use crate::policy_core::is_approval_expired_core;
use crate::route::TargetLimits;
use crate::storage::approval::{load_approval_by_work_key, load_tombstone_by_work_key};
use crate::storage::query::{load_attempt_by_ref_tx, load_attempts_tx, summarize_work};
use crate::storage::witness::{CloseoutSealInput, closeout_seal_step_digest};
use crate::storage::{
    AttemptRecord, AuthorityStore, ClockWaterUpdate, WitnessedAction, WitnessedError,
    recompute_and_update_work_projection_tx,
};
use crate::work::{
    AttemptState, Evidence, ExecutionSource, apply_evidence, evaluate_closeout_eligibility,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde_json::Value;
use std::collections::HashSet;

pub fn normalize_execution_id_str(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("execution_id must be 1..=512 non-blank UTF-8 bytes".into());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("execution_id must not contain control characters".into());
    }
    Ok(trimmed.to_owned())
}

pub fn normalize_execution_id_json(val: &Value) -> Result<String, String> {
    match val {
        Value::String(s) => normalize_execution_id_str(s),
        Value::Number(n) => normalize_execution_id_str(&n.to_string()),
        _ => Err("execution_id must be a non-null JSON string or number".into()),
    }
}

#[derive(Clone, Debug)]
pub enum EvidenceInput<'a> {
    LocalAbort,
    Uncertain,
    HttpSuccessValidated {
        receipt_fp: Option<u64>,
        receipt_json: Option<&'a str>,
    },
    HttpRefusalValidated,
    ExecutionConfirmedOperator {
        execution_id: Option<&'a str>,
    },
    ExecutionConfirmedLookup {
        execution_id: &'a str,
        receipt_fp: Option<u64>,
        receipt_json: Option<&'a str>,
    },
    NotExecuted {
        nonexec_id: &'a str,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum CloseWorkOutcome {
    Closed {
        work_key: String,
        attempt_ref: String,
        revision: u32,
        seal_seq: u64,
    },
    AlreadyClosed {
        work_key: String,
        attempt_ref: String,
        revision: u32,
    },
    NotFound,
    Refused(String),
    ClockDiscontinuity(String),
}

#[derive(Debug)]
pub(crate) enum CloseWorkError {
    StorageFault(String),
    PostCommitUncertain(String),
}

impl AuthorityStore {
    #[allow(clippy::too_many_arguments)]
    pub fn record_evidence(
        &mut self,
        attempt_ref: &str,
        input: EvidenceInput<'_>,
        source: &str,
        provenance: &str,
        operator_uid: Option<u32>,
        reason: Option<&str>,
        metadata_json: &str,
    ) -> Result<AttemptRecord, String> {
        let (evidence, raw_value_id, receipt_json, kind_str): (
            Evidence,
            Option<String>,
            Option<&str>,
            &'static str,
        ) = match input {
            EvidenceInput::LocalAbort => (Evidence::LocalAbort, None, None, "local_abort"),
            EvidenceInput::Uncertain => (Evidence::Uncertain, None, None, "uncertain"),
            EvidenceInput::HttpSuccessValidated {
                receipt_fp,
                receipt_json,
            } => {
                if let Some(raw_rcpt) = receipt_json {
                    serde_json::from_str::<Value>(raw_rcpt)
                        .map_err(|e| format!("invalid receipt_json: {e}"))?;
                }
                let fp_id = receipt_fp.map(|fp| format!("receipt_fp:{fp:016x}"));
                (
                    Evidence::HttpSuccessValidated { receipt_fp },
                    fp_id,
                    receipt_json,
                    "http_success_validated",
                )
            }
            EvidenceInput::HttpRefusalValidated => (
                Evidence::HttpRefusalValidated,
                None,
                None,
                "http_refusal_validated",
            ),
            EvidenceInput::ExecutionConfirmedOperator { execution_id } => {
                let norm = match execution_id {
                    Some(raw) => Some(normalize_execution_id_str(raw)?),
                    None => None,
                };
                let ev = Self::build_execution_confirmed_evidence(
                    norm.as_deref(),
                    None,
                    ExecutionSource::OperatorAttestation,
                );
                (ev, norm, None, "execution_confirmed")
            }
            EvidenceInput::ExecutionConfirmedLookup {
                execution_id,
                receipt_fp,
                receipt_json,
            } => {
                let norm = normalize_execution_id_str(execution_id)?;
                if let Some(raw_rcpt) = receipt_json {
                    serde_json::from_str::<Value>(raw_rcpt)
                        .map_err(|e| format!("invalid receipt_json: {e}"))?;
                }
                let ev = Self::build_execution_confirmed_evidence(
                    Some(&norm),
                    receipt_fp,
                    ExecutionSource::RouteLookup,
                );
                (ev, Some(norm), receipt_json, "execution_confirmed")
            }
            EvidenceInput::NotExecuted { nonexec_id } => {
                let norm = normalize_execution_id_str(nonexec_id)?;
                let ev = Self::build_not_executed_evidence(&norm);
                (ev, Some(norm), None, "not_executed")
            }
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("evidence txn: {e}"))?;

        let att = load_attempt_by_ref_tx(&tx, attempt_ref)?
            .ok_or_else(|| format!("attempt '{attempt_ref}' not found"))?;
        let cur_state = att.parsed_state()?;
        let route_snap = att.parsed_route_snapshot()?;
        let route_allows_lookup = route_snap.lookup.is_some();

        if matches!(
            evidence,
            Evidence::ExecutionConfirmed {
                source: ExecutionSource::RouteLookup,
                ..
            }
        ) && !route_allows_lookup
        {
            return Err("route snapshot does not authorize positive lookup".into());
        }

        let next_state = apply_evidence(cur_state, evidence, route_allows_lookup);
        let now = now_unix_secs();

        let (next_receipt_fp, next_receipt_json, next_exec_id, next_exec_src, next_nonexec) =
            match next_state {
                AttemptState::HttpSuccessValidated { receipt_fp } => (
                    receipt_fp.map(|v| v as i64),
                    att.receipt_json
                        .clone()
                        .or_else(|| receipt_json.map(str::to_owned)),
                    None,
                    None,
                    None,
                ),
                AttemptState::HttpRefusalValidated => (None, None, None, None, None),
                AttemptState::ExecutionConfirmed {
                    receipt_fp,
                    source: next_src,
                    ..
                } => {
                    let upgraded_id = match (att.execution_id.as_deref(), raw_value_id.as_deref()) {
                        (Some(cur), _) => Some(cur.to_owned()),
                        (None, Some(new)) => Some(new.to_owned()),
                        (None, None) => None,
                    };
                    (
                        receipt_fp.map(|v| v as i64),
                        att.receipt_json
                            .clone()
                            .or_else(|| receipt_json.map(str::to_owned)),
                        upgraded_id,
                        Some(next_src.as_str().to_owned()),
                        None,
                    )
                }
                AttemptState::NotExecuted { .. } => (
                    att.receipt_fp.map(|v| v as i64),
                    att.receipt_json.clone(),
                    att.execution_id.clone(),
                    att.execution_source.clone(),
                    att.nonexec_id.clone().or_else(|| raw_value_id.clone()),
                ),
                _ => (
                    att.receipt_fp.map(|v| v as i64),
                    att.receipt_json.clone(),
                    att.execution_id.clone(),
                    att.execution_source.clone(),
                    att.nonexec_id.clone(),
                ),
            };

        tx.execute(
            "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                att.work_id,
                attempt_ref,
                kind_str,
                raw_value_id,
                source,
                provenance,
                operator_uid,
                reason,
                now,
                metadata_json
            ],
        )
        .map_err(|e| format!("insert evidence: {e}"))?;

        tx.execute(
            "UPDATE attempts
             SET state = ?1, receipt_fp = ?2, receipt_json = ?3, execution_id = ?4, execution_source = ?5, nonexec_id = ?6, updated_at_unix = ?7
             WHERE attempt_ref = ?8",
            params![
                next_state.as_str(),
                next_receipt_fp,
                next_receipt_json,
                next_exec_id,
                next_exec_src,
                next_nonexec,
                now,
                attempt_ref
            ],
        )
        .map_err(|e| format!("update attempt state: {e}"))?;

        recompute_and_update_work_projection_tx(&tx, &att.work_id, now)?;

        tx.commit().map_err(|e| format!("evidence commit: {e}"))?;
        let was_unresolved = matches!(
            cur_state,
            AttemptState::OutcomeUnknown | AttemptState::Disputed
        );
        let is_unresolved = matches!(
            next_state,
            AttemptState::OutcomeUnknown | AttemptState::Disputed
        );
        if !was_unresolved && is_unresolved {
            self.committed_unresolved = self.committed_unresolved.saturating_add(1);
        } else if was_unresolved && !is_unresolved {
            self.committed_unresolved = self.committed_unresolved.saturating_sub(1);
        }
        self.note_write_committed();

        self.load_attempt_by_ref(attempt_ref)?
            .ok_or_else(|| "attempt disappeared after evidence commit".into())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn close_work_by_attempt(
        &mut self,
        attempt_ref: &str,
        also_mark_not_executed: bool,
        nonexec_id: Option<&str>,
        operator_uid: u32,
        reason: &str,
        effective_now: i64,
        limits: &TargetLimits,
        active_senders_for_work: bool,
        reconciling_work: bool,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<CloseWorkOutcome, CloseWorkError> {
        let res = self.run_witnessed_tx::<CloseWorkOutcome, String, _>(|tx, auth| {
            if let Some(ref disc) = auth.clock_discontinuity {
                return Ok(WitnessedAction::NoChange(
                    CloseWorkOutcome::ClockDiscontinuity(disc.clone()),
                ));
            }
            let tx_now = effective_now.max(auth.clock_high_water_unix);
            let Some(att) = load_attempt_by_ref_tx(tx, attempt_ref)? else {
                return Ok(WitnessedAction::NoChange(CloseWorkOutcome::NotFound));
            };
            let work_row: (u32, Option<i64>, Option<String>) = tx
                .query_row(
                    "SELECT current_revision, close_seal_seq, close_attempt_ref FROM works WHERE work_id = ?1",
                    params![att.work_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| format!("close work lookup: {e}"))?
                .ok_or_else(|| "work missing for attempt".to_owned())?;
            let (cur_rev, existing_close_seal, existing_close_att) = work_row;
            if existing_close_seal.is_some() {
                if also_mark_not_executed {
                    return Ok(WitnessedAction::NoChange(CloseWorkOutcome::Refused(
                        "work is already permanently closed".into(),
                    )));
                }
                if att.revision != cur_rev {
                    return Ok(WitnessedAction::NoChange(CloseWorkOutcome::Refused(
                        format!(
                            "attempt '{attempt_ref}' (rev {}) is not in closed revision ({cur_rev})",
                            att.revision
                        ),
                    )));
                }
                return Ok(WitnessedAction::NoChange(CloseWorkOutcome::AlreadyClosed {
                    work_key: att.work_key,
                    attempt_ref: existing_close_att.unwrap_or(att.attempt_ref),
                    revision: cur_rev,
                }));
            }
            if att.revision != cur_rev {
                return Ok(WitnessedAction::NoChange(CloseWorkOutcome::Refused(
                    format!(
                        "attempt '{attempt_ref}' (rev {}) is not in current revision ({cur_rev})",
                        att.revision
                    ),
                )));
            }
            if load_tombstone_by_work_key(tx, &att.work_key)?.is_some() {
                return Ok(WitnessedAction::NoChange(CloseWorkOutcome::Refused(
                    "work is already permanently tombstoned".into(),
                )));
            }
            let pending_approval = load_approval_by_work_key(tx, &att.work_key)?;
            let has_pending_approval = pending_approval.as_ref().is_some_and(|a| {
                a.state == "pending" && !is_approval_expired_core(tx_now, a.expires_at_unix)
            });
            let expired_pending_ref = pending_approval
                .as_ref()
                .filter(|a| {
                    a.state == "pending" && is_approval_expired_core(tx_now, a.expires_at_unix)
                })
                .map(|a| a.approval_ref.clone());
            let atts = load_attempts_tx(tx, &att.work_id, &att.work_key, &att.route)?;
            let has_failed_ev = atts
                .iter()
                .any(|a| a.state == "admitted" && failed_evidence_attempts.contains(&a.attempt_ref));

            let now = tx_now.max(now_unix_secs());
            let mut sim_atts = atts;
            let validated_ne_id = if also_mark_not_executed {
                let cur_state = att.parsed_state()?;
                if !matches!(cur_state, AttemptState::OutcomeUnknown) {
                    return Ok(WitnessedAction::NoChange(CloseWorkOutcome::Refused(
                        format!(
                            "attempt '{attempt_ref}' state '{}' cannot be attested --not-executed --close (must be outcome_unknown)",
                            att.state
                        ),
                    )));
                }
                let raw_ne = nonexec_id.ok_or_else(|| "missing nonexec_id".to_owned())?;
                let ne_id = normalize_execution_id_str(raw_ne)?;
                let ne_ev = Self::build_not_executed_evidence(&ne_id);
                let next_att_state = apply_evidence(cur_state, ne_ev, false);
                if !matches!(next_att_state, AttemptState::NotExecuted { .. }) {
                    return Ok(WitnessedAction::NoChange(CloseWorkOutcome::Refused(
                        "not_executed transition produced contradictory state".into(),
                    )));
                }
                for a in &mut sim_atts {
                    if a.attempt_ref == attempt_ref {
                        a.state = "not_executed".to_owned();
                        a.nonexec_id = Some(ne_id.clone());
                    }
                }
                Some(ne_id)
            } else {
                None
            };

            let summary = summarize_work(true, false, cur_rev, &sim_atts, limits)?;
            if !evaluate_closeout_eligibility(
                summary,
                false,
                has_pending_approval,
                active_senders_for_work,
                reconciling_work,
                has_failed_ev,
            ) {
                return Ok(WitnessedAction::NoChange(CloseWorkOutcome::Refused(
                    "work is not eligible for closeout (requires current confirmed not_executed or exclusively aborted_local revision with no pending approval, live sender, or conflicting evidence)".into(),
                )));
            }

            if let Some(exp_ref) = expired_pending_ref {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'expired',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1
                     WHERE approval_ref = ?2 AND state = 'pending'",
                    params![now, exp_ref],
                )
                .map_err(|e| format!("materialize expired approval on closeout: {e}"))?;
            }

            if let Some(ne_id) = validated_ne_id {
                tx.execute(
                    "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                     VALUES (?1, ?2, 'not_executed', ?3, 'operator_resolve', 'operator_attestation', ?4, ?5, ?6, '{}')",
                    params![att.work_id, attempt_ref, ne_id, operator_uid, reason, now],
                )
                .map_err(|e| format!("insert not_executed evidence for close: {e}"))?;
                tx.execute(
                    "UPDATE attempts SET state = 'not_executed', nonexec_id = ?1, updated_at_unix = ?2 WHERE attempt_ref = ?3",
                    params![ne_id, now, attempt_ref],
                )
                .map_err(|e| format!("update attempt not_executed for close: {e}"))?;
            }

            let next_seal_seq = auth
                .seal_seq
                .checked_add(1)
                .ok_or_else(|| "seal_seq overflow".to_owned())?;
            let next_seal_seq_i64 =
                i64::try_from(next_seal_seq).map_err(|_| "seal_seq exceeds i64::MAX".to_owned())?;
            let next_commitment = closeout_seal_step_digest(
                &auth.seal_commitment,
                &CloseoutSealInput {
                    seal_seq: next_seal_seq,
                    work_id: &att.work_id,
                    work_key: &att.work_key,
                    closed_at_unix: now,
                    closed_by_uid: operator_uid,
                    close_reason: reason,
                    close_attempt_ref: attempt_ref,
                },
            );

            let prev_seal_seq_i64 = i64::try_from(auth.seal_seq)
                .map_err(|_| "seal_seq exceeds i64::MAX".to_owned())?;
            let seal_changed = tx
                .execute(
                    "UPDATE authority SET seal_seq = ?1, seal_commitment = ?2 WHERE id = 1 AND seal_seq = ?3",
                    params![next_seal_seq_i64, next_commitment, prev_seal_seq_i64],
                )
                .map_err(|e| format!("advance closeout seal commitment: {e}"))?;
            if seal_changed != 1 {
                return Err(format!(
                    "closeout seal commitment update affected {seal_changed} rows"
                ));
            }

            tx.execute(
                "UPDATE works
                 SET close_seal_seq = ?1, closed_at_unix = ?2, closed_by_uid = ?3,
                     close_reason = ?4, close_attempt_ref = ?5, updated_at_unix = ?2
                 WHERE work_id = ?6 AND close_seal_seq IS NULL",
                params![
                    next_seal_seq_i64,
                    now,
                    operator_uid,
                    reason,
                    attempt_ref,
                    att.work_id
                ],
            )
            .map_err(|e| format!("update work closeout seal: {e}"))?;

            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, 'work_closed', NULL, 'operator_close', 'operator_attestation', ?3, ?4, ?5, '{}')",
                params![att.work_id, attempt_ref, operator_uid, reason, now],
            )
            .map_err(|e| format!("insert closeout evidence: {e}"))?;

            recompute_and_update_work_projection_tx(tx, &att.work_id, now)?;

            Ok(WitnessedAction::Commit {
                value: CloseWorkOutcome::Closed {
                    work_key: att.work_key,
                    attempt_ref: att.attempt_ref,
                    revision: cur_rev,
                    seal_seq: next_seal_seq,
                },
                clock: ClockWaterUpdate::Max(now),
                attempt_ref: None,
            })
        });

        match res {
            Ok(outcome) => {
                if also_mark_not_executed && matches!(outcome, CloseWorkOutcome::Closed { .. }) {
                    self.committed_unresolved = self.committed_unresolved.saturating_sub(1);
                }
                Ok(outcome)
            }
            Err(WitnessedError::PreCommit(m)) | Err(WitnessedError::Continuity(m)) => {
                Err(CloseWorkError::StorageFault(m))
            }
            Err(WitnessedError::PostCommit { detail, .. }) => {
                self.committed_unresolved = self
                    .count_unresolved_unknowns()
                    .unwrap_or(self.committed_unresolved);
                Err(CloseWorkError::PostCommitUncertain(detail))
            }
        }
    }

    pub fn try_reserve_lookup(
        &mut self,
        attempt_ref: &str,
        max_lookups: u32,
    ) -> Result<bool, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("lookup reserve txn: {e}"))?;
        let changed = tx
            .execute(
                "UPDATE attempts SET lookup_count = lookup_count + 1, updated_at_unix = ?1
                 WHERE attempt_ref = ?2 AND lookup_count < ?3",
                params![now_unix_secs(), attempt_ref, max_lookups],
            )
            .map_err(|e| format!("lookup reserve update: {e}"))?;
        tx.commit()
            .map_err(|e| format!("lookup reserve commit: {e}"))?;
        if changed == 1 {
            self.note_write_committed();
        }
        Ok(changed == 1)
    }

    pub fn build_execution_confirmed_evidence(
        canonical_execution_id: Option<&str>,
        receipt_fp: Option<u64>,
        source: ExecutionSource,
    ) -> Evidence {
        Evidence::ExecutionConfirmed {
            execution_id: canonical_execution_id
                .map(|id| fingerprint_u64("spent.exec.v1", id.as_bytes())),
            receipt_fp,
            source,
        }
    }

    pub fn build_not_executed_evidence(nonexec_id: &str) -> Evidence {
        Evidence::NotExecuted {
            nonexec_id: fingerprint_u64("spent.nonexec.v1", nonexec_id.as_bytes()),
        }
    }
}
