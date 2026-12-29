#![forbid(unsafe_code)]

use crate::cursor::ListCursorKey;
use crate::ipc::{MAX_LIST_LIMIT, MIN_LIST_LIMIT, NextAction, next_action_for_disposition};
use crate::route::{RouteConfig, TargetLimits};
use crate::storage::approval::decode_and_verify_frozen_request;
use crate::storage::{AttemptRecord, AuthorityStore, EvidenceRow};
use crate::work::{
    ActionBasis, AttemptStateKind, HealthActionBucket, PhaseADecisionCore, WorkDisposition,
    WorkSummary, empty_work_summary, evaluate_action_bucket_from_basis,
    evaluate_phase_a_precedence, evaluate_work_disposition, fold_attempt_into_summary,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Serialize)]
pub struct AttemptView {
    pub attempt_ref: String,
    pub revision: u32,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sum_debit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by_uid: Option<u32>,
    pub lookup_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup_remaining: Option<u32>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

impl AttemptView {
    pub fn try_from_record(
        a: &AttemptRecord,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Self, String> {
        Self::try_from_record_inner(a, failed_evidence_attempts, false)
    }

    pub fn try_from_admin_record(
        a: &AttemptRecord,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Self, String> {
        Self::try_from_record_inner(a, failed_evidence_attempts, true)
    }

    fn try_from_record_inner(
        a: &AttemptRecord,
        failed_evidence_attempts: &HashSet<String>,
        include_admin_provenance: bool,
    ) -> Result<Self, String> {
        let receipt = match a.receipt_json.as_deref() {
            Some(s) => Some(
                serde_json::from_str::<Value>(s)
                    .map_err(|e| format!("corrupt receipt_json for '{}': {e}", a.attempt_ref))?,
            ),
            None => None,
        };
        let lookup_remaining = if include_admin_provenance {
            let snap: RouteConfig = serde_json::from_str(&a.route_snapshot_json)
                .map_err(|e| format!("corrupt route_snapshot_json for '{}': {e}", a.attempt_ref))?;
            snap.lookup
                .map(|lk| lk.max_lookups.saturating_sub(a.lookup_count))
        } else {
            None
        };
        let state = if a.state == "admitted" && failed_evidence_attempts.contains(&a.attempt_ref) {
            "outcome_unknown".to_owned()
        } else {
            a.state.clone()
        };
        Ok(Self {
            attempt_ref: a.attempt_ref.clone(),
            revision: a.revision,
            state,
            receipt,
            execution_id: a.execution_id.clone(),
            execution_source: a.execution_source.clone(),
            admission_seq: include_admin_provenance.then_some(a.admission_seq),
            sum_debit: include_admin_provenance.then_some(a.sum_debit),
            approval_ref: include_admin_provenance
                .then(|| a.approval_ref.clone())
                .flatten(),
            approved_by_uid: include_admin_provenance
                .then_some(a.approved_by_uid)
                .flatten(),
            lookup_count: a.lookup_count,
            lookup_remaining,
            created_at_unix: a.created_at_unix,
            updated_at_unix: a.updated_at_unix,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct EvidenceView {
    pub id: i64,
    pub attempt_ref: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_id: Option<String>,
    pub source: String,
    pub provenance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub observed_at_unix: i64,
    pub metadata: Value,
}

impl EvidenceView {
    fn from_row(r: EvidenceRow) -> Self {
        let metadata = serde_json::from_str::<Value>(&r.metadata_json)
            .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
        Self {
            id: r.id,
            attempt_ref: r.attempt_ref,
            kind: r.kind,
            value_id: r.value_id,
            source: r.source,
            provenance: r.provenance,
            operator_uid: r.operator_uid,
            reason: r.reason,
            observed_at_unix: r.observed_at_unix,
            metadata,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentWorkView {
    pub work_key: String,
    pub route: String,
    pub revision: u32,
    pub disposition: String,
    pub next: NextAction,
    pub attempts: Vec<AttemptView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AdminWorkView {
    pub work_key: String,
    pub route: String,
    pub revision: u32,
    pub caller_uid: u32,
    pub disposition: String,
    pub next: NextAction,
    pub attempts: Vec<AttemptView>,
    pub evidence: Vec<EvidenceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_more_evidence: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkListItem {
    pub kind: &'static str,
    #[serde(skip_serializing)]
    pub work_id: String,
    pub work_key: String,
    pub route: String,
    pub revision: u32,
    pub disposition: String,
    pub next: NextAction,
    pub updated_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_bucket: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_attempt_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_approval_ref: Option<String>,
}

pub(crate) struct PagedListResult {
    pub items: Vec<Value>,
    pub keys: Vec<ListCursorKey>,
    pub has_more: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkActionCounts {
    pub unresolved_works: u64,
    pub replacement_required: u64,
    pub blocked_works: u64,
    pub in_flight: u64,
    pub retryable_works: u64,
}

impl WorkActionCounts {
    pub fn record(&mut self, bucket: Option<HealthActionBucket>) {
        match bucket {
            Some(HealthActionBucket::UnresolvedWorks) => {
                self.unresolved_works = self.unresolved_works.saturating_add(1);
            }
            Some(HealthActionBucket::ReplacementRequired) => {
                self.replacement_required = self.replacement_required.saturating_add(1);
            }
            Some(HealthActionBucket::BlockedWorks) => {
                self.blocked_works = self.blocked_works.saturating_add(1);
            }
            Some(HealthActionBucket::InFlight) => {
                self.in_flight = self.in_flight.saturating_add(1);
            }
            Some(HealthActionBucket::RetryableWorks) => {
                self.retryable_works = self.retryable_works.saturating_add(1);
            }
            None => {}
        }
    }

    pub fn remove(&mut self, bucket: Option<HealthActionBucket>) {
        match bucket {
            Some(HealthActionBucket::UnresolvedWorks) => {
                self.unresolved_works = self.unresolved_works.saturating_sub(1);
            }
            Some(HealthActionBucket::ReplacementRequired) => {
                self.replacement_required = self.replacement_required.saturating_sub(1);
            }
            Some(HealthActionBucket::BlockedWorks) => {
                self.blocked_works = self.blocked_works.saturating_sub(1);
            }
            Some(HealthActionBucket::InFlight) => {
                self.in_flight = self.in_flight.saturating_sub(1);
            }
            Some(HealthActionBucket::RetryableWorks) => {
                self.retryable_works = self.retryable_works.saturating_sub(1);
            }
            None => {}
        }
    }

    pub fn transition(&mut self, from: Option<HealthActionBucket>, to: Option<HealthActionBucket>) {
        if from != to {
            self.remove(from);
            self.record(to);
        }
    }
}

pub(crate) enum PhaseAWork {
    Unseen,
    Unauthorized,
    WorkBindingConflict(String),
    Settled {
        disposition: WorkDisposition,
        attempt_ref: String,
        revision: u32,
        receipt: Option<Value>,
        execution_id: Option<String>,
        execution_source: Option<String>,
    },
    Refused {
        attempt_ref: String,
        revision: u32,
    },
    InFlight {
        attempt_ref: Option<String>,
        revision: Option<u32>,
    },
    Blocked {
        disposition: WorkDisposition,
        attempt_ref: Option<String>,
        revision: Option<u32>,
    },
    Eligible {
        work_id: String,
        current_revision: u32,
        binding_fp: String,
        intent_digest: String,
        latest_attempt_ref: Option<String>,
    },
}

impl AuthorityStore {
    pub fn load_attempt_by_ref(&self, attempt_ref: &str) -> Result<Option<AttemptRecord>, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("read txn: {e}"))?;
        load_attempt_by_ref_tx(&tx, attempt_ref)
    }

    pub fn inspect_work_disposition(
        &self,
        work_key: &str,
        limits: &TargetLimits,
    ) -> Result<Option<String>, String> {
        let row: Option<(String, u32, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT work_id, current_revision, close_seal_seq FROM works WHERE work_key = ?1",
                params![work_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("inspect disposition query: {e}"))?;
        let Some((work_id, current_revision, close_seq)) = row else {
            return Ok(None);
        };
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("inspect disposition txn: {e}"))?;
        let summary =
            summarize_work_light_tx(&tx, &work_id, close_seq.is_some(), current_revision, limits)?;
        Ok(Some(evaluate_work_disposition(summary).as_str().to_owned()))
    }

    pub(crate) fn compute_work_action_counts(
        &self,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<WorkActionCounts, String> {
        let mut failed_works: HashSet<String> = HashSet::new();
        for att_ref in failed_evidence_attempts {
            if let Some(wid) = self
                .conn
                .query_row(
                    "SELECT work_id FROM attempts WHERE attempt_ref = ?1 AND state = 'admitted'",
                    params![att_ref],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| format!("action counts failed overlay lookup: {e}"))?
            {
                failed_works.insert(wid);
            }
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT work_id, action_basis, current_revision, attempt_count, local_abort_count
                 FROM works
                 WHERE action_basis IN ('unresolved', 'admitted', 'after_local_abort', 'after_not_executed')",
            )
            .map_err(|e| format!("action counts query prepare: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("action counts query: {e}"))?;
        let mut counts = WorkActionCounts::default();
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("action counts next: {e}"))?
        {
            let wid: String = r.get(0).map_err(|e| format!("ac wid: {e}"))?;
            let basis_str: String = r.get(1).map_err(|e| format!("ac basis: {e}"))?;
            let cur_rev: u32 = r.get(2).map_err(|e| format!("ac rev: {e}"))?;
            let att_cnt: u32 = r.get(3).map_err(|e| format!("ac att: {e}"))?;
            let abort_cnt: u32 = r.get(4).map_err(|e| format!("ac abort: {e}"))?;
            let basis = ActionBasis::parse(&basis_str)?;
            let bucket = evaluate_action_bucket_from_basis(
                basis,
                cur_rev.saturating_add(1),
                att_cnt,
                abort_cnt,
                failed_works.contains(&wid),
                limits.max_attempts_per_work,
                limits.max_revisions_per_work,
                limits.max_local_aborts_per_revision,
            );
            counts.record(bucket);
        }
        Ok(counts)
    }

    pub(crate) fn work_action_bucket_by_id(
        &self,
        work_id: &str,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<HealthActionBucket>, String> {
        let row: Option<(String, u32, u32, u32)> = self
            .conn
            .query_row(
                "SELECT action_basis, current_revision, attempt_count, local_abort_count
                 FROM works WHERE work_id = ?1",
                params![work_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("work bucket by id query: {e}"))?;
        let Some((basis_str, cur_rev, att_cnt, abort_cnt)) = row else {
            return Ok(None);
        };
        let has_failed_overlay = if failed_evidence_attempts.is_empty() {
            false
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT attempt_ref FROM attempts WHERE work_id = ?1 AND state = 'admitted'",
                )
                .map_err(|e| format!("work bucket failed overlay prepare: {e}"))?;
            let mut rows = stmt
                .query(params![work_id])
                .map_err(|e| format!("work bucket failed overlay query: {e}"))?;
            let mut found = false;
            while let Some(r) = rows
                .next()
                .map_err(|e| format!("work bucket failed overlay next: {e}"))?
            {
                let aref: String = r.get(0).map_err(|e| format!("work bucket aref: {e}"))?;
                if failed_evidence_attempts.contains(&aref) {
                    found = true;
                    break;
                }
            }
            found
        };
        let basis = ActionBasis::parse(&basis_str)?;
        Ok(evaluate_action_bucket_from_basis(
            basis,
            cur_rev.saturating_add(1),
            att_cnt,
            abort_cnt,
            has_failed_overlay,
            limits.max_attempts_per_work,
            limits.max_revisions_per_work,
            limits.max_local_aborts_per_revision,
        ))
    }

    pub(crate) fn work_action_bucket_by_key(
        &self,
        work_key: &str,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<HealthActionBucket>, String> {
        let wid: Option<String> = self
            .conn
            .query_row(
                "SELECT work_id FROM works WHERE work_key = ?1",
                params![work_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("work bucket by key lookup: {e}"))?;
        match wid {
            Some(id) => self.work_action_bucket_by_id(&id, limits, failed_evidence_attempts),
            None => Ok(None),
        }
    }

    pub(crate) fn work_action_bucket_by_attempt_ref(
        &self,
        attempt_ref: &str,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<HealthActionBucket>, String> {
        let wid: Option<String> = self
            .conn
            .query_row(
                "SELECT work_id FROM attempts WHERE attempt_ref = ?1",
                params![attempt_ref],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("work bucket by attempt lookup: {e}"))?;
        match wid {
            Some(id) => self.work_action_bucket_by_id(&id, limits, failed_evidence_attempts),
            None => Ok(None),
        }
    }

    pub(crate) fn work_action_bucket_by_approval_ref(
        &self,
        approval_ref: &str,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<HealthActionBucket>, String> {
        let wid: Option<String> = self
            .conn
            .query_row(
                "SELECT w.work_id
                 FROM approvals a
                 JOIN works w ON w.work_key = a.work_key
                 WHERE a.approval_ref = ?1",
                params![approval_ref],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("work bucket by approval lookup: {e}"))?;
        match wid {
            Some(id) => self.work_action_bucket_by_id(&id, limits, failed_evidence_attempts),
            None => Ok(None),
        }
    }
}

pub(crate) struct PhaseALookup<'a> {
    pub work_key: &'a str,
    pub caller_uid: u32,
    pub route: &'a str,
    pub params_digest: &'a str,
    pub limits: &'a TargetLimits,
    pub failed_evidence_attempts: &'a HashSet<String>,
}

pub(crate) struct WorkListQuery<'a> {
    pub caller_uid: u32,
    pub viewer_is_admin: bool,
    pub route_filter: Option<&'a str>,
    pub since_unix: Option<i64>,
    pub limit: usize,
    pub unresolved_only: bool,
    pub after: Option<&'a ListCursorKey>,
    pub limits: &'a TargetLimits,
    pub failed_evidence_attempts: &'a HashSet<String>,
}

pub(crate) struct NeedsActionQuery<'a> {
    pub route_filter: Option<&'a str>,
    pub since_unix: Option<i64>,
    pub limit: usize,
    pub after: Option<&'a ListCursorKey>,
    pub effective_now: i64,
    pub limits: &'a TargetLimits,
    pub failed_evidence_attempts: &'a HashSet<String>,
}

impl AuthorityStore {
    pub(crate) fn inspect_work_phase_a(&self, req: PhaseALookup<'_>) -> Result<PhaseAWork, String> {
        let mut work_stmt = self
            .conn
            .prepare(
                "SELECT work_id, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, close_seal_seq
                 FROM works WHERE work_key = ?1",
            )
            .map_err(|e| format!("prepare existing work check: {e}"))?;
        type PhaseAWorkRow = (
            String,
            String,
            String,
            String,
            String,
            u32,
            u32,
            Option<i64>,
        );
        let row: Option<PhaseAWorkRow> = work_stmt
            .query_row(params![req.work_key], |r| {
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
            })
            .optional()
            .map_err(|e| format!("existing work check: {e}"))?;
        let Some((work_id, rname, bfp, idig, pdig, cur_rev, stored_uid, close_seq)) = row else {
            return Ok(PhaseAWork::Unseen);
        };
        if stored_uid != req.caller_uid {
            return Ok(PhaseAWork::Unauthorized);
        }
        if rname != req.route || pdig != req.params_digest {
            return Ok(PhaseAWork::WorkBindingConflict(format!(
                "work_key '{}' already bound to route '{rname}' with different parameters; inspect the original work before changing intent",
                req.work_key
            )));
        }

        let mut att_stmt = self
            .conn
            .prepare(
                "SELECT attempt_ref, revision, admission_seq, state, receipt_json, execution_id, execution_source, nonexec_id
                 FROM attempts WHERE work_id = ?1 ORDER BY admission_seq ASC",
            )
            .map_err(|e| format!("prepare fast attempts query: {e}"))?;
        let mut rows = att_stmt
            .query(params![work_id])
            .map_err(|e| format!("fast attempts query: {e}"))?;

        let mut summary = empty_work_summary(
            true,
            close_seq.is_some(),
            cur_rev.saturating_add(1),
            req.limits.max_attempts_per_work,
            req.limits.max_revisions_per_work,
            req.limits.max_local_aborts_per_revision,
        );
        let mut last_attempt: Option<(String, u32)> = None;
        type ConfirmedAttemptTuple = (String, u32, Option<Value>, Option<String>, Option<String>);
        let mut last_confirmed: Option<ConfirmedAttemptTuple> = None;
        let mut last_success: Option<(String, u32, Option<Value>)> = None;
        let mut last_refusal: Option<(String, u32)> = None;

        while let Some(r) = rows
            .next()
            .map_err(|e| format!("fast attempts next: {e}"))?
        {
            let attempt_ref: String = r.get(0).map_err(|e| format!("fast attempts ref: {e}"))?;
            let revision: u32 = r.get(1).map_err(|e| format!("fast attempts rev: {e}"))?;
            let seq: i64 = r.get(2).map_err(|e| format!("fast attempts seq: {e}"))?;
            if seq <= 0 {
                return Err(format!("invalid non-positive admission_seq: {seq}"));
            }
            let state: String = r.get(3).map_err(|e| format!("fast attempts state: {e}"))?;
            let mut kind = AttemptStateKind::parse(&state)?;
            let receipt_raw: Option<String> = r
                .get(4)
                .map_err(|e| format!("fast attempts receipt: {e}"))?;
            let receipt_val = match receipt_raw.as_deref() {
                Some(raw) => Some(
                    serde_json::from_str::<Value>(raw)
                        .map_err(|e| format!("corrupt receipt_json: {e}"))?,
                ),
                None => None,
            };
            let execution_id: Option<String> = r
                .get(5)
                .map_err(|e| format!("fast attempts execution_id: {e}"))?;
            let execution_source: Option<String> = r
                .get(6)
                .map_err(|e| format!("fast attempts execution_source: {e}"))?;
            let nonexec_id: Option<String> = r
                .get(7)
                .map_err(|e| format!("fast attempts nonexec_id: {e}"))?;
            if kind == AttemptStateKind::ExecutionConfirmed && execution_source.is_none() {
                return Err("execution_confirmed attempt missing execution_source".into());
            }
            if kind == AttemptStateKind::NotExecuted
                && nonexec_id.as_deref().is_none_or(|s| s.trim().is_empty())
            {
                return Err("not_executed attempt missing nonexec_id".into());
            }
            if kind == AttemptStateKind::Admitted
                && req.failed_evidence_attempts.contains(&attempt_ref)
            {
                kind = AttemptStateKind::OutcomeUnknown;
            }
            summary = fold_attempt_into_summary(summary, cur_rev, revision, kind);
            last_attempt = Some((attempt_ref.clone(), revision));
            match kind {
                AttemptStateKind::ExecutionConfirmed => {
                    last_confirmed = Some((
                        attempt_ref,
                        revision,
                        receipt_val,
                        execution_id,
                        execution_source,
                    ));
                }
                AttemptStateKind::HttpSuccessValidated => {
                    last_success = Some((attempt_ref, revision, receipt_val));
                }
                AttemptStateKind::HttpRefusalValidated => {
                    last_refusal = Some((attempt_ref, revision));
                }
                _ => {}
            }
        }

        let disposition = evaluate_work_disposition(summary);
        match evaluate_phase_a_precedence(true, true, true, disposition, false) {
            PhaseADecisionCore::Unauthorized => Ok(PhaseAWork::Unauthorized),
            PhaseADecisionCore::WorkBindingConflict => {
                Ok(PhaseAWork::WorkBindingConflict(format!(
                    "work_key '{}' already bound with different route or parameters",
                    req.work_key
                )))
            }
            PhaseADecisionCore::ReplaySettled => {
                if disposition == WorkDisposition::ExecutionConfirmed {
                    let (attempt_ref, revision, receipt, execution_id, execution_source) =
                        last_confirmed.ok_or_else(|| {
                            "missing execution_confirmed attempt for settled work".to_owned()
                        })?;
                    Ok(PhaseAWork::Settled {
                        disposition,
                        attempt_ref,
                        revision,
                        receipt,
                        execution_id,
                        execution_source,
                    })
                } else {
                    let (attempt_ref, revision, receipt) = last_success.ok_or_else(|| {
                        "missing http_success_validated attempt for settled work".to_owned()
                    })?;
                    Ok(PhaseAWork::Settled {
                        disposition,
                        attempt_ref,
                        revision,
                        receipt,
                        execution_id: None,
                        execution_source: None,
                    })
                }
            }
            PhaseADecisionCore::ReplayRefused => {
                let (attempt_ref, revision) = last_refusal
                    .ok_or_else(|| "missing http_refusal_validated attempt".to_owned())?;
                Ok(PhaseAWork::Refused {
                    attempt_ref,
                    revision,
                })
            }
            PhaseADecisionCore::ReturnExistingDisposition => {
                let (attempt_ref, revision) = match last_attempt {
                    Some((aref, rev)) => (Some(aref), Some(rev)),
                    None => (None, None),
                };
                if disposition == WorkDisposition::InFlight {
                    Ok(PhaseAWork::InFlight {
                        attempt_ref,
                        revision,
                    })
                } else {
                    Ok(PhaseAWork::Blocked {
                        disposition,
                        attempt_ref,
                        revision,
                    })
                }
            }
            PhaseADecisionCore::ProceedToPolicy => Ok(PhaseAWork::Eligible {
                work_id,
                current_revision: cur_rev,
                binding_fp: bfp,
                intent_digest: idig,
                latest_attempt_ref: last_attempt.map(|(aref, _)| aref),
            }),
        }
    }

    pub fn inspect_work_agent(
        &self,
        work_key: &str,
        viewer_uid: u32,
        viewer_is_admin: bool,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<AgentWorkView>, String> {
        let mut work_stmt = self
            .conn
            .prepare(
                "SELECT work_id, route, current_revision, caller_uid, close_seal_seq
                 FROM works WHERE work_key = ?1",
            )
            .map_err(|e| format!("prepare inspect work query: {e}"))?;
        let row: Option<(String, String, u32, u32, Option<i64>)> = work_stmt
            .query_row(params![work_key], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()
            .map_err(|e| format!("inspect work query: {e}"))?;
        let Some((work_id, route, current_revision, caller_uid, close_seq)) = row else {
            return Ok(None);
        };
        if !viewer_is_admin && caller_uid != viewer_uid {
            return Ok(None);
        }
        let mut att_stmt = self
            .conn
            .prepare(
                "SELECT attempt_ref, revision, admission_seq, state, receipt_json,
                        execution_id, execution_source, nonexec_id, lookup_count, created_at_unix, updated_at_unix
                 FROM attempts WHERE work_id = ?1 ORDER BY admission_seq ASC",
            )
            .map_err(|e| format!("prepare inspect attempts query: {e}"))?;
        let mut rows = att_stmt
            .query(params![work_id])
            .map_err(|e| format!("inspect attempts query: {e}"))?;

        let mut summary = empty_work_summary(
            true,
            close_seq.is_some(),
            current_revision.saturating_add(1),
            limits.max_attempts_per_work,
            limits.max_revisions_per_work,
            limits.max_local_aborts_per_revision,
        );
        let mut views = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("inspect attempts next: {e}"))?
        {
            let attempt_ref: String = r.get(0).map_err(|e| format!("inspect attempts ref: {e}"))?;
            let revision: u32 = r.get(1).map_err(|e| format!("inspect attempts rev: {e}"))?;
            let seq: i64 = r.get(2).map_err(|e| format!("inspect attempts seq: {e}"))?;
            if seq <= 0 {
                return Err(format!("invalid non-positive admission_seq: {seq}"));
            }
            let raw_state: String = r
                .get(3)
                .map_err(|e| format!("inspect attempts state: {e}"))?;
            let mut kind = AttemptStateKind::parse(&raw_state)?;
            let receipt_raw: Option<String> = r
                .get(4)
                .map_err(|e| format!("inspect attempts receipt: {e}"))?;
            let receipt = match receipt_raw.as_deref() {
                Some(s) => Some(
                    serde_json::from_str::<Value>(s)
                        .map_err(|e| format!("corrupt receipt_json for '{attempt_ref}': {e}"))?,
                ),
                None => None,
            };
            let execution_id: Option<String> = r
                .get(5)
                .map_err(|e| format!("inspect attempts execution_id: {e}"))?;
            let execution_source: Option<String> = r
                .get(6)
                .map_err(|e| format!("inspect attempts execution_source: {e}"))?;
            let raw_nonexec_id: Option<String> = r
                .get(7)
                .map_err(|e| format!("inspect attempts nonexec_id: {e}"))?;
            if kind == AttemptStateKind::ExecutionConfirmed && execution_source.is_none() {
                return Err("execution_confirmed attempt missing execution_source".into());
            }
            if kind == AttemptStateKind::NotExecuted
                && raw_nonexec_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err("not_executed attempt missing nonexec_id".into());
            }
            let lookup_count: u32 = r
                .get(8)
                .map_err(|e| format!("inspect attempts lookup_count: {e}"))?;
            let created_at_unix: i64 = r
                .get(9)
                .map_err(|e| format!("inspect attempts created_at: {e}"))?;
            let updated_at_unix: i64 = r
                .get(10)
                .map_err(|e| format!("inspect attempts updated_at: {e}"))?;

            let failed_admitted = kind == AttemptStateKind::Admitted
                && failed_evidence_attempts.contains(&attempt_ref);
            if failed_admitted {
                kind = AttemptStateKind::OutcomeUnknown;
            }
            summary = fold_attempt_into_summary(summary, current_revision, revision, kind);
            let state = if failed_admitted {
                "outcome_unknown".to_owned()
            } else {
                raw_state
            };
            views.push(AttemptView {
                attempt_ref,
                revision,
                state,
                receipt,
                execution_id,
                execution_source,
                admission_seq: None,
                sum_debit: None,
                approval_ref: None,
                approved_by_uid: None,
                lookup_count,
                lookup_remaining: None,
                created_at_unix,
                updated_at_unix,
            });
        }
        let is_tombstoned: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM work_tombstones WHERE work_key = ?1)",
                params![work_key],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("inspect agent tombstone check: {e}"))?
            != 0;
        let disposition = evaluate_work_disposition(summary);
        let next = if is_tombstoned
            && !matches!(
                disposition,
                WorkDisposition::Disputed
                    | WorkDisposition::OutcomeUnknown
                    | WorkDisposition::InFlight
            ) {
            NextAction::Done
        } else {
            next_action_for_disposition(disposition)
        };
        Ok(Some(AgentWorkView {
            work_key: work_key.to_owned(),
            route,
            revision: current_revision,
            disposition: disposition.as_str().to_owned(),
            next,
            attempts: views,
        }))
    }

    pub(crate) fn lookup_work_id_by_key(&self, work_key: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row(
                "SELECT work_id FROM works WHERE work_key = ?1",
                params![work_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("work_id lookup: {e}"))
    }

    pub(crate) fn inspect_work_admin_paged(
        &self,
        work_key: &str,
        after_evidence_id: i64,
        evidence_limit: Option<usize>,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<AdminWorkView>, String> {
        if let Some(lim) = evidence_limit
            && lim == 0
        {
            return Err("evidence_limit must be >= 1".into());
        }
        let row: Option<(String, String, u32, u32, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT work_id, route, current_revision, caller_uid, close_seal_seq
                 FROM works WHERE work_key = ?1",
                params![work_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| format!("inspect work query: {e}"))?;
        let Some((work_id, route, current_revision, caller_uid, close_seq)) = row else {
            return Ok(None);
        };
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("inspect txn: {e}"))?;
        let attempts = load_attempts_tx(&tx, &work_id, work_key, &route)?;
        let summary = summarize_work_with_faults(
            true,
            close_seq.is_some(),
            current_revision,
            &attempts,
            limits,
            failed_evidence_attempts,
        )?;
        let disposition = evaluate_work_disposition(summary);

        let fetch_limit =
            evidence_limit.map(|l| i64::try_from(l.saturating_add(1)).unwrap_or(i64::MAX));
        let mut ev_rows = if let Some(lim) = fetch_limit {
            let mut ev_stmt = tx
                .prepare(
                    "SELECT id, work_id, attempt_ref, kind, value_id, source, provenance,
                            operator_uid, reason, observed_at_unix, metadata_json
                     FROM evidence
                     WHERE work_id = ?1 AND id > ?2
                     ORDER BY id ASC
                     LIMIT ?3",
                )
                .map_err(|e| format!("evidence paged prepare: {e}"))?;
            ev_stmt
                .query_map(params![work_id, after_evidence_id, lim], map_evidence_row)
                .map_err(|e| format!("evidence paged map: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("evidence paged collect: {e}"))?
        } else {
            let mut ev_stmt = tx
                .prepare(
                    "SELECT id, work_id, attempt_ref, kind, value_id, source, provenance,
                            operator_uid, reason, observed_at_unix, metadata_json
                     FROM evidence
                     WHERE work_id = ?1 AND id > ?2
                     ORDER BY id ASC",
                )
                .map_err(|e| format!("evidence prepare: {e}"))?;
            ev_stmt
                .query_map(params![work_id, after_evidence_id], map_evidence_row)
                .map_err(|e| format!("evidence map: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("evidence collect: {e}"))?
        };

        let has_more = if let Some(lim) = evidence_limit {
            if ev_rows.len() > lim {
                ev_rows.truncate(lim);
                Some(true)
            } else {
                Some(false)
            }
        } else {
            None
        };

        let is_tombstoned: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM work_tombstones WHERE work_key = ?1)",
                params![work_key],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("inspect admin tombstone check: {e}"))?
            != 0;
        let next = if is_tombstoned
            && !matches!(
                disposition,
                WorkDisposition::Disputed
                    | WorkDisposition::OutcomeUnknown
                    | WorkDisposition::InFlight
            ) {
            NextAction::Done
        } else {
            next_action_for_disposition(disposition)
        };
        let evidence: Vec<EvidenceView> = ev_rows.into_iter().map(EvidenceView::from_row).collect();
        let views = attempts
            .iter()
            .map(|a| AttemptView::try_from_admin_record(a, failed_evidence_attempts))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(AdminWorkView {
            work_key: work_key.to_owned(),
            route,
            revision: current_revision,
            caller_uid,
            disposition: disposition.as_str().to_owned(),
            next,
            attempts: views,
            evidence,
            next_cursor: None,
            has_more_evidence: has_more,
        }))
    }
}

fn map_evidence_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EvidenceRow> {
    Ok(EvidenceRow {
        id: r.get(0)?,
        work_id: r.get(1)?,
        attempt_ref: r.get(2)?,
        kind: r.get(3)?,
        value_id: r.get(4)?,
        source: r.get(5)?,
        provenance: r.get(6)?,
        operator_uid: r.get(7)?,
        reason: r.get(8)?,
        observed_at_unix: r.get(9)?,
        metadata_json: r.get(10)?,
    })
}

type ListWorkRow = (
    String,
    String,
    String,
    u32,
    i64,
    Option<i64>,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
);

fn map_list_work_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ListWorkRow> {
    Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, u32>(3)?,
        r.get::<_, i64>(4)?,
        r.get::<_, Option<i64>>(5)?,
        r.get::<_, i64>(6)?,
        r.get::<_, i64>(7)?,
        r.get::<_, i64>(8)?,
        r.get::<_, i64>(9)?,
        r.get::<_, i64>(10)?,
        r.get::<_, i64>(11)?,
        r.get::<_, i64>(12)?,
        r.get::<_, i64>(13)?,
        r.get::<_, i64>(14)?,
        r.get::<_, i64>(15)?,
        r.get::<_, i64>(16)?,
    ))
}

const AGG_SELECT: &str = "SELECT
    w.work_id,
    w.work_key,
    w.route,
    w.current_revision,
    w.updated_at_unix,
    w.close_seal_seq,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'outcome_unknown'),
    COUNT(*) FILTER (WHERE a.state = 'execution_confirmed'),
    COUNT(*) FILTER (WHERE a.state = 'http_success_validated'),
    COUNT(*) FILTER (WHERE a.state = 'http_refusal_validated'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','outcome_unknown','http_success_validated','http_refusal_validated','execution_confirmed','not_executed','disputed')),
    COUNT(*) FILTER (WHERE a.revision = w.current_revision)";

fn build_list_works_sql(
    viewer_is_admin: bool,
    has_route_filter: bool,
    basis_filter: Option<&str>,
    has_cursor: bool,
) -> String {
    let mut preds = Vec::new();
    if let Some(basis) = basis_filter {
        preds.push(format!("action_basis = '{basis}'"));
    }
    if !viewer_is_admin {
        preds.push("caller_uid = :uid".into());
    }
    if has_route_filter {
        preds.push("route = :route".into());
    }
    preds.push("updated_at_unix >= :since".into());
    if has_cursor {
        preds
            .push("(updated_at_unix < :cts OR (updated_at_unix = :cts AND work_id > :cid))".into());
    }
    let where_clause = preds.join(" AND ");
    format!(
        "WITH page AS MATERIALIZED (
            SELECT work_id, work_key, route, current_revision, updated_at_unix, close_seal_seq
            FROM works
            WHERE {where_clause}
            ORDER BY updated_at_unix DESC, work_id ASC
            LIMIT :limit
        )
        {AGG_SELECT}
        FROM page AS w
        LEFT JOIN attempts AS a ON a.work_id = w.work_id
        GROUP BY w.work_id
        ORDER BY w.updated_at_unix DESC, w.work_id ASC"
    )
}

fn single_work_list_sql(viewer_is_admin: bool, has_route_filter: bool) -> String {
    let pred = match (viewer_is_admin, has_route_filter) {
        (true, false) => "w.updated_at_unix >= :since",
        (true, true) => "w.route = :route AND w.updated_at_unix >= :since",
        (false, false) => "w.caller_uid = :uid AND w.updated_at_unix >= :since",
        (false, true) => "w.caller_uid = :uid AND w.route = :route AND w.updated_at_unix >= :since",
    };
    format!(
        "{AGG_SELECT}
         FROM works AS w
         LEFT JOIN attempts AS a ON a.work_id = w.work_id
         WHERE w.work_id = :wid AND {pred}
         GROUP BY w.work_id"
    )
}

fn bucket_name(bucket: HealthActionBucket) -> &'static str {
    match bucket {
        HealthActionBucket::UnresolvedWorks => "unresolved_works",
        HealthActionBucket::ReplacementRequired => "replacement_required",
        HealthActionBucket::BlockedWorks => "blocked_works",
        HealthActionBucket::InFlight => "in_flight",
        HealthActionBucket::RetryableWorks => "retryable_works",
    }
}

fn key_is_after(
    updated_at_unix: i64,
    kind_rank: u8,
    item_id: &str,
    cursor: &ListCursorKey,
) -> bool {
    (Reverse(updated_at_unix), kind_rank, item_id)
        > (
            Reverse(cursor.updated_at_unix),
            cursor.kind_rank,
            cursor.item_id.as_str(),
        )
}

impl AuthorityStore {
    #[allow(clippy::too_many_arguments)]
    fn query_work_rows(
        &self,
        sql: &str,
        viewer_is_admin: bool,
        caller_uid: u32,
        route_filter: Option<&str>,
        since: i64,
        lim: i64,
        after: Option<(i64, &str)>,
    ) -> Result<Vec<ListWorkRow>, String> {
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("list works prepare: {e}"))?;
        let mapped = match (viewer_is_admin, route_filter, after) {
            (true, None, None) => stmt.query_map(
                rusqlite::named_params! { ":since": since, ":limit": lim },
                map_list_work_row,
            ),
            (true, Some(route), None) => stmt.query_map(
                rusqlite::named_params! { ":route": route, ":since": since, ":limit": lim },
                map_list_work_row,
            ),
            (false, None, None) => stmt.query_map(
                rusqlite::named_params! { ":uid": caller_uid, ":since": since, ":limit": lim },
                map_list_work_row,
            ),
            (false, Some(route), None) => stmt.query_map(
                rusqlite::named_params! { ":uid": caller_uid, ":route": route, ":since": since, ":limit": lim },
                map_list_work_row,
            ),
            (true, None, Some((cts, cid))) => stmt.query_map(
                rusqlite::named_params! { ":since": since, ":limit": lim, ":cts": cts, ":cid": cid },
                map_list_work_row,
            ),
            (true, Some(route), Some((cts, cid))) => stmt.query_map(
                rusqlite::named_params! { ":route": route, ":since": since, ":limit": lim, ":cts": cts, ":cid": cid },
                map_list_work_row,
            ),
            (false, None, Some((cts, cid))) => stmt.query_map(
                rusqlite::named_params! { ":uid": caller_uid, ":since": since, ":limit": lim, ":cts": cts, ":cid": cid },
                map_list_work_row,
            ),
            (false, Some(route), Some((cts, cid))) => stmt.query_map(
                rusqlite::named_params! { ":uid": caller_uid, ":route": route, ":since": since, ":limit": lim, ":cts": cts, ":cid": cid },
                map_list_work_row,
            ),
        }
        .map_err(|e| format!("list works query: {e}"))?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("list works collect: {e}"))
    }

    fn collect_failed_work_counts(
        &self,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<HashMap<String, i64>, String> {
        let mut failed_work_counts: HashMap<String, i64> = HashMap::new();
        for att_ref in failed_evidence_attempts {
            if let Some(wid) = self
                .conn
                .query_row(
                    "SELECT work_id FROM attempts WHERE attempt_ref = ?1 AND state = 'admitted'",
                    params![att_ref],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| format!("failed evidence lookup: {e}"))?
            {
                *failed_work_counts.entry(wid).or_insert(0) += 1;
            }
        }
        Ok(failed_work_counts)
    }

    fn materialize_work_list_item(
        &self,
        row: ListWorkRow,
        failed_work_counts: &HashMap<String, i64>,
        limits: &TargetLimits,
        effective_now_for_pending: Option<i64>,
    ) -> Result<(WorkListItem, WorkDisposition, Option<HealthActionBucket>), String> {
        let (
            wid,
            wkey,
            rname,
            cur_rev,
            updated,
            close_seq,
            total_att,
            disputed,
            in_flight,
            unknown,
            confirmed,
            http_success,
            http_refusal,
            not_exec,
            local_aborts,
            invalid_states,
            cur_rev_att,
        ) = row;
        if invalid_states > 0 {
            return Err(format!(
                "corrupt unknown attempt state detected while listing work '{wkey}'"
            ));
        }
        let total_attempts = u32::try_from(total_att)
            .map_err(|_| format!("invalid total_attempts count: {total_att}"))?;
        let current_rev_attempts = u32::try_from(cur_rev_att)
            .map_err(|_| format!("invalid current_rev_attempts count: {cur_rev_att}"))?;
        let current_rev_local_aborts = u32::try_from(local_aborts)
            .map_err(|_| format!("invalid local_abort count: {local_aborts}"))?;
        let failed_cnt = failed_work_counts.get(&wid).copied().unwrap_or(0);
        let is_tombstoned: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM work_tombstones WHERE work_key = ?1)",
                params![wkey],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("list work tombstone check: {e}"))?
            != 0;
        let summary = WorkSummary {
            exists: true,
            is_closed: close_seq.is_some(),
            is_tombstoned,
            total_attempts,
            revisions_used: cur_rev.saturating_add(1),
            max_attempts_per_work: limits.max_attempts_per_work,
            max_revisions_per_work: limits.max_revisions_per_work,
            current_rev_attempts,
            current_rev_local_aborts,
            max_local_aborts_per_revision: limits.max_local_aborts_per_revision,
            any_disputed: disputed > 0,
            any_in_flight: in_flight > failed_cnt,
            any_unknown: failed_cnt > 0 || unknown > 0,
            any_execution_confirmed: confirmed > 0,
            any_http_success_validated: http_success > 0,
            any_http_refusal_validated: http_refusal > 0,
            current_rev_not_executed: not_exec > 0,
        };
        let disp = evaluate_work_disposition(summary);
        let basis = crate::work::derive_action_basis(summary);
        let bucket = evaluate_action_bucket_from_basis(
            basis,
            cur_rev.saturating_add(1),
            total_attempts,
            current_rev_local_aborts,
            failed_cnt > 0,
            limits.max_attempts_per_work,
            limits.max_revisions_per_work,
            limits.max_local_aborts_per_revision,
        );
        let (pending_approval_ref, latest_attempt_ref) =
            if let Some(eff_now) = effective_now_for_pending {
                let pend = self
                    .conn
                    .query_row(
                        "SELECT approval_ref FROM approvals
                         WHERE work_key = ?1 AND state = 'pending' AND expires_at_unix > ?2",
                        params![wkey, eff_now],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(|e| format!("list work pending approval check: {e}"))?;
                let latest_att = self
                    .conn
                    .query_row(
                        "SELECT attempt_ref FROM attempts
                         WHERE work_id = ?1
                         ORDER BY admission_seq DESC LIMIT 1",
                        params![wid],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(|e| format!("list work latest attempt check: {e}"))?;
                (pend, latest_att)
            } else {
                (None, None)
            };
        let mut next = if is_tombstoned
            && !matches!(
                disp,
                WorkDisposition::Disputed
                    | WorkDisposition::OutcomeUnknown
                    | WorkDisposition::InFlight
            ) {
            NextAction::Done
        } else {
            next_action_for_disposition(disp)
        };
        if pending_approval_ref.is_some() && next == NextAction::RetrySameRequest {
            next = NextAction::Inspect;
        }
        let item = WorkListItem {
            kind: "work",
            work_id: wid,
            work_key: wkey,
            route: rname,
            revision: cur_rev,
            disposition: disp.as_str().to_owned(),
            next,
            updated_at_unix: updated,
            action_bucket: bucket.map(bucket_name),
            latest_attempt_ref,
            pending_approval_ref,
        };
        Ok((item, disp, bucket))
    }

    pub(crate) fn list_works_for_caller_paged(
        &self,
        q: WorkListQuery<'_>,
    ) -> Result<(Vec<WorkListItem>, bool), String> {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&q.limit) {
            return Err(format!(
                "limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}, got {}",
                q.limit
            ));
        }
        let failed_work_counts = self.collect_failed_work_counts(q.failed_evidence_attempts)?;
        let since = q.since_unix.unwrap_or(0);
        let fetch_lim = i64::try_from(q.limit.saturating_add(1))
            .map_err(|_| "list limit overflow".to_owned())?;
        let after_tuple = q.after.map(|c| (c.updated_at_unix, c.item_id.as_str()));
        let basis_filter = q.unresolved_only.then_some("unresolved");
        let sql = build_list_works_sql(
            q.viewer_is_admin,
            q.route_filter.is_some(),
            basis_filter,
            after_tuple.is_some(),
        );
        let mut rows = self.query_work_rows(
            &sql,
            q.viewer_is_admin,
            q.caller_uid,
            q.route_filter,
            since,
            fetch_lim,
            after_tuple,
        )?;

        if q.unresolved_only && !failed_work_counts.is_empty() {
            let mut seen: HashSet<String> = rows.iter().map(|r| r.0.clone()).collect();
            let single_sql = single_work_list_sql(q.viewer_is_admin, q.route_filter.is_some());
            let mut single_stmt = self
                .conn
                .prepare(&single_sql)
                .map_err(|e| format!("failed work list prepare: {e}"))?;
            for wid in failed_work_counts.keys() {
                if seen.contains(wid) {
                    continue;
                }
                let row: Option<ListWorkRow> = match (q.viewer_is_admin, q.route_filter) {
                    (true, None) => single_stmt
                        .query_row(
                            rusqlite::named_params! { ":wid": wid, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("failed work list query: {e}"))?,
                    (true, Some(route)) => single_stmt
                        .query_row(
                            rusqlite::named_params! { ":wid": wid, ":route": route, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("failed work list query: {e}"))?,
                    (false, None) => single_stmt
                        .query_row(
                            rusqlite::named_params! { ":wid": wid, ":uid": q.caller_uid, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("failed work list query: {e}"))?,
                    (false, Some(route)) => single_stmt
                        .query_row(
                            rusqlite::named_params! { ":wid": wid, ":uid": q.caller_uid, ":route": route, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("failed work list query: {e}"))?,
                };
                if let Some(r) = row {
                    if let Some(cur) = q.after
                        && !key_is_after(r.4, 0, &r.0, cur)
                    {
                        continue;
                    }
                    seen.insert(r.0.clone());
                    rows.push(r);
                }
            }
            drop(single_stmt);
            rows.sort_by(|a, b| Reverse(a.4).cmp(&Reverse(b.4)).then_with(|| a.0.cmp(&b.0)));
        }

        let mut out = Vec::with_capacity(q.limit.saturating_add(1));
        for row in rows {
            let (item, disp, _) =
                self.materialize_work_list_item(row, &failed_work_counts, q.limits, None)?;
            if q.unresolved_only
                && !matches!(
                    disp,
                    WorkDisposition::OutcomeUnknown | WorkDisposition::Disputed
                )
            {
                continue;
            }
            out.push(item);
            if out.len() > q.limit {
                break;
            }
        }
        let has_more = out.len() > q.limit;
        if has_more {
            out.truncate(q.limit);
        }
        Ok((out, has_more))
    }

    pub(crate) fn list_needs_action_admin_paged(
        &self,
        q: NeedsActionQuery<'_>,
    ) -> Result<PagedListResult, String> {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&q.limit) {
            return Err(format!(
                "limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}, got {}",
                q.limit
            ));
        }
        let failed_work_counts = self.collect_failed_work_counts(q.failed_evidence_attempts)?;
        let since = q.since_unix.unwrap_or(0);
        let fetch_lim = i64::try_from(q.limit.saturating_add(1))
            .map_err(|_| "list limit overflow".to_owned())?;
        let work_after_tuple = q.after.map(|c| {
            if c.kind_rank == 0 {
                (c.updated_at_unix, c.item_id.as_str())
            } else {
                (c.updated_at_unix.saturating_sub(1), "")
            }
        });

        let max_att_i64 = i64::from(q.limits.max_attempts_per_work);
        let max_aborts_i64 = i64::from(q.limits.max_local_aborts_per_revision);
        let mut work_rows: Vec<ListWorkRow> = Vec::new();
        let mut seen_wids: HashSet<String> = HashSet::new();
        for basis in ["unresolved", "admitted", "after_not_executed"] {
            let sql = build_list_works_sql(
                true,
                q.route_filter.is_some(),
                Some(basis),
                work_after_tuple.is_some(),
            );
            let branch = self.query_work_rows(
                &sql,
                true,
                0,
                q.route_filter,
                since,
                fetch_lim,
                work_after_tuple,
            )?;
            for r in branch {
                if let Some(cur) = q.after
                    && !key_is_after(r.4, 0, &r.0, cur)
                {
                    continue;
                }
                if seen_wids.insert(r.0.clone()) {
                    work_rows.push(r);
                }
            }
        }
        {
            let mut preds = vec![
                "action_basis = 'after_local_abort'".to_owned(),
                "updated_at_unix >= :since".to_owned(),
                "(attempt_count >= :max_att OR local_abort_count >= :max_aborts OR EXISTS (SELECT 1 FROM approvals ap WHERE ap.work_key = works.work_key AND ap.state = 'pending' AND ap.expires_at_unix > :now))".to_owned(),
            ];
            if q.route_filter.is_some() {
                preds.push("route = :route".to_owned());
            }
            if work_after_tuple.is_some() {
                preds.push(
                    "(updated_at_unix < :cts OR (updated_at_unix = :cts AND work_id > :cid))"
                        .to_owned(),
                );
            }
            let ala_sql = format!(
                "WITH page AS MATERIALIZED (
                    SELECT work_id, work_key, route, current_revision, updated_at_unix, close_seal_seq
                    FROM works
                    WHERE {}
                    ORDER BY updated_at_unix DESC, work_id ASC
                    LIMIT :limit
                )
                {AGG_SELECT}
                FROM page AS w
                LEFT JOIN attempts AS a ON a.work_id = w.work_id
                GROUP BY w.work_id
                ORDER BY w.updated_at_unix DESC, w.work_id ASC",
                preds.join(" AND ")
            );
            let mut stmt = self
                .conn
                .prepare(&ala_sql)
                .map_err(|e| format!("needs_action after_local_abort prepare: {e}"))?;
            let mapped = match (q.route_filter, work_after_tuple) {
                (None, None) => stmt.query_map(
                    rusqlite::named_params! {
                        ":since": since,
                        ":max_att": max_att_i64,
                        ":max_aborts": max_aborts_i64,
                        ":now": q.effective_now,
                        ":limit": fetch_lim,
                    },
                    map_list_work_row,
                ),
                (Some(route), None) => stmt.query_map(
                    rusqlite::named_params! {
                        ":since": since,
                        ":max_att": max_att_i64,
                        ":max_aborts": max_aborts_i64,
                        ":now": q.effective_now,
                        ":route": route,
                        ":limit": fetch_lim,
                    },
                    map_list_work_row,
                ),
                (None, Some((cts, cid))) => stmt.query_map(
                    rusqlite::named_params! {
                        ":since": since,
                        ":max_att": max_att_i64,
                        ":max_aborts": max_aborts_i64,
                        ":now": q.effective_now,
                        ":cts": cts,
                        ":cid": cid,
                        ":limit": fetch_lim,
                    },
                    map_list_work_row,
                ),
                (Some(route), Some((cts, cid))) => stmt.query_map(
                    rusqlite::named_params! {
                        ":since": since,
                        ":max_att": max_att_i64,
                        ":max_aborts": max_aborts_i64,
                        ":now": q.effective_now,
                        ":route": route,
                        ":cts": cts,
                        ":cid": cid,
                        ":limit": fetch_lim,
                    },
                    map_list_work_row,
                ),
            }
            .map_err(|e| format!("needs_action after_local_abort query: {e}"))?;
            for r in mapped {
                let row = r.map_err(|e| format!("needs_action after_local_abort row: {e}"))?;
                if let Some(cur) = q.after
                    && !key_is_after(row.4, 0, &row.0, cur)
                {
                    continue;
                }
                if seen_wids.insert(row.0.clone()) {
                    work_rows.push(row);
                }
            }
        }

        if !failed_work_counts.is_empty() {
            let single_sql = single_work_list_sql(true, q.route_filter.is_some());
            let mut single_stmt = self
                .conn
                .prepare(&single_sql)
                .map_err(|e| format!("needs_action failed overlay prepare: {e}"))?;
            for wid in failed_work_counts.keys() {
                if seen_wids.contains(wid) {
                    continue;
                }
                let row: Option<ListWorkRow> = match q.route_filter {
                    None => single_stmt
                        .query_row(
                            rusqlite::named_params! { ":wid": wid, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("needs_action failed overlay query: {e}"))?,
                    Some(route) => single_stmt
                        .query_row(
                            rusqlite::named_params! { ":wid": wid, ":route": route, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("needs_action failed overlay query: {e}"))?,
                };
                if let Some(r) = row {
                    if let Some(cur) = q.after
                        && !key_is_after(r.4, 0, &r.0, cur)
                    {
                        continue;
                    }
                    if seen_wids.insert(r.0.clone()) {
                        work_rows.push(r);
                    }
                }
            }
        }

        struct MergedEntry {
            sort_ts: i64,
            kind_rank: u8,
            item_id: String,
            value: Value,
        }
        let mut merged: Vec<MergedEntry> = Vec::new();
        for row in work_rows {
            let (item, _, bucket) = self.materialize_work_list_item(
                row,
                &failed_work_counts,
                q.limits,
                Some(q.effective_now),
            )?;
            if bucket.is_none() && item.pending_approval_ref.is_none() {
                continue;
            }
            let sort_ts = item.updated_at_unix;
            let item_id = item.work_id.clone();
            let value = serde_json::to_value(&item)
                .map_err(|e| format!("needs_action work serialize: {e}"))?;
            merged.push(MergedEntry {
                sort_ts,
                kind_rank: 0,
                item_id,
                value,
            });
        }

        let mut app_preds = vec![
            "a.state = 'pending'".to_owned(),
            "a.expires_at_unix > :now".to_owned(),
            "a.created_at_unix >= :since".to_owned(),
            "NOT EXISTS (
                SELECT 1 FROM works w
                WHERE w.work_key = a.work_key
                  AND w.updated_at_unix >= :since
                  AND w.action_basis IN ('unresolved', 'admitted', 'after_local_abort', 'after_not_executed')
            )"
            .to_owned(),
        ];
        if q.route_filter.is_some() {
            app_preds.push("a.route = :route".to_owned());
        }
        let app_cursor_mode: u8 = match q.after {
            None => 0,
            Some(c) if c.kind_rank == 0 => {
                app_preds.push("a.created_at_unix <= :cts".to_owned());
                1
            }
            Some(_) => {
                app_preds.push(
                    "(a.created_at_unix < :cts OR (a.created_at_unix = :cts AND a.approval_ref > :cid))"
                        .to_owned(),
                );
                2
            }
        };
        let app_sql = format!(
            "SELECT a.approval_ref, a.work_key, a.route, a.caller_uid, a.created_at_unix,
                    a.expires_at_unix, a.frozen_request_digest, a.frozen_request_json
             FROM approvals a
             WHERE {}
             ORDER BY a.created_at_unix DESC, a.approval_ref ASC
             LIMIT :limit",
            app_preds.join(" AND ")
        );
        let mut app_stmt = self
            .conn
            .prepare(&app_sql)
            .map_err(|e| format!("needs_action approvals prepare: {e}"))?;
        let mut app_rows = match (q.route_filter, app_cursor_mode, q.after) {
            (None, 0, _) => app_stmt.query(rusqlite::named_params! {
                ":now": q.effective_now,
                ":since": since,
                ":limit": fetch_lim,
            }),
            (Some(r), 0, _) => app_stmt.query(rusqlite::named_params! {
                ":now": q.effective_now,
                ":route": r,
                ":since": since,
                ":limit": fetch_lim,
            }),
            (None, 1, Some(c)) => app_stmt.query(rusqlite::named_params! {
                ":now": q.effective_now,
                ":since": since,
                ":cts": c.updated_at_unix,
                ":limit": fetch_lim,
            }),
            (Some(r), 1, Some(c)) => app_stmt.query(rusqlite::named_params! {
                ":now": q.effective_now,
                ":route": r,
                ":since": since,
                ":cts": c.updated_at_unix,
                ":limit": fetch_lim,
            }),
            (None, 2, Some(c)) => app_stmt.query(rusqlite::named_params! {
                ":now": q.effective_now,
                ":since": since,
                ":cts": c.updated_at_unix,
                ":cid": c.item_id.as_str(),
                ":limit": fetch_lim,
            }),
            (Some(r), 2, Some(c)) => app_stmt.query(rusqlite::named_params! {
                ":now": q.effective_now,
                ":route": r,
                ":since": since,
                ":cts": c.updated_at_unix,
                ":cid": c.item_id.as_str(),
                ":limit": fetch_lim,
            }),
            _ => unreachable!(),
        }
        .map_err(|e| format!("needs_action approvals query: {e}"))?;
        while let Some(r) = app_rows
            .next()
            .map_err(|e| format!("needs_action approvals next: {e}"))?
        {
            let approval_ref: String = r.get(0).map_err(|e| format!("na app ref: {e}"))?;
            let work_key: String = r.get(1).map_err(|e| format!("na app wk: {e}"))?;
            let route: String = r.get(2).map_err(|e| format!("na app route: {e}"))?;
            let caller_uid: u32 = r.get(3).map_err(|e| format!("na app uid: {e}"))?;
            let created_at_unix: i64 = r.get(4).map_err(|e| format!("na app created: {e}"))?;
            let expires_at_unix: i64 = r.get(5).map_err(|e| format!("na app expires: {e}"))?;
            if let Some(cur) = q.after
                && !key_is_after(created_at_unix, 1, &approval_ref, cur)
            {
                continue;
            }
            let dig: Option<String> = r.get(6).map_err(|e| format!("na app dig: {e}"))?;
            let raw: Option<String> = r.get(7).map_err(|e| format!("na app raw: {e}"))?;
            let (Some(d), Some(j)) = (dig.as_deref(), raw.as_deref()) else {
                return Err(format!(
                    "pending approval '{approval_ref}' missing frozen payload"
                ));
            };
            let frozen = decode_and_verify_frozen_request(j, d)?;
            let value = json!({
                "kind": "approval",
                "approval_ref": approval_ref,
                "work_key": work_key,
                "route": route,
                "caller_uid": caller_uid,
                "created_at_unix": created_at_unix,
                "expires_at_unix": expires_at_unix,
                "sum_debit": frozen.sum_debit,
                "action_bucket": "pending_approvals",
                "next": NextAction::Inspect,
            });
            merged.push(MergedEntry {
                sort_ts: created_at_unix,
                kind_rank: 1,
                item_id: approval_ref,
                value,
            });
        }

        merged.sort_by(|a, b| {
            Reverse(a.sort_ts)
                .cmp(&Reverse(b.sort_ts))
                .then_with(|| a.kind_rank.cmp(&b.kind_rank))
                .then_with(|| a.item_id.cmp(&b.item_id))
        });

        let has_more = merged.len() > q.limit;
        if has_more {
            merged.truncate(q.limit);
        }
        let keys: Vec<ListCursorKey> = merged
            .iter()
            .map(|e| ListCursorKey {
                kind_rank: e.kind_rank,
                updated_at_unix: e.sort_ts,
                item_id: e.item_id.clone(),
            })
            .collect();
        let items = merged.into_iter().map(|e| e.value).collect();
        Ok(PagedListResult {
            items,
            keys,
            has_more,
        })
    }
}

fn summarize_work_light_tx(
    tx: &Transaction<'_>,
    work_id: &str,
    is_closed: bool,
    current_revision: u32,
    limits: &TargetLimits,
) -> Result<WorkSummary, String> {
    let mut stmt = tx
        .prepare("SELECT revision, state FROM attempts WHERE work_id = ?1")
        .map_err(|e| format!("light summary prepare: {e}"))?;
    let rows = stmt
        .query_map(params![work_id], |r| {
            Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|e| format!("light summary query: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("light summary collect: {e}"))?;
    let mut summary = empty_work_summary(
        true,
        is_closed,
        current_revision.saturating_add(1),
        limits.max_attempts_per_work,
        limits.max_revisions_per_work,
        limits.max_local_aborts_per_revision,
    );
    for (rev, state) in rows {
        let kind = AttemptStateKind::parse(&state)?;
        summary = fold_attempt_into_summary(summary, current_revision, rev, kind);
    }
    Ok(summary)
}

pub(super) fn load_attempt_by_ref_tx(
    tx: &Transaction<'_>,
    attempt_ref: &str,
) -> Result<Option<AttemptRecord>, String> {
    tx.query_row(
        "SELECT a.attempt_ref, a.work_id, w.work_key, w.route, a.revision,
                a.admission_seq, a.state, a.route_snapshot_json, a.request_canonical_json,
                a.resolved_path, a.method, a.idempotency_key, a.policy_digest, a.sum_debit,
                a.approval_ref, a.approved_by_uid, a.receipt_fp, a.receipt_json,
                a.execution_id, a.execution_source, a.nonexec_id, a.lookup_count, a.created_at_unix, a.updated_at_unix
         FROM attempts a JOIN works w ON a.work_id = w.work_id
         WHERE a.attempt_ref = ?1",
        params![attempt_ref],
        map_attempt_row,
    )
    .optional()
    .map_err(|e| format!("load attempt by ref: {e}"))
}

pub(super) fn load_attempts_tx(
    tx: &Transaction<'_>,
    work_id: &str,
    work_key: &str,
    route: &str,
) -> Result<Vec<AttemptRecord>, String> {
    let mut stmt = tx
        .prepare(
            "SELECT attempt_ref, work_id, ?2, ?3, revision, admission_seq, state,
                    route_snapshot_json, request_canonical_json, resolved_path, method,
                    idempotency_key, policy_digest, sum_debit, approval_ref, approved_by_uid,
                    receipt_fp, receipt_json, execution_id, execution_source, nonexec_id,
                    lookup_count, created_at_unix, updated_at_unix
             FROM attempts WHERE work_id = ?1 ORDER BY admission_seq ASC",
        )
        .map_err(|e| format!("load attempts prepare: {e}"))?;
    let rows = stmt
        .query_map(params![work_id, work_key, route], map_attempt_row)
        .map_err(|e| format!("load attempts query: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("load attempts collect: {e}"))?;
    Ok(rows)
}

fn map_attempt_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AttemptRecord> {
    let seq: i64 = r.get(5)?;
    let admission_seq = u64::try_from(seq).ok().filter(|&n| n > 0).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Integer,
            format!("invalid non-positive admission_seq: {seq}").into(),
        )
    })?;
    let state: String = r.get(6)?;
    let kind = AttemptStateKind::parse(&state).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, e.into())
    })?;
    let rfp: Option<i64> = r.get(16)?;
    let receipt_json: Option<String> = r.get(17)?;
    if let Some(ref raw_rcpt) = receipt_json {
        serde_json::from_str::<Value>(raw_rcpt).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                17,
                rusqlite::types::Type::Text,
                format!("corrupt receipt_json: {e}").into(),
            )
        })?;
    }
    let execution_id: Option<String> = r.get(18)?;
    let execution_source: Option<String> = r.get(19)?;
    let nonexec_id: Option<String> = r.get(20)?;
    if kind == AttemptStateKind::ExecutionConfirmed && execution_source.is_none() {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            19,
            rusqlite::types::Type::Text,
            "execution_confirmed attempt missing execution_source".into(),
        ));
    }
    if kind == AttemptStateKind::NotExecuted
        && nonexec_id.as_deref().is_none_or(|s| s.trim().is_empty())
    {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            20,
            rusqlite::types::Type::Text,
            "not_executed attempt missing nonexec_id".into(),
        ));
    }
    Ok(AttemptRecord {
        attempt_ref: r.get(0)?,
        work_id: r.get(1)?,
        work_key: r.get(2)?,
        route: r.get(3)?,
        revision: r.get(4)?,
        admission_seq,
        state,
        route_snapshot_json: r.get(7)?,
        request_canonical_json: r.get(8)?,
        resolved_path: r.get(9)?,
        method: r.get(10)?,
        idempotency_key: r.get(11)?,
        policy_digest: r.get(12)?,
        sum_debit: r.get(13)?,
        approval_ref: r.get(14)?,
        approved_by_uid: r.get(15)?,
        receipt_fp: rfp.map(|v| v as u64),
        receipt_json,
        execution_id,
        execution_source,
        nonexec_id,
        lookup_count: r.get(21)?,
        created_at_unix: r.get(22)?,
        updated_at_unix: r.get(23)?,
    })
}

fn summarize_work_with_faults(
    exists: bool,
    is_closed: bool,
    current_revision: u32,
    attempts: &[AttemptRecord],
    limits: &TargetLimits,
    failed_evidence_attempts: &HashSet<String>,
) -> Result<WorkSummary, String> {
    let revisions_used = if exists {
        current_revision.saturating_add(1)
    } else {
        0
    };
    let mut summary = empty_work_summary(
        exists,
        is_closed,
        revisions_used,
        limits.max_attempts_per_work,
        limits.max_revisions_per_work,
        limits.max_local_aborts_per_revision,
    );
    for a in attempts {
        let mut kind = AttemptStateKind::parse(&a.state)?;
        if kind == AttemptStateKind::Admitted && failed_evidence_attempts.contains(&a.attempt_ref) {
            kind = AttemptStateKind::OutcomeUnknown;
        }
        summary = fold_attempt_into_summary(summary, current_revision, a.revision, kind);
    }
    Ok(summary)
}

pub(super) fn summarize_work(
    exists: bool,
    is_closed: bool,
    current_revision: u32,
    attempts: &[AttemptRecord],
    limits: &TargetLimits,
) -> Result<WorkSummary, String> {
    summarize_work_with_faults(
        exists,
        is_closed,
        current_revision,
        attempts,
        limits,
        &HashSet::new(),
    )
}
