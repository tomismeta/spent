#![forbid(unsafe_code)]

use crate::ipc::NextAction;
use crate::json_strict::{canonical_json, decode_strict_object, sha256_hex_parts};
use crate::os::{available_bytes, random_uuid_v4};
use crate::policy_core::{
    StoredApprovalStateCore, can_acquire_key_slot_core, can_admit_risk_slot_core,
    is_approval_expired_core, occupied_keys_core,
};
use crate::route::{FieldThreshold, RequestProjection, TargetLimits};
use crate::storage::admission::{
    AllowanceLimits, check_allowance_gate_tx, count_disjoint_live_pending_tx,
    count_risk_slots_used_tx,
};
use crate::storage::query::{AttemptView, load_attempts_tx, summarize_work};
use crate::storage::witness::{TombstoneSealInput, tombstone_seal_step_digest};
use crate::storage::{
    AuthorityStore, ClockWaterUpdate, LifecycleState, WitnessedAction, WitnessedError,
    apply_failed_evidence_overlay, recompute_and_update_work_projection_tx,
};
use crate::work::{
    ApprovalActionCore, ApprovalLifecycleCore, ApprovalTransitionInputCore, WorkDisposition,
    apply_approval_transition_core, evaluate_work_disposition,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;

pub const MAX_PENDING_APPROVALS: usize = 64;
pub const MAX_RETAINED_APPROVALS: usize = 128;
pub const MAX_APPROVAL_FROZEN_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_APPROVAL_ROW_BYTES: usize = 256 * 1024;
pub const MAX_APPROVAL_REASON_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenRequest {
    pub work_id: String,
    pub revision: i64,
    pub prior_attempt_ref: Option<String>,
    pub binding_fp: String,
    pub credential_fp: String,
    pub intent_digest: String,
    pub sum_debit: i64,
    pub threshold: Option<FieldThreshold>,
    pub canonical_params: String,
    pub projection: RequestProjection,
}

#[derive(Clone, Debug)]
pub struct ApprovalRow {
    pub approval_ref: String,
    pub work_key: String,
    pub route: String,
    pub caller_uid: u32,
    pub params_digest: String,
    pub policy_digest: String,
    pub frozen_request_digest: Option<String>,
    pub frozen_request_json: Option<String>,
    pub state: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub decided_at_unix: Option<i64>,
    pub invalidation_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct WorkTombstoneRow {
    pub work_key: String,
    pub seal_seq: u64,
    pub route: String,
    pub caller_uid: u32,
    pub approval_ref: String,
    pub state: String,
    pub decided_at_unix: i64,
    pub operator_uid: Option<u32>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApprovalSummary {
    pub approval_ref: String,
    pub route: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalidation_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ApprovalSummary {
    pub fn next_action(&self) -> NextAction {
        match self.state.as_str() {
            "pending" => NextAction::Inspect,
            "denied" | "withdrawn" | "expired" | "invalidated" => NextAction::Done,
            _ => NextAction::OperatorRequired,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ApprovalListItem {
    pub approval_ref: String,
    pub work_key: String,
    pub route: String,
    pub caller_uid: u32,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub sum_debit: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct ApprovalHealthStats {
    pub pending_count: usize,
    pub disjoint_pending_count: usize,
    pub oldest_pending_age_secs: Option<u64>,
    pub retained_count: usize,
    pub frozen_bytes_used: usize,
    pub non_evictable_count: usize,
    pub non_evictable_bytes: usize,
}

#[derive(Debug)]
pub(crate) enum ApprovalStoreError {
    StorageFault(String),
    PostCommitUncertain(String),
}

#[derive(Clone, Debug)]
pub(crate) enum PhaseBApproval {
    None,
    Replaceable,
    Unauthorized,
    ExistingPending {
        approval_ref: String,
        expires_at_unix: i64,
    },
    WorkBindingConflict(String),
    Tombstoned {
        state: String,
        approval_ref: String,
    },
}

#[derive(Debug)]
pub(crate) enum ApprovalCreateOutcome {
    Created {
        approval_ref: String,
        expires_at_unix: i64,
    },
    Reused {
        approval_ref: String,
        expires_at_unix: i64,
    },
    Unauthorized,
    WorkBindingConflict(String),
    WorkIntentMismatch(String),
    Tombstoned {
        state: String,
        approval_ref: String,
    },
    ReplayedWork {
        disposition: WorkDisposition,
        attempt_ref: String,
        revision: u32,
        receipt: Option<Value>,
        execution_id: Option<String>,
        execution_source: Option<String>,
    },
    ReplayedRefusal {
        attempt_ref: String,
        revision: u32,
    },
    BlockedWork {
        disposition: WorkDisposition,
        attempt_ref: Option<String>,
        revision: Option<u32>,
    },
    AllowanceExceeded {
        status: &'static str,
        detail: String,
    },
    TargetGated {
        status: String,
        detail: Option<String>,
        retry_after_secs: u64,
    },
    ClockDiscontinuity(String),
    CapacityExceeded,
    RequestTooLarge,
}

#[derive(Debug)]
pub(crate) enum ApprovalDenyOutcome {
    Denied {
        approval_ref: String,
        work_key: String,
        seal_seq: u64,
    },
    NotFound,
    AlreadyConsumed {
        approval_ref: String,
        work_key: String,
        attempt_ref: String,
    },
    AlreadyDenied {
        work_key: String,
    },
    AlreadyWithdrawn {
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
}

#[derive(Debug)]
pub(crate) enum ApprovalWithdrawOutcome {
    Withdrawn {
        approval_ref: String,
        work_key: String,
        seal_seq: u64,
    },
    AlreadyWithdrawn {
        approval_ref: String,
        work_key: String,
    },
    WorkAlreadyAdmitted {
        work_key: String,
    },
    NotFound,
    AlreadyDenied {
        work_key: String,
    },
    AlreadyConsumed {
        approval_ref: String,
        work_key: String,
        attempt_ref: String,
    },
    Invalidated {
        work_key: String,
    },
    Expired {
        work_key: String,
    },
    Unauthorized,
    ClockDiscontinuity(String),
}

pub fn encode_frozen_request(frozen: &FrozenRequest) -> Result<(String, String), String> {
    let val = serde_json::to_value(frozen).map_err(|e| format!("frozen request encode: {e}"))?;
    let canon = canonical_json(&val);
    let digest = sha256_hex_parts(&[b"spent.frozen_request.v1\0", canon.as_bytes()]);
    Ok((canon, digest))
}

pub fn decode_and_verify_frozen_request(
    raw_json: &str,
    expected_digest: &str,
) -> Result<FrozenRequest, String> {
    if raw_json.is_empty() || raw_json.len() > MAX_APPROVAL_ROW_BYTES {
        return Err(format!(
            "frozen_request_json length {} out of bounds (1..={MAX_APPROVAL_ROW_BYTES})",
            raw_json.len()
        ));
    }
    let val = decode_strict_object(raw_json.as_bytes(), None)
        .map_err(|e| format!("corrupt frozen_request_json: {e}"))?;
    let parsed: FrozenRequest =
        serde_json::from_value(val).map_err(|e| format!("corrupt FrozenRequest fields: {e}"))?;
    let (canon, digest) = encode_frozen_request(&parsed)?;
    if canon != raw_json {
        return Err("noncanonical frozen_request_json detected".into());
    }
    if digest != expected_digest {
        return Err("frozen_request_digest mismatch detected".into());
    }
    Ok(parsed)
}

pub(crate) struct PendingApprovalRequest<'a> {
    pub work_key: &'a str,
    pub route: &'a str,
    pub caller_uid: u32,
    pub params_digest: &'a str,
    pub policy_digest: &'a str,
    pub binding_fp: &'a str,
    pub credential_fp: &'a str,
    pub allowance: AllowanceLimits,
    pub ttl_secs: u64,
    pub effective_now: i64,
    pub frozen: &'a FrozenRequest,
    pub limits: &'a TargetLimits,
    pub reconciling_works: &'a HashSet<String>,
    pub failed_evidence_attempts: &'a HashSet<String>,
}

const SQL_LOAD_APPROVAL_BY_REF: &str = "SELECT approval_ref, work_key, route, caller_uid, params_digest, policy_digest, \
    frozen_request_digest, frozen_request_json, state, created_at_unix, \
    expires_at_unix, decided_at_unix, invalidation_reason \
    FROM approvals WHERE approval_ref = ?1";

const SQL_LOAD_APPROVAL_BY_WORK_KEY: &str = "SELECT approval_ref, work_key, route, caller_uid, params_digest, policy_digest, \
    frozen_request_digest, frozen_request_json, state, created_at_unix, \
    expires_at_unix, decided_at_unix, invalidation_reason \
    FROM approvals WHERE work_key = ?1";

const SQL_LOAD_TOMBSTONE_BY_WORK_KEY: &str = "SELECT work_key, seal_seq, route, caller_uid, approval_ref, params_digest, \
    policy_digest, state, decided_at_unix, operator_uid, reason \
    FROM work_tombstones WHERE work_key = ?1";

const SQL_LOAD_TOMBSTONE_BY_REF: &str = "SELECT work_key, seal_seq, route, caller_uid, approval_ref, params_digest, \
    policy_digest, state, decided_at_unix, operator_uid, reason \
    FROM work_tombstones WHERE approval_ref = ?1";

pub(crate) fn load_approval_by_ref(
    conn: &Connection,
    approval_ref: &str,
) -> Result<Option<ApprovalRow>, String> {
    conn.query_row(
        SQL_LOAD_APPROVAL_BY_REF,
        params![approval_ref],
        row_to_approval,
    )
    .optional()
    .map_err(|e| format!("approval lookup by ref: {e}"))
}

pub(crate) fn load_approval_by_work_key(
    conn: &Connection,
    work_key: &str,
) -> Result<Option<ApprovalRow>, String> {
    conn.query_row(
        SQL_LOAD_APPROVAL_BY_WORK_KEY,
        params![work_key],
        row_to_approval,
    )
    .optional()
    .map_err(|e| format!("approval lookup by work_key: {e}"))
}

pub(crate) fn load_tombstone_by_work_key(
    conn: &Connection,
    work_key: &str,
) -> Result<Option<WorkTombstoneRow>, String> {
    conn.query_row(
        SQL_LOAD_TOMBSTONE_BY_WORK_KEY,
        params![work_key],
        row_to_tombstone,
    )
    .optional()
    .map_err(|e| format!("tombstone lookup by work_key: {e}"))
}

pub(crate) fn load_tombstone_by_ref(
    conn: &Connection,
    approval_ref: &str,
) -> Result<Option<WorkTombstoneRow>, String> {
    conn.query_row(
        SQL_LOAD_TOMBSTONE_BY_REF,
        params![approval_ref],
        row_to_tombstone,
    )
    .optional()
    .map_err(|e| format!("tombstone lookup by ref: {e}"))
}

pub(crate) fn lookup_consumed_approval(
    conn: &Connection,
    approval_ref: &str,
) -> Result<Option<(String, String)>, String> {
    conn.query_row(
        "SELECT a.attempt_ref, w.work_key
         FROM attempts a JOIN works w ON a.work_id = w.work_id
         WHERE a.approval_ref = ?1",
        params![approval_ref],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(|e| format!("consumed approval lookup: {e}"))
}

fn row_to_approval(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRow> {
    Ok(ApprovalRow {
        approval_ref: r.get(0)?,
        work_key: r.get(1)?,
        route: r.get(2)?,
        caller_uid: r.get(3)?,
        params_digest: r.get(4)?,
        policy_digest: r.get(5)?,
        frozen_request_digest: r.get(6)?,
        frozen_request_json: r.get(7)?,
        state: r.get(8)?,
        created_at_unix: r.get(9)?,
        expires_at_unix: r.get(10)?,
        decided_at_unix: r.get(11)?,
        invalidation_reason: r.get(12)?,
    })
}

fn row_to_tombstone(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkTombstoneRow> {
    let raw_seq: i64 = r.get(1)?;
    let seal_seq = u64::try_from(raw_seq)
        .ok()
        .filter(|&s| s > 0)
        .ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Integer,
                format!("invalid tombstone seal_seq: {raw_seq}").into(),
            )
        })?;
    Ok(WorkTombstoneRow {
        work_key: r.get(0)?,
        seal_seq,
        route: r.get(2)?,
        caller_uid: r.get(3)?,
        approval_ref: r.get(4)?,
        state: r.get(7)?,
        decided_at_unix: r.get(8)?,
        operator_uid: r.get(9)?,
        reason: r.get(10)?,
    })
}

pub(super) fn verify_approvals_invariants_conn(
    conn: &Connection,
    effective_now: i64,
) -> Result<(), String> {
    let mut stmt = conn
        .prepare(
            "SELECT approval_ref, state, expires_at_unix, frozen_request_digest, frozen_request_json
             FROM approvals ORDER BY approval_ref ASC",
        )
        .map_err(|e| format!("approvals invariant prepare: {e}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("approvals invariant query: {e}"))?;
    let mut count = 0usize;
    let mut live_pending = 0usize;
    let mut total_bytes = 0usize;
    while let Some(r) = rows
        .next()
        .map_err(|e| format!("approvals invariant next: {e}"))?
    {
        let aref: String = r.get(0).map_err(|e| format!("approvals ref: {e}"))?;
        let state: String = r.get(1).map_err(|e| format!("approvals state: {e}"))?;
        let expires_at_unix: i64 = r.get(2).map_err(|e| format!("approvals exp: {e}"))?;
        let dig: Option<String> = r.get(3).map_err(|e| format!("approvals dig: {e}"))?;
        let raw: Option<String> = r.get(4).map_err(|e| format!("approvals raw: {e}"))?;
        match StoredApprovalStateCore::parse(&state)? {
            StoredApprovalStateCore::Pending => {
                let (Some(d), Some(j)) = (dig.as_deref(), raw.as_deref()) else {
                    return Err(format!("pending approval '{aref}' missing frozen request"));
                };
                decode_and_verify_frozen_request(j, d)
                    .map_err(|e| format!("approval '{aref}' invariant violation: {e}"))?;
                total_bytes = total_bytes.saturating_add(j.len());
                if !is_approval_expired_core(effective_now, expires_at_unix) {
                    live_pending += 1;
                }
            }
            StoredApprovalStateCore::Expired | StoredApprovalStateCore::Invalidated => {
                if dig.is_some() || raw.is_some() {
                    return Err(format!(
                        "non-pending approval '{aref}' retains forbidden frozen payload"
                    ));
                }
            }
        }
        count += 1;
    }
    if live_pending > MAX_PENDING_APPROVALS {
        return Err(format!(
            "live pending approvals count {live_pending} exceeds MAX_PENDING_APPROVALS ({MAX_PENDING_APPROVALS})"
        ));
    }
    if count > MAX_RETAINED_APPROVALS {
        return Err(format!(
            "approvals count {count} exceeds MAX_RETAINED_APPROVALS ({MAX_RETAINED_APPROVALS})"
        ));
    }
    if total_bytes > MAX_APPROVAL_FROZEN_BYTES {
        return Err(format!(
            "approvals frozen_bytes {total_bytes} exceeds MAX_APPROVAL_FROZEN_BYTES ({MAX_APPROVAL_FROZEN_BYTES})"
        ));
    }
    Ok(())
}

pub(crate) fn consumed_approval_metadata_json(
    row: &ApprovalRow,
    frozen: &FrozenRequest,
) -> Result<String, String> {
    let val = json!({
        "created_at_unix": row.created_at_unix,
        "expires_at_unix": row.expires_at_unix,
        "prior_attempt_ref": frozen.prior_attempt_ref,
        "threshold": frozen.threshold,
    });
    Ok(canonical_json(&val))
}

fn format_request_view(proj: &RequestProjection) -> Value {
    json!({
        "method": proj.method,
        "origin": proj.origin,
        "path": proj.resolved_path,
        "headers": proj.headers,
        "body_encoding": proj.body_encoding,
        "body": proj.wire_body,
        "idempotency_key": proj.idempotency_key,
    })
}

fn plan_approval_evictions_excluding(
    tx: &Transaction<'_>,
    effective_now: i64,
    incoming_bytes: usize,
    exclude_ref: Option<&str>,
) -> Result<Option<Vec<String>>, String> {
    let mut stmt = tx
        .prepare(
            "SELECT approval_ref, state, created_at_unix, expires_at_unix,
                    COALESCE(octet_length(frozen_request_json), 0)
             FROM approvals",
        )
        .map_err(|e| format!("eviction scan prepare: {e}"))?;
    let rows: Vec<(String, String, i64, i64, usize)> = stmt
        .query_map([], |r| {
            let sz: i64 = r.get(4)?;
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                usize::try_from(sz).unwrap_or(0),
            ))
        })
        .map_err(|e| format!("eviction scan query: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("eviction scan collect: {e}"))?;

    let mut cur_count = 0usize;
    let mut cur_bytes = 0usize;
    let mut candidates: Vec<(u8, i64, String, usize)> = Vec::new();
    for (aref, state, created, expires, sz) in rows {
        if exclude_ref == Some(aref.as_str()) {
            continue;
        }
        cur_count = cur_count.saturating_add(1);
        cur_bytes = cur_bytes.saturating_add(sz);
        let expired = is_approval_expired_core(effective_now, expires);
        let tier = match (state.as_str(), expired) {
            ("expired", _) | ("invalidated", _) => Some(1),
            ("pending", true) => Some(2),
            ("pending", false) => None,
            _ => Some(1),
        };
        if let Some(t) = tier {
            candidates.push((t, created, aref, sz));
        }
    }
    if cur_count < MAX_RETAINED_APPROVALS
        && cur_bytes.saturating_add(incoming_bytes) <= MAX_APPROVAL_FROZEN_BYTES
    {
        return Ok(Some(Vec::new()));
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

    let mut victims = Vec::new();
    for (_, _, aref, sz) in candidates {
        if cur_count < MAX_RETAINED_APPROVALS
            && cur_bytes.saturating_add(incoming_bytes) <= MAX_APPROVAL_FROZEN_BYTES
        {
            break;
        }
        victims.push(aref);
        cur_count = cur_count.saturating_sub(1);
        cur_bytes = cur_bytes.saturating_sub(sz);
    }

    if cur_count < MAX_RETAINED_APPROVALS
        && cur_bytes.saturating_add(incoming_bytes) <= MAX_APPROVAL_FROZEN_BYTES
    {
        Ok(Some(victims))
    } else {
        Ok(None)
    }
}

impl AuthorityStore {
    pub(crate) fn lookup_approval_phase_b(
        &self,
        work_key: &str,
        caller_uid: u32,
        route: &str,
        params_digest: &str,
        effective_now: i64,
    ) -> Result<PhaseBApproval, String> {
        if let Some(tomb) = load_tombstone_by_work_key(&self.conn, work_key)? {
            if tomb.caller_uid != caller_uid {
                return Ok(PhaseBApproval::Unauthorized);
            }
            return Ok(PhaseBApproval::Tombstoned {
                state: tomb.state,
                approval_ref: tomb.approval_ref,
            });
        }
        let Some(row) = load_approval_by_work_key(&self.conn, work_key)? else {
            return Ok(PhaseBApproval::None);
        };
        let expired = is_approval_expired_core(effective_now, row.expires_at_unix);
        match row.state.as_str() {
            "pending" if !expired => {
                if row.caller_uid != caller_uid {
                    return Ok(PhaseBApproval::Unauthorized);
                }
                if row.route == route && row.params_digest == params_digest {
                    Ok(PhaseBApproval::ExistingPending {
                        approval_ref: row.approval_ref,
                        expires_at_unix: row.expires_at_unix,
                    })
                } else {
                    Ok(PhaseBApproval::WorkBindingConflict(format!(
                        "work_key '{work_key}' already has a pending approval for route '{}' with different parameters",
                        row.route
                    )))
                }
            }
            _ => Ok(PhaseBApproval::Replaceable),
        }
    }

    pub(crate) fn create_or_reuse_pending_approval(
        &mut self,
        req: PendingApprovalRequest<'_>,
    ) -> Result<ApprovalCreateOutcome, ApprovalStoreError> {
        let (frozen_json, frozen_digest) =
            encode_frozen_request(req.frozen).map_err(ApprovalStoreError::StorageFault)?;
        if frozen_json.len() > MAX_APPROVAL_ROW_BYTES {
            return Ok(ApprovalCreateOutcome::RequestTooLarge);
        }
        let ttl_i64 = i64::try_from(req.ttl_secs)
            .map_err(|_| ApprovalStoreError::StorageFault("ttl_secs overflow".to_owned()))?;
        let root_path = self.root_path.clone();
        let (committed_works, committed_disjoint_tombstones) = self
            .committed_works_and_disjoint_tombstones()
            .map_err(ApprovalStoreError::StorageFault)?;

        let res = self.run_witnessed_tx::<ApprovalCreateOutcome, String, _>(|tx, auth| {
            let tx_now = req.effective_now.max(auth.clock_high_water_unix);
            let expires_at_unix = tx_now
                .checked_add(ttl_i64)
                .ok_or_else(|| "approval expiry timestamp overflow".to_owned())?;

            type ExistingWorkRow = (String, String, String, String, String, u32, u32, Option<i64>);
            let existing_work: Option<ExistingWorkRow> = tx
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
                .map_err(|e| format!("approval create work lookup: {e}"))?;

            let mut existing_work_id: Option<String> = None;
            if let Some((wid, rname, bfp, idig, pdig, cur_rev, stored_uid, close_seq)) = existing_work {
                if stored_uid != req.caller_uid {
                    return Ok(WitnessedAction::NoChange(ApprovalCreateOutcome::Unauthorized));
                }
                if rname != req.route || pdig != req.params_digest {
                    return Ok(WitnessedAction::NoChange(
                        ApprovalCreateOutcome::WorkBindingConflict(format!(
                            "work_key '{}' already bound to route '{rname}' with different parameters",
                            req.work_key
                        )),
                    ));
                }
                let mut atts = load_attempts_tx(tx, &wid, req.work_key, &rname)?;
                apply_failed_evidence_overlay(&mut atts, req.failed_evidence_attempts);
                let sum = summarize_work(true, close_seq.is_some(), cur_rev, &atts, req.limits)?;
                let disp = evaluate_work_disposition(sum);
                if matches!(
                    disp,
                    WorkDisposition::ExecutionConfirmed | WorkDisposition::HttpSuccessValidated
                ) {
                    let winning = atts
                        .into_iter()
                        .rev()
                        .find(|a| {
                            a.state == "execution_confirmed"
                                || (disp == WorkDisposition::HttpSuccessValidated
                                    && a.state == "http_success_validated")
                        })
                        .ok_or_else(|| "missing positive attempt for settled work".to_owned())?;
                    let receipt = match winning.receipt_json.as_deref() {
                        Some(raw) => Some(
                            serde_json::from_str::<Value>(raw)
                                .map_err(|e| format!("corrupt receipt_json: {e}"))?,
                        ),
                        None => None,
                    };
                    return Ok(WitnessedAction::NoChange(
                        ApprovalCreateOutcome::ReplayedWork {
                            disposition: disp,
                            attempt_ref: winning.attempt_ref,
                            revision: winning.revision,
                            receipt,
                            execution_id: winning.execution_id,
                            execution_source: winning.execution_source,
                        },
                    ));
                }
                if disp == WorkDisposition::HttpRefusalValidated {
                    let refusing = atts
                        .into_iter()
                        .rev()
                        .find(|a| a.state == "http_refusal_validated")
                        .ok_or_else(|| "missing refusal attempt for refused work".to_owned())?;
                    return Ok(WitnessedAction::NoChange(
                        ApprovalCreateOutcome::ReplayedRefusal {
                            attempt_ref: refusing.attempt_ref,
                            revision: refusing.revision,
                        },
                    ));
                }
                if disp != WorkDisposition::Eligible {
                    let last = atts.into_iter().last();
                    return Ok(WitnessedAction::NoChange(
                        ApprovalCreateOutcome::BlockedWork {
                            disposition: disp,
                            attempt_ref: last.as_ref().map(|a| a.attempt_ref.clone()),
                            revision: last.as_ref().map(|a| a.revision),
                        },
                    ));
                }
                let latest_ref = atts.last().map(|a| a.attempt_ref.as_str());
                if bfp != req.binding_fp
                    || idig != req.frozen.intent_digest
                    || wid != req.frozen.work_id
                    || i64::from(cur_rev) != req.frozen.revision
                    || latest_ref != req.frozen.prior_attempt_ref.as_deref()
                {
                    return Ok(WitnessedAction::NoChange(
                        ApprovalCreateOutcome::WorkIntentMismatch(format!(
                            "current route projection for work_key '{}' no longer matches the prior revision's intent",
                            req.work_key
                        )),
                    ));
                }
                existing_work_id = Some(wid);
            } else if req.frozen.prior_attempt_ref.is_some() {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::WorkIntentMismatch(format!(
                        "prior attempt state changed for work_key '{}'",
                        req.work_key
                    )),
                ));
            }

            if let Some(tomb) = load_tombstone_by_work_key(tx, req.work_key)? {
                if tomb.caller_uid != req.caller_uid {
                    return Ok(WitnessedAction::NoChange(ApprovalCreateOutcome::Unauthorized));
                }
                return Ok(WitnessedAction::NoChange(ApprovalCreateOutcome::Tombstoned {
                    state: tomb.state,
                    approval_ref: tomb.approval_ref,
                }));
            }

            let mut replaceable_ref: Option<String> = None;
            if let Some(existing_app) = load_approval_by_work_key(tx, req.work_key)? {
                let expired = is_approval_expired_core(tx_now, existing_app.expires_at_unix);
                match existing_app.state.as_str() {
                    "pending" if !expired => {
                        if existing_app.caller_uid != req.caller_uid {
                            return Ok(WitnessedAction::NoChange(
                                ApprovalCreateOutcome::Unauthorized,
                            ));
                        }
                        if existing_app.route == req.route
                            && existing_app.params_digest == req.params_digest
                        {
                            return Ok(WitnessedAction::NoChange(ApprovalCreateOutcome::Reused {
                                approval_ref: existing_app.approval_ref,
                                expires_at_unix: existing_app.expires_at_unix,
                            }));
                        }
                        return Ok(WitnessedAction::NoChange(
                            ApprovalCreateOutcome::WorkBindingConflict(format!(
                                "work_key '{}' already has a pending approval with different route or parameters",
                                req.work_key
                            )),
                        ));
                    }
                    _ => {
                        replaceable_ref = Some(existing_app.approval_ref);
                    }
                }
            }

            if let Some(ref disc) = auth.clock_discontinuity {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::ClockDiscontinuity(disc.clone()),
                ));
            }
            if auth.lifecycle != LifecycleState::Running {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::TargetGated {
                        status: auth.lifecycle.as_str().to_owned(),
                        detail: auth.pause_reason.clone(),
                        retry_after_secs: 5,
                    },
                ));
            }
            if auth.binding_fp.as_deref() != Some(req.binding_fp)
                || auth.credential_fp != req.credential_fp
            {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::TargetGated {
                        status: "binding_unverified".into(),
                        detail: None,
                        retry_after_secs: 1,
                    },
                ));
            }
            if let Some(ref wid) = existing_work_id
                && req.reconciling_works.contains(wid)
            {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::TargetGated {
                        status: "reconciliation_in_progress".into(),
                        detail: None,
                        retry_after_secs: 1,
                    },
                ));
            }

            if let Some((status, detail)) =
                check_allowance_gate_tx(tx, auth, req.allowance, req.frozen.sum_debit)?
            {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::AllowanceExceeded { status, detail },
                ));
            }

            let risk_slots = count_risk_slots_used_tx(tx)?;
            if !can_admit_risk_slot_core(risk_slots, 0, req.limits.max_unresolved_attempts) {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::TargetGated {
                        status: "max_unresolved_attempts_reached".into(),
                        detail: None,
                        retry_after_secs: 30,
                    },
                ));
            }

            let disjoint_pending = count_disjoint_live_pending_tx(tx, tx_now)?;
            let occupied = occupied_keys_core(
                committed_works,
                committed_disjoint_tombstones,
                disjoint_pending,
            );
            if !can_acquire_key_slot_core(
                existing_work_id.is_some(),
                occupied,
                req.limits.max_work_keys,
            ) {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::TargetGated {
                        status: "max_work_keys_reached".into(),
                        detail: None,
                        retry_after_secs: 60,
                    },
                ));
            }

            let free_bytes = available_bytes(&root_path)
                .map_err(|e| format!("statvfs free disk check failed: {e}"))?;
            if free_bytes < req.limits.min_free_disk_bytes {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::TargetGated {
                        status: "insufficient_free_disk_reserve".into(),
                        detail: None,
                        retry_after_secs: 60,
                    },
                ));
            }

            let live_pending: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM approvals WHERE state = 'pending' AND expires_at_unix > ?1",
                    params![tx_now],
                    |r| r.get(0),
                )
                .map_err(|e| format!("count live pending approvals: {e}"))?;
            if usize::try_from(live_pending).unwrap_or(usize::MAX) >= MAX_PENDING_APPROVALS {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::CapacityExceeded,
                ));
            }

            let Some(evict_refs) = plan_approval_evictions_excluding(
                tx,
                tx_now,
                frozen_json.len(),
                replaceable_ref.as_deref(),
            )?
            else {
                return Ok(WitnessedAction::NoChange(
                    ApprovalCreateOutcome::CapacityExceeded,
                ));
            };

            if let Some(old_ref) = replaceable_ref {
                tx.execute(
                    "DELETE FROM approvals WHERE approval_ref = ?1",
                    params![old_ref],
                )
                .map_err(|e| format!("delete replaceable approval: {e}"))?;
            }
            for victim in evict_refs {
                tx.execute(
                    "DELETE FROM approvals WHERE approval_ref = ?1",
                    params![victim],
                )
                .map_err(|e| format!("eviction delete: {e}"))?;
            }

            let approval_ref = format!(
                "apr-{}",
                random_uuid_v4().map_err(|e| format!("entropy: {e}"))?
            );
            tx.execute(
                "INSERT INTO approvals (
                    approval_ref, work_key, route, caller_uid, params_digest, policy_digest,
                    frozen_request_digest, frozen_request_json, state, created_at_unix,
                    expires_at_unix, decided_at_unix, invalidation_reason
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, NULL, NULL)",
                params![
                    approval_ref,
                    req.work_key,
                    req.route,
                    req.caller_uid,
                    req.params_digest,
                    req.policy_digest,
                    frozen_digest,
                    frozen_json,
                    tx_now,
                    expires_at_unix
                ],
            )
            .map_err(|e| format!("insert pending approval: {e}"))?;

            Ok(WitnessedAction::Commit {
                value: ApprovalCreateOutcome::Created {
                    approval_ref,
                    expires_at_unix,
                },
                clock: ClockWaterUpdate::Max(tx_now),
                attempt_ref: None,
            })
        });

        match res {
            Ok(out) => Ok(out),
            Err(WitnessedError::PreCommit(m)) | Err(WitnessedError::Continuity(m)) => {
                Err(ApprovalStoreError::StorageFault(m))
            }
            Err(WitnessedError::PostCommit { detail, .. }) => {
                Err(ApprovalStoreError::PostCommitUncertain(detail))
            }
        }
    }

    pub(crate) fn withdraw_approval(
        &mut self,
        work_key: &str,
        approval_ref: &str,
        caller_uid: u32,
        effective_now: i64,
    ) -> Result<ApprovalWithdrawOutcome, ApprovalStoreError> {
        enum Outcome {
            Sealed(ApprovalWithdrawOutcome),
            Other(ApprovalWithdrawOutcome),
        }
        let res = self.run_witnessed_tx::<Outcome, String, _>(|tx, auth| {
            let tx_now = effective_now.max(auth.clock_high_water_unix);
            if let Some(tomb) = load_tombstone_by_work_key(tx, work_key)? {
                if tomb.caller_uid != caller_uid {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::Unauthorized,
                    )));
                }
                if tomb.state == "withdrawn" && tomb.approval_ref == approval_ref {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::AlreadyWithdrawn {
                            approval_ref: tomb.approval_ref,
                            work_key: tomb.work_key,
                        },
                    )));
                }
                if tomb.state == "denied" {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::AlreadyDenied {
                            work_key: tomb.work_key,
                        },
                    )));
                }
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalWithdrawOutcome::NotFound,
                )));
            }

            let work_exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM works WHERE work_key = ?1)",
                    params![work_key],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(|e| format!("withdraw work exists check: {e}"))?
                != 0;
            if work_exists {
                let stored_uid: u32 = tx
                    .query_row(
                        "SELECT caller_uid FROM works WHERE work_key = ?1",
                        params![work_key],
                        |r| r.get(0),
                    )
                    .map_err(|e| format!("withdraw work caller lookup: {e}"))?;
                if stored_uid != caller_uid {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::Unauthorized,
                    )));
                }
                if let Some((attempt_ref, consumed_wk)) = lookup_consumed_approval(tx, approval_ref)?
                    && consumed_wk == work_key
                {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::AlreadyConsumed {
                            approval_ref: approval_ref.to_owned(),
                            work_key: consumed_wk,
                            attempt_ref,
                        },
                    )));
                }
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalWithdrawOutcome::WorkAlreadyAdmitted {
                        work_key: work_key.to_owned(),
                    },
                )));
            }

            if let Some((attempt_ref, consumed_wk)) = lookup_consumed_approval(tx, approval_ref)? {
                if consumed_wk == work_key {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::AlreadyConsumed {
                            approval_ref: approval_ref.to_owned(),
                            work_key: consumed_wk,
                            attempt_ref,
                        },
                    )));
                }
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalWithdrawOutcome::NotFound,
                )));
            }

            let Some(row) = load_approval_by_work_key(tx, work_key)? else {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalWithdrawOutcome::NotFound,
                )));
            };
            if row.approval_ref != approval_ref {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalWithdrawOutcome::NotFound,
                )));
            }
            if row.caller_uid != caller_uid {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalWithdrawOutcome::Unauthorized,
                )));
            }
            if let Some(ref disc) = auth.clock_discontinuity {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalWithdrawOutcome::ClockDiscontinuity(disc.clone()),
                )));
            }
            match StoredApprovalStateCore::parse(&row.state)? {
                StoredApprovalStateCore::Expired => {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::Expired {
                            work_key: row.work_key,
                        },
                    )));
                }
                StoredApprovalStateCore::Invalidated => {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalWithdrawOutcome::Invalidated {
                            work_key: row.work_key,
                        },
                    )));
                }
                StoredApprovalStateCore::Pending => {}
            }
            if is_approval_expired_core(tx_now, row.expires_at_unix) {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'expired',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = NULL
                     WHERE approval_ref = ?2 AND state = 'pending'",
                    params![tx_now, approval_ref],
                )
                .map_err(|e| format!("materialize expired approval on withdraw: {e}"))?;
                return Ok(WitnessedAction::Commit {
                    value: Outcome::Other(ApprovalWithdrawOutcome::Expired {
                        work_key: row.work_key,
                    }),
                    clock: ClockWaterUpdate::Max(tx_now),
                    attempt_ref: None,
                });
            }

            let tr = apply_approval_transition_core(ApprovalTransitionInputCore {
                state: ApprovalLifecycleCore::Pending,
                work_exists: false,
                approval_ref_matches: true,
                caller_matches: true,
                expired: false,
                operator_distinct: false,
                policy_and_digest_match: true,
                credential_matches: true,
                allowance_ok: true,
                risk_headroom_ok: true,
                lifecycle_running: auth.lifecycle == LifecycleState::Running,
                clock_discontinuity: auth.clock_discontinuity.is_some(),
                action: ApprovalActionCore::Withdraw,
            });
            if !tr.mutated || !tr.permanent_seal {
                return Err("approval transition guard rejected withdraw".into());
            }

            let next_seal_seq = auth
                .seal_seq
                .checked_add(1)
                .ok_or_else(|| "seal_seq overflow".to_owned())?;
            let next_seal_seq_i64 =
                i64::try_from(next_seal_seq).map_err(|_| "seal_seq exceeds i64::MAX".to_owned())?;
            let next_commitment = tombstone_seal_step_digest(
                &auth.seal_commitment,
                &TombstoneSealInput {
                    seal_seq: next_seal_seq,
                    work_key: &row.work_key,
                    route: &row.route,
                    caller_uid: row.caller_uid,
                    approval_ref: &row.approval_ref,
                    params_digest: &row.params_digest,
                    policy_digest: &row.policy_digest,
                    state: "withdrawn",
                    decided_at_unix: tx_now,
                    operator_uid: None,
                    reason: None,
                },
            );

            let prev_seal_seq_i64 = i64::try_from(auth.seal_seq)
                .map_err(|_| "seal_seq exceeds i64::MAX".to_owned())?;
            let seal_changed = tx
                .execute(
                    "UPDATE authority SET seal_seq = ?1, seal_commitment = ?2 WHERE id = 1 AND seal_seq = ?3",
                    params![next_seal_seq_i64, next_commitment, prev_seal_seq_i64],
                )
                .map_err(|e| format!("advance withdraw seal commitment: {e}"))?;
            if seal_changed != 1 {
                return Err(format!(
                    "withdraw seal commitment update affected {seal_changed} rows"
                ));
            }

            tx.execute(
                "INSERT INTO work_tombstones (
                    work_key, seal_seq, route, caller_uid, approval_ref,
                    params_digest, policy_digest, state, decided_at_unix,
                    operator_uid, reason
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'withdrawn', ?8, NULL, NULL)",
                params![
                    row.work_key,
                    next_seal_seq_i64,
                    row.route,
                    row.caller_uid,
                    row.approval_ref,
                    row.params_digest,
                    row.policy_digest,
                    tx_now
                ],
            )
            .map_err(|e| format!("insert withdrawn tombstone: {e}"))?;

            let deleted = tx
                .execute(
                    "DELETE FROM approvals
                     WHERE approval_ref = ?1 AND state = 'pending' AND caller_uid = ?2 AND expires_at_unix > ?3",
                    params![approval_ref, caller_uid, tx_now],
                )
                .map_err(|e| format!("delete withdrawn approval: {e}"))?;
            if deleted != 1 {
                return Err("guarded approval withdraw deleted unexpected row count".into());
            }

            Ok(WitnessedAction::Commit {
                value: Outcome::Sealed(ApprovalWithdrawOutcome::Withdrawn {
                    approval_ref: row.approval_ref,
                    work_key: row.work_key,
                    seal_seq: next_seal_seq,
                }),
                clock: ClockWaterUpdate::Max(tx_now),
                attempt_ref: None,
            })
        });

        match res {
            Ok(Outcome::Sealed(v)) => {
                if let Some(ref mut n) = self.committed_disjoint_tombstones {
                    *n = n.saturating_add(1);
                }
                Ok(v)
            }
            Ok(Outcome::Other(v)) => Ok(v),
            Err(WitnessedError::PreCommit(m)) | Err(WitnessedError::Continuity(m)) => {
                Err(ApprovalStoreError::StorageFault(m))
            }
            Err(WitnessedError::PostCommit { detail, .. }) => {
                self.committed_disjoint_tombstones = self.count_disjoint_tombstones().ok();
                Err(ApprovalStoreError::PostCommitUncertain(detail))
            }
        }
    }

    pub(crate) fn deny_approval(
        &mut self,
        approval_ref: &str,
        configured_operator_uid: Option<u32>,
        operator_uid: u32,
        reason: &str,
        effective_now: i64,
    ) -> Result<ApprovalDenyOutcome, ApprovalStoreError> {
        enum Outcome {
            Sealed {
                out: ApprovalDenyOutcome,
                disjoint_from_works: bool,
            },
            Other(ApprovalDenyOutcome),
        }
        let res = self.run_witnessed_tx::<Outcome, String, _>(|tx, auth| {
            let tx_now = effective_now.max(auth.clock_high_water_unix);
            if operator_uid == 0 || configured_operator_uid != Some(operator_uid) {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalDenyOutcome::Unauthorized,
                )));
            }
            if let Some(tomb) = load_tombstone_by_ref(tx, approval_ref)? {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    if tomb.state == "denied" {
                        ApprovalDenyOutcome::AlreadyDenied {
                            work_key: tomb.work_key,
                        }
                    } else {
                        ApprovalDenyOutcome::AlreadyWithdrawn {
                            work_key: tomb.work_key,
                        }
                    },
                )));
            }
            let Some(row) = load_approval_by_ref(tx, approval_ref)? else {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    match lookup_consumed_approval(tx, approval_ref)? {
                        Some((attempt_ref, work_key)) => ApprovalDenyOutcome::AlreadyConsumed {
                            approval_ref: approval_ref.to_owned(),
                            work_key,
                            attempt_ref,
                        },
                        None => ApprovalDenyOutcome::NotFound,
                    },
                )));
            };
            if row.caller_uid == operator_uid {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalDenyOutcome::Unauthorized,
                )));
            }
            if let Some(ref disc) = auth.clock_discontinuity {
                return Ok(WitnessedAction::NoChange(Outcome::Other(
                    ApprovalDenyOutcome::ClockDiscontinuity(disc.clone()),
                )));
            }
            match StoredApprovalStateCore::parse(&row.state)? {
                StoredApprovalStateCore::Invalidated => {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalDenyOutcome::Invalidated {
                            work_key: row.work_key,
                        },
                    )));
                }
                StoredApprovalStateCore::Expired => {
                    return Ok(WitnessedAction::NoChange(Outcome::Other(
                        ApprovalDenyOutcome::Expired {
                            work_key: row.work_key,
                        },
                    )));
                }
                StoredApprovalStateCore::Pending => {}
            }
            if is_approval_expired_core(tx_now, row.expires_at_unix) {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'expired',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = NULL
                     WHERE approval_ref = ?2 AND state = 'pending'",
                    params![tx_now, approval_ref],
                )
                .map_err(|e| format!("materialize expired approval on deny: {e}"))?;
                return Ok(WitnessedAction::Commit {
                    value: Outcome::Other(ApprovalDenyOutcome::Expired {
                        work_key: row.work_key,
                    }),
                    clock: ClockWaterUpdate::Max(tx_now),
                    attempt_ref: None,
                });
            }

            let existing_work_id: Option<String> = tx
                .query_row(
                    "SELECT work_id FROM works WHERE work_key = ?1",
                    params![row.work_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("deny work lookup: {e}"))?;
            let work_exists = existing_work_id.is_some();

            let transition = apply_approval_transition_core(ApprovalTransitionInputCore {
                state: ApprovalLifecycleCore::Pending,
                work_exists,
                approval_ref_matches: true,
                caller_matches: false,
                expired: false,
                operator_distinct: row.caller_uid != operator_uid,
                policy_and_digest_match: true,
                credential_matches: true,
                allowance_ok: true,
                risk_headroom_ok: true,
                lifecycle_running: auth.lifecycle == LifecycleState::Running,
                clock_discontinuity: auth.clock_discontinuity.is_some(),
                action: ApprovalActionCore::Deny,
            });
            if !transition.mutated || !transition.permanent_seal {
                return Err("approval transition guard rejected deny".into());
            }

            let next_seal_seq = auth
                .seal_seq
                .checked_add(1)
                .ok_or_else(|| "seal_seq overflow".to_owned())?;
            let next_seal_seq_i64 =
                i64::try_from(next_seal_seq).map_err(|_| "seal_seq exceeds i64::MAX".to_owned())?;
            let next_commitment = tombstone_seal_step_digest(
                &auth.seal_commitment,
                &TombstoneSealInput {
                    seal_seq: next_seal_seq,
                    work_key: &row.work_key,
                    route: &row.route,
                    caller_uid: row.caller_uid,
                    approval_ref: &row.approval_ref,
                    params_digest: &row.params_digest,
                    policy_digest: &row.policy_digest,
                    state: "denied",
                    decided_at_unix: tx_now,
                    operator_uid: Some(operator_uid),
                    reason: Some(reason),
                },
            );

            let prev_seal_seq_i64 = i64::try_from(auth.seal_seq)
                .map_err(|_| "seal_seq exceeds i64::MAX".to_owned())?;
            let seal_changed = tx
                .execute(
                    "UPDATE authority SET seal_seq = ?1, seal_commitment = ?2 WHERE id = 1 AND seal_seq = ?3",
                    params![next_seal_seq_i64, next_commitment, prev_seal_seq_i64],
                )
                .map_err(|e| format!("advance deny seal commitment: {e}"))?;
            if seal_changed != 1 {
                return Err(format!(
                    "deny seal commitment update affected {seal_changed} rows"
                ));
            }

            tx.execute(
                "INSERT INTO work_tombstones (
                    work_key, seal_seq, route, caller_uid, approval_ref,
                    params_digest, policy_digest, state, decided_at_unix,
                    operator_uid, reason
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'denied', ?8, ?9, ?10)",
                params![
                    row.work_key,
                    next_seal_seq_i64,
                    row.route,
                    row.caller_uid,
                    row.approval_ref,
                    row.params_digest,
                    row.policy_digest,
                    tx_now,
                    operator_uid,
                    reason
                ],
            )
            .map_err(|e| format!("insert denied tombstone: {e}"))?;

            let deleted = tx
                .execute(
                    "DELETE FROM approvals
                     WHERE approval_ref = ?1
                       AND state = 'pending'
                       AND caller_uid <> ?2
                       AND expires_at_unix > ?3",
                    params![approval_ref, operator_uid, tx_now],
                )
                .map_err(|e| format!("delete denied approval: {e}"))?;
            if deleted != 1 {
                return Err("guarded approval deny deleted unexpected row count".into());
            }

            if let Some(ref wid) = existing_work_id {
                recompute_and_update_work_projection_tx(tx, wid, tx_now)?;
            }

            Ok(WitnessedAction::Commit {
                value: Outcome::Sealed {
                    out: ApprovalDenyOutcome::Denied {
                        approval_ref: row.approval_ref,
                        work_key: row.work_key,
                        seal_seq: next_seal_seq,
                    },
                    disjoint_from_works: !work_exists,
                },
                clock: ClockWaterUpdate::Max(tx_now),
                attempt_ref: None,
            })
        });

        match res {
            Ok(Outcome::Sealed {
                out,
                disjoint_from_works,
            }) => {
                if disjoint_from_works && let Some(ref mut n) = self.committed_disjoint_tombstones {
                    *n = n.saturating_add(1);
                }
                Ok(out)
            }
            Ok(Outcome::Other(out)) => Ok(out),
            Err(WitnessedError::PreCommit(m)) | Err(WitnessedError::Continuity(m)) => {
                Err(ApprovalStoreError::StorageFault(m))
            }
            Err(WitnessedError::PostCommit { detail, .. }) => {
                self.committed_disjoint_tombstones = self.count_disjoint_tombstones().ok();
                Err(ApprovalStoreError::PostCommitUncertain(detail))
            }
        }
    }

    pub(crate) fn load_active_approval_summary(
        &self,
        work_key: &str,
        viewer_uid: u32,
        can_view_any_caller: bool,
        include_private_denial: bool,
        effective_now: i64,
    ) -> Result<Option<ApprovalSummary>, String> {
        if let Some(tomb) = load_tombstone_by_work_key(&self.conn, work_key)? {
            if !can_view_any_caller && tomb.caller_uid != viewer_uid {
                return Ok(None);
            }
            let is_denied = tomb.state == "denied";
            return Ok(Some(ApprovalSummary {
                approval_ref: tomb.approval_ref,
                route: tomb.route,
                state: tomb.state,
                expires_at_unix: None,
                decided_at_unix: Some(tomb.decided_at_unix),
                invalidation_reason: None,
                operator_uid: (include_private_denial && is_denied)
                    .then_some(tomb.operator_uid)
                    .flatten(),
                reason: (include_private_denial && is_denied)
                    .then_some(tomb.reason)
                    .flatten(),
            }));
        }
        let Some(row) = load_approval_by_work_key(&self.conn, work_key)? else {
            return Ok(None);
        };
        if !can_view_any_caller && row.caller_uid != viewer_uid {
            return Ok(None);
        }
        let derived_state = if row.state == "pending"
            && is_approval_expired_core(effective_now, row.expires_at_unix)
        {
            "expired".to_owned()
        } else {
            row.state
        };
        Ok(Some(ApprovalSummary {
            approval_ref: row.approval_ref,
            route: row.route,
            state: derived_state,
            expires_at_unix: Some(row.expires_at_unix),
            decided_at_unix: row.decided_at_unix,
            invalidation_reason: row.invalidation_reason,
            operator_uid: None,
            reason: None,
        }))
    }

    pub(crate) fn inspect_approval_admin(
        &self,
        approval_ref: &str,
        effective_now: i64,
        sum_unit_value: Option<&str>,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<Value>, String> {
        if let Some(tomb) = load_tombstone_by_ref(&self.conn, approval_ref)? {
            let mut out = json!({
                "approval_ref": tomb.approval_ref,
                "state": tomb.state,
                "work_key": tomb.work_key,
                "route": tomb.route,
                "caller_uid": tomb.caller_uid,
                "decided_at_unix": tomb.decided_at_unix,
                "seal_seq": tomb.seal_seq,
            });
            if let Some(op) = tomb.operator_uid {
                out["operator_uid"] = json!(op);
            }
            if let Some(ref r) = tomb.reason {
                out["reason"] = json!(r);
            }
            return Ok(Some(out));
        }

        if let Some(row) = load_approval_by_ref(&self.conn, approval_ref)? {
            let derived_state = if row.state == "pending"
                && is_approval_expired_core(effective_now, row.expires_at_unix)
            {
                "expired"
            } else {
                row.state.as_str()
            };
            let mut out = json!({
                "approval_ref": row.approval_ref,
                "state": derived_state,
                "work_key": row.work_key,
                "route": row.route,
                "caller_uid": row.caller_uid,
                "created_at_unix": row.created_at_unix,
                "expires_at_unix": row.expires_at_unix,
            });
            if derived_state == "pending"
                && let (Some(raw), Some(dig)) = (
                    row.frozen_request_json.as_deref(),
                    row.frozen_request_digest.as_deref(),
                )
            {
                let frozen = decode_and_verify_frozen_request(raw, dig)?;
                let sum_val =
                    sum_unit_value.map(|u| json!({ "debit": frozen.sum_debit, "unit_value": u }));
                out["revision"] = json!(frozen.revision);
                out["request"] = format_request_view(&frozen.projection);
                out["allowance"] = json!({
                    "admissions": { "debit": 1 },
                    "sum": sum_val,
                });
                if let Some(ref pa) = frozen.prior_attempt_ref {
                    out["prior_attempt_ref"] = json!(pa);
                }
                if let Some(ref th) = frozen.threshold {
                    out["threshold"] = json!(th);
                }
            }
            if let Some(dec) = row.decided_at_unix {
                out["decided_at_unix"] = json!(dec);
            }
            if let Some(ref ir) = row.invalidation_reason {
                out["invalidation_reason"] = json!(ir);
            }
            return Ok(Some(out));
        }

        struct ConsumedApprovalRow {
            attempt_ref: String,
            work_id: String,
            work_key: String,
            route: String,
            caller_uid: u32,
            revision: u32,
            sum_debit: i64,
            approved_by_uid: Option<u32>,
            consumed_at_unix: i64,
            method: String,
            resolved_path: String,
            idempotency_key: Option<String>,
            meta_json: String,
        }
        let consumed_row: Option<ConsumedApprovalRow> = self
            .conn
            .query_row(
                "SELECT a.attempt_ref, w.work_id, w.work_key, w.route, w.caller_uid,
                        a.revision, a.sum_debit, a.approved_by_uid, a.created_at_unix,
                        a.method, a.resolved_path, a.idempotency_key,
                        e.metadata_json
                 FROM attempts a
                 JOIN works w ON a.work_id = w.work_id
                 JOIN evidence e ON e.attempt_ref = a.attempt_ref AND e.kind = 'approval_consumed'
                 WHERE a.approval_ref = ?1
                 ORDER BY e.id ASC LIMIT 1",
                params![approval_ref],
                |r| {
                    Ok(ConsumedApprovalRow {
                        attempt_ref: r.get(0)?,
                        work_id: r.get(1)?,
                        work_key: r.get(2)?,
                        route: r.get(3)?,
                        caller_uid: r.get(4)?,
                        revision: r.get(5)?,
                        sum_debit: r.get(6)?,
                        approved_by_uid: r.get(7)?,
                        consumed_at_unix: r.get(8)?,
                        method: r.get(9)?,
                        resolved_path: r.get(10)?,
                        idempotency_key: r.get(11)?,
                        meta_json: r.get(12)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("inspect consumed approval query: {e}"))?;

        let Some(ConsumedApprovalRow {
            attempt_ref,
            work_id,
            work_key,
            route,
            caller_uid,
            revision,
            sum_debit,
            approved_by_uid,
            consumed_at_unix,
            method,
            resolved_path,
            idempotency_key,
            meta_json,
        }) = consumed_row
        else {
            return Ok(None);
        };

        let meta: Value = serde_json::from_str(&meta_json)
            .map_err(|e| format!("corrupt approval_consumed metadata_json: {e}"))?;
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("inspect consumed txn: {e}"))?;
        let mut atts = load_attempts_tx(&tx, &work_id, &work_key, &route)?;
        let (cur_rev, close_seq): (u32, Option<i64>) = tx
            .query_row(
                "SELECT current_revision, close_seal_seq FROM works WHERE work_id = ?1",
                params![work_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("inspect consumed work rev: {e}"))?;
        let mut raw_att = atts
            .iter()
            .find(|a| a.attempt_ref == attempt_ref)
            .cloned()
            .ok_or_else(|| format!("missing attempt '{attempt_ref}' for consumed approval"))?;
        apply_failed_evidence_overlay(&mut atts, failed_evidence_attempts);
        if raw_att.state == "admitted" && failed_evidence_attempts.contains(&raw_att.attempt_ref) {
            raw_att.state = "outcome_unknown".to_owned();
        }
        let summary = summarize_work(true, close_seq.is_some(), cur_rev, &atts, limits)?;
        let disp = evaluate_work_disposition(summary);
        let att_view = AttemptView::try_from_record(&raw_att, failed_evidence_attempts)?;

        let sum_val = sum_unit_value.map(|u| json!({ "debit": sum_debit, "unit_value": u }));
        let mut out = json!({
            "approval_ref": approval_ref,
            "state": "consumed",
            "work_key": work_key,
            "route": route,
            "caller_uid": caller_uid,
            "revision": revision,
            "created_at_unix": meta["created_at_unix"],
            "expires_at_unix": meta["expires_at_unix"],
            "decided_at_unix": consumed_at_unix,
            "operator_uid": approved_by_uid,
            "request": {
                "method": method,
                "path": resolved_path,
                "idempotency_key": idempotency_key,
            },
            "allowance": {
                "admissions": { "debit": 1 },
                "sum": sum_val,
            },
            "attempt": {
                "attempt_ref": att_view.attempt_ref,
                "state": att_view.state,
                "disposition": disp.as_str(),
                "receipt": att_view.receipt,
                "execution_id": att_view.execution_id,
                "execution_source": att_view.execution_source,
            },
        });
        if !meta["prior_attempt_ref"].is_null() {
            out["prior_attempt_ref"] = meta["prior_attempt_ref"].clone();
        }
        if !meta["threshold"].is_null() {
            out["threshold"] = meta["threshold"].clone();
        }
        Ok(Some(out))
    }

    pub(crate) fn list_pending_approvals_admin_paged(
        &self,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        after: Option<(i64, &str)>,
        effective_now: i64,
    ) -> Result<(Vec<ApprovalListItem>, bool), String> {
        if !(crate::ipc::MIN_LIST_LIMIT..=crate::ipc::MAX_LIST_LIMIT).contains(&limit) {
            return Err(format!(
                "limit must be in {}..={}, got {limit}",
                crate::ipc::MIN_LIST_LIMIT,
                crate::ipc::MAX_LIST_LIMIT
            ));
        }
        let since = since_unix.unwrap_or(i64::MIN);
        let fetch_limit =
            i64::try_from(limit.saturating_add(1)).map_err(|_| "limit overflow".to_owned())?;
        let mut preds = vec![
            "state = 'pending'",
            "expires_at_unix > :now",
            "created_at_unix >= :since",
        ];
        if route_filter.is_some() {
            preds.push("route = :route");
        }
        if after.is_some() {
            preds.push(
                "(created_at_unix < :cts OR (created_at_unix = :cts AND approval_ref > :cid))",
            );
        }
        let sql = format!(
            "SELECT approval_ref, work_key, route, caller_uid, created_at_unix, expires_at_unix,
                    frozen_request_digest, frozen_request_json
             FROM approvals
             WHERE {}
             ORDER BY created_at_unix DESC, approval_ref ASC
             LIMIT :limit",
            preds.join(" AND ")
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("list pending approvals prepare: {e}"))?;
        let mut out = Vec::new();
        let mut rows = match (route_filter, after) {
            (None, None) => stmt.query(rusqlite::named_params! {
                ":now": effective_now,
                ":since": since,
                ":limit": fetch_limit,
            }),
            (Some(r), None) => stmt.query(rusqlite::named_params! {
                ":now": effective_now,
                ":since": since,
                ":route": r,
                ":limit": fetch_limit,
            }),
            (None, Some((cts, cid))) => stmt.query(rusqlite::named_params! {
                ":now": effective_now,
                ":since": since,
                ":cts": cts,
                ":cid": cid,
                ":limit": fetch_limit,
            }),
            (Some(r), Some((cts, cid))) => stmt.query(rusqlite::named_params! {
                ":now": effective_now,
                ":since": since,
                ":route": r,
                ":cts": cts,
                ":cid": cid,
                ":limit": fetch_limit,
            }),
        }
        .map_err(|e| format!("list pending approvals query: {e}"))?;

        while let Some(r) = rows
            .next()
            .map_err(|e| format!("list pending approvals next: {e}"))?
        {
            let approval_ref: String = r.get(0).map_err(|e| format!("list approvals ref: {e}"))?;
            let work_key: String = r.get(1).map_err(|e| format!("list approvals wk: {e}"))?;
            let route: String = r.get(2).map_err(|e| format!("list approvals route: {e}"))?;
            let caller_uid: u32 = r.get(3).map_err(|e| format!("list approvals uid: {e}"))?;
            let created_at_unix: i64 = r
                .get(4)
                .map_err(|e| format!("list approvals created: {e}"))?;
            let expires_at_unix: i64 = r
                .get(5)
                .map_err(|e| format!("list approvals expires: {e}"))?;
            let dig: Option<String> = r.get(6).map_err(|e| format!("list approvals dig: {e}"))?;
            let raw: Option<String> = r.get(7).map_err(|e| format!("list approvals raw: {e}"))?;
            let (Some(d), Some(j)) = (dig.as_deref(), raw.as_deref()) else {
                return Err(format!(
                    "pending approval '{approval_ref}' missing frozen payload"
                ));
            };
            let frozen = decode_and_verify_frozen_request(j, d)?;
            out.push(ApprovalListItem {
                approval_ref,
                work_key,
                route,
                caller_uid,
                created_at_unix,
                expires_at_unix,
                sum_debit: frozen.sum_debit,
            });
        }
        let has_more = out.len() > limit;
        if has_more {
            out.truncate(limit);
        }
        Ok((out, has_more))
    }
}
