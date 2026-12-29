#![forbid(unsafe_code)]

mod admission;
mod approval;
mod evidence;
mod query;
mod witness;

pub use admission::DispatchPermit;
pub(crate) use admission::{
    AllowanceLimits, ApprovalConsumeOutcome, ApprovedAdmissionRequest, OrdinaryAdmissionRequest,
    ReplacementAdmissionRequest,
};
pub(crate) use approval::{
    ApprovalCreateOutcome, ApprovalDenyOutcome, ApprovalStoreError, ApprovalWithdrawOutcome,
    FrozenRequest, MAX_APPROVAL_FROZEN_BYTES, MAX_APPROVAL_REASON_BYTES, MAX_APPROVAL_ROW_BYTES,
    MAX_PENDING_APPROVALS, MAX_RETAINED_APPROVALS, PendingApprovalRequest, PhaseBApproval,
};
pub(crate) use evidence::{CloseWorkError, CloseWorkOutcome, EvidenceInput};
pub use evidence::{normalize_execution_id_json, normalize_execution_id_str};
pub use query::{AdminWorkView, AgentWorkView, AttemptView, EvidenceView, WorkListItem};
pub(crate) use query::{
    NeedsActionQuery, PhaseALookup, PhaseAWork, WorkActionCounts, WorkListQuery,
};
pub(crate) use witness::HealthContinuitySnapshot;
pub use witness::{WitnessCheckpoint, default_anchor_dir_path, witness_digest};

use crate::json_strict::fingerprint_u64;
use crate::os::{
    db_has_moved, euid, fchmod_fd, fchmodat_regular_if_needed, fstat_identity, now_unix_secs,
    open_dir_nofollow, openat_create_new, openat_nofollow_rdonly_nonblock, random_uuid_v4,
    stat_path_identity, unlink_in_dir, verify_regular_if_present,
};
use crate::policy_core::{
    LifecycleCore, StoredApprovalStateCore, SumUnitModeCore, WitnessRecoveryDecisionCore,
    evaluate_witness_startup_recovery_core, resume_stored_approval_state_core,
};
use crate::route::RouteConfig;
use crate::traffic::{Breaker, RestrictionObservation, deserialize_breaker, serialize_breaker};
use crate::work::{
    ActionBasis, ApprovalActionCore, ApprovalLifecycleCore, ApprovalTransitionInputCore,
    AttemptState, AttemptStateKind, ExecutionSource, apply_approval_transition_core,
    derive_action_basis, empty_work_summary, fold_attempt_into_summary,
};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use witness::{
    AuthorityLockGuard, acquire_lock_file, anchor_prefix, compute_checkpoint_conn,
    compute_checkpoint_with_authority_conn, open_verified_anchor_dir, read_witness,
    seal_genesis_digest, verify_seal_chain_streaming_conn, write_witness_atomic,
};

#[cfg(test)]
pub(crate) use approval::encode_frozen_request;
#[cfg(test)]
pub(crate) use witness::{CloseoutSealInput, closeout_seal_step_digest};
#[cfg(test)]
pub(crate) fn seal_genesis_digest_for_test(authority_uuid: &str) -> String {
    seal_genesis_digest(authority_uuid)
}

const APPLICATION_ID: i32 = i32::from_be_bytes(*b"SPNT");
const EFFECTS_VERSION: i32 = 3;
const SCHEMA_SQL: &str = include_str!("storage/schema.sql");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SumDomainSpec<'a> {
    BodyField {
        field: &'a str,
        unit_field: &'a str,
        unit_value: &'a str,
    },
    Implicit {
        field: &'a str,
        unit_value: &'a str,
    },
}

impl<'a> SumDomainSpec<'a> {
    pub fn as_columns(self) -> (&'a str, &'static str, Option<&'a str>, &'a str) {
        match self {
            Self::BodyField {
                field,
                unit_field,
                unit_value,
            } => (
                field,
                SumUnitModeCore::BodyField.as_str(),
                Some(unit_field),
                unit_value,
            ),
            Self::Implicit { field, unit_value } => {
                (field, SumUnitModeCore::Implicit.as_str(), None, unit_value)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    Unbound,
    Paused,
    Running,
}

impl LifecycleState {
    pub const fn to_core(self) -> LifecycleCore {
        match self {
            Self::Unbound => LifecycleCore::Unbound,
            Self::Paused => LifecycleCore::Paused,
            Self::Running => LifecycleCore::Running,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unbound => "unbound",
            Self::Paused => "paused",
            Self::Running => "running",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "unbound" => Ok(Self::Unbound),
            "paused" => Ok(Self::Paused),
            "running" => Ok(Self::Running),
            other => Err(format!("invalid lifecycle state: {other}")),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AuthorityGateRow {
    pub target_origin: String,
    pub lifecycle: LifecycleState,
    pub credential_fp: String,
}

#[derive(Clone, Debug)]
pub struct AuthorityRow {
    pub authority_uuid: String,
    pub root_path: String,
    pub target_origin: String,
    pub principal_id: Option<String>,
    pub credential_fp: String,
    pub binding_fp: Option<String>,
    pub lifecycle: LifecycleState,
    pub pause_reason: Option<String>,
    pub admission_seq: u64,
    pub continuity_seq: u64,
    pub prev_witness_digest: Option<String>,
    pub seal_seq: u64,
    pub seal_commitment: String,
    pub policy_digest: String,
    pub clock_high_water_unix: i64,
    pub clock_discontinuity: Option<String>,
    pub server_not_before_unix: i64,
    pub restriction_reason: Option<String>,
    pub breaker: Breaker,
}

#[derive(Clone, Debug)]
pub struct AllowanceRow {
    pub sum_field: Option<String>,
    pub sum_unit_mode: Option<String>,
    pub sum_unit_field: Option<String>,
    pub sum_unit_value: Option<String>,
    pub sum_used: i64,
}

#[derive(Clone, Debug)]
pub struct AttemptRecord {
    pub attempt_ref: String,
    pub work_id: String,
    pub work_key: String,
    pub route: String,
    pub revision: u32,
    pub admission_seq: u64,
    pub state: String,
    pub route_snapshot_json: String,
    pub request_canonical_json: String,
    pub resolved_path: String,
    pub method: String,
    pub idempotency_key: Option<String>,
    pub policy_digest: String,
    pub sum_debit: i64,
    pub approval_ref: Option<String>,
    pub approved_by_uid: Option<u32>,
    pub receipt_fp: Option<u64>,
    pub receipt_json: Option<String>,
    pub execution_id: Option<String>,
    pub execution_source: Option<String>,
    pub nonexec_id: Option<String>,
    pub lookup_count: u32,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

impl AttemptRecord {
    pub fn parsed_state(&self) -> Result<AttemptState, String> {
        match self.state.as_str() {
            "admitted" => Ok(AttemptState::Admitted),
            "aborted_local" => Ok(AttemptState::AbortedLocal),
            "outcome_unknown" => Ok(AttemptState::OutcomeUnknown),
            "http_success_validated" => Ok(AttemptState::HttpSuccessValidated {
                receipt_fp: self.receipt_fp,
            }),
            "http_refusal_validated" => Ok(AttemptState::HttpRefusalValidated),
            "execution_confirmed" => {
                let raw_src = self.execution_source.as_deref().ok_or_else(|| {
                    "execution_confirmed attempt missing execution_source".to_owned()
                })?;
                let source = ExecutionSource::parse(raw_src)?;
                let execution_id = self
                    .execution_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|id| fingerprint_u64("spent.exec.v1", id.as_bytes()));
                if source == ExecutionSource::RouteLookup && execution_id.is_none() {
                    return Err(
                        "route_lookup execution_confirmed attempt missing execution_id".into(),
                    );
                }
                Ok(AttemptState::ExecutionConfirmed {
                    execution_id,
                    receipt_fp: self.receipt_fp,
                    source,
                })
            }
            "not_executed" => {
                let ne = self
                    .nonexec_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "not_executed attempt missing nonexec_id".to_owned())?;
                Ok(AttemptState::NotExecuted {
                    nonexec_id: fingerprint_u64("spent.nonexec.v1", ne.as_bytes()),
                })
            }
            "disputed" => Ok(AttemptState::Disputed),
            other => Err(format!("unknown attempt state in sqlite: {other}")),
        }
    }

    pub fn parsed_route_snapshot(&self) -> Result<RouteConfig, String> {
        serde_json::from_str(&self.route_snapshot_json)
            .map_err(|e| format!("corrupt route snapshot JSON: {e}"))
    }
}

#[derive(Clone, Debug)]
pub struct EvidenceRow {
    pub id: i64,
    pub work_id: String,
    pub attempt_ref: String,
    pub kind: String,
    pub value_id: Option<String>,
    pub source: String,
    pub provenance: String,
    pub operator_uid: Option<u32>,
    pub reason: Option<String>,
    pub observed_at_unix: i64,
    pub metadata_json: String,
}

#[derive(Debug)]
pub enum AdmissionError {
    PreCommit(String),
    PostCommitWitnessFailed {
        attempt_ref: String,
        message: String,
    },
}

#[derive(Debug)]
pub enum ReplacementError {
    Refused(String),
    StorageFault(String),
    PostCommitUncertain {
        attempt_ref: Option<String>,
        message: String,
    },
}

#[derive(Debug)]
pub enum AdmissionDecision {
    Admitted {
        permit: DispatchPermit,
        work_id: String,
    },
    ReplayedSuccess {
        disposition: crate::work::WorkDisposition,
        attempt: AttemptRecord,
    },
    ReplayedRefusal {
        attempt: AttemptRecord,
    },
    Unauthorized,
    WorkBindingConflict(String),
    WorkIntentMismatch(String),
    Tombstoned {
        state: String,
        approval_ref: String,
    },
    ClockDiscontinuity(String),
    AllowanceExceeded {
        status: &'static str,
        detail: String,
    },
    BlockedDisposition {
        disposition: crate::work::WorkDisposition,
        latest_attempt: Option<AttemptRecord>,
    },
    TargetGated {
        status: String,
        detail: Option<String>,
        retry_after_secs: u64,
    },
}

pub(crate) enum ClockWaterUpdate {
    Keep,
    Max(i64),
    Reset(i64),
}

pub(crate) struct GuardedBindingUpdate<'a> {
    pub authority_uuid: &'a str,
    pub target_origin: &'a str,
    pub prior_lifecycle: LifecycleState,
    pub prior_principal_id: Option<&'a str>,
    pub prior_binding_fp: Option<&'a str>,
    pub prior_credential_fp: &'a str,
    pub new_principal_id: &'a str,
    pub new_credential_fp: &'a str,
    pub new_binding_fp: &'a str,
    pub next_lifecycle: LifecycleState,
    pub clear_pause_reason: bool,
    pub reset_breaker: Option<&'a Breaker>,
    pub clear_clock_discontinuity_to: Option<i64>,
}

pub(super) fn flatten_witnessed_error<T>(
    res: Result<T, WitnessedError<String>>,
) -> Result<T, String> {
    res.map_err(|e| match e {
        WitnessedError::PreCommit(m)
        | WitnessedError::Continuity(m)
        | WitnessedError::PostCommit { detail: m, .. } => m,
    })
}

pub(super) fn apply_failed_evidence_overlay(
    atts: &mut [AttemptRecord],
    failed_evidence_attempts: &HashSet<String>,
) {
    for a in atts {
        if a.state == "admitted" && failed_evidence_attempts.contains(&a.attempt_ref) {
            a.state = "outcome_unknown".to_owned();
        }
    }
}

pub(crate) enum WitnessedAction<T> {
    NoChange(T),
    Commit {
        value: T,
        clock: ClockWaterUpdate,
        attempt_ref: Option<String>,
    },
}

pub(crate) enum WitnessedError<E> {
    PreCommit(E),
    Continuity(String),
    PostCommit {
        detail: String,
        attempt_ref: Option<String>,
    },
}

pub struct AuthorityStore {
    pub(super) root_path: PathBuf,
    pub(super) root_dir: Arc<File>,
    pub(super) root_dev_ino: (u64, u64),
    pub(super) anchor_dir: File,
    pub(super) witness_filename: String,
    pub(super) witness_tmp_filename: String,
    pub(super) conn: Connection,
    pub(super) dirty_writes: u64,
    pub(super) committed_works: Option<u64>,
    pub(super) committed_disjoint_tombstones: Option<u64>,
    pub(super) committed_unresolved: u32,
    pub(super) checkpoint_due: Arc<AtomicBool>,
    _lock_file: AuthorityLockGuard,
}

pub(super) fn recompute_and_update_work_projection_tx(
    tx: &Transaction<'_>,
    work_id: &str,
    updated_at_unix: i64,
) -> Result<(ActionBasis, u32, u32), String> {
    let (work_key, current_revision, close_seal_seq): (String, u32, Option<i64>) = tx
        .query_row(
            "SELECT work_key, current_revision, close_seal_seq FROM works WHERE work_id = ?1",
            params![work_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| format!("projection load work '{work_id}': {e}"))?;
    let has_tombstone: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM work_tombstones WHERE work_key = ?1)",
            params![work_key],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| format!("projection tombstone check '{work_id}': {e}"))?
        != 0;
    let mut stmt = tx
        .prepare("SELECT revision, state FROM attempts WHERE work_id = ?1")
        .map_err(|e| format!("projection prepare attempts: {e}"))?;
    let mut rows = stmt
        .query(params![work_id])
        .map_err(|e| format!("projection query attempts: {e}"))?;
    let mut summary = empty_work_summary(
        true,
        close_seal_seq.is_some(),
        current_revision.saturating_add(1),
        u32::MAX,
        u32::MAX,
        u32::MAX,
    );
    summary.is_tombstoned = has_tombstone;
    while let Some(r) = rows
        .next()
        .map_err(|e| format!("projection next attempt: {e}"))?
    {
        let rev: u32 = r.get(0).map_err(|e| format!("projection rev: {e}"))?;
        let state: String = r.get(1).map_err(|e| format!("projection state: {e}"))?;
        let kind = AttemptStateKind::parse(&state)?;
        summary = fold_attempt_into_summary(summary, current_revision, rev, kind);
    }
    drop(rows);
    drop(stmt);

    let basis = derive_action_basis(summary);
    tx.execute(
        "UPDATE works
         SET action_basis = ?1, attempt_count = ?2, local_abort_count = ?3, updated_at_unix = ?4
         WHERE work_id = ?5",
        params![
            basis.as_str(),
            summary.total_attempts,
            summary.current_rev_local_aborts,
            updated_at_unix,
            work_id
        ],
    )
    .map_err(|e| format!("projection update work '{work_id}': {e}"))?;
    Ok((
        basis,
        summary.total_attempts,
        summary.current_rev_local_aborts,
    ))
}

type SchemaRow = (String, String, String, Option<String>);

fn query_schema_rows(conn: &Connection) -> Result<Vec<SchemaRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT type, name, tbl_name, sql
             FROM sqlite_schema
             WHERE name NOT GLOB 'sqlite_*'
             ORDER BY type, name",
        )
        .map_err(|e| format!("sqlite_schema query prepare failed: {e}"))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(|e| format!("sqlite_schema query failed: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite_schema collect failed: {e}"))?;
    Ok(rows)
}

fn verify_format_and_schema_non_mutating(conn: &Connection) -> Result<(), String> {
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF;")
        .map_err(|e| format!("sqlite session pragma setup failed: {e}"))?;

    let app_id: i32 = conn
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(|_| "not a spent effects database".to_owned())?;
    if app_id != APPLICATION_ID {
        return Err("not a spent effects database".into());
    }

    let user_ver: i32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| format!("failed reading user_version: {e}"))?;
    if user_ver != EFFECTS_VERSION {
        return Err(format!(
            "unsupported effects format: expected {EFFECTS_VERSION}, found {user_ver}"
        ));
    }

    let expected_conn = Connection::open_in_memory()
        .map_err(|e| format!("cannot open reference in-memory sqlite: {e}"))?;
    expected_conn
        .execute_batch(SCHEMA_SQL)
        .map_err(|e| format!("reference schema init failed: {e}"))?;
    let expected = query_schema_rows(&expected_conn)?;
    let actual = query_schema_rows(conn)?;
    if actual != expected {
        return Err("effects schema mismatch".into());
    }
    Ok(())
}

fn verify_sqlite_sidecars_regular(root_dir: &File) -> Result<(), String> {
    for name in [
        "effects.sqlite3",
        "effects.sqlite3-wal",
        "effects.sqlite3-shm",
        "effects.sqlite3-journal",
    ] {
        match verify_regular_if_present(root_dir, OsStr::new(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("invalid sqlite sidecar '{name}': {e}"));
            }
        }
    }
    Ok(())
}

fn tighten_sqlite_sidecar_modes(root_dir: &File) -> Result<(), String> {
    for name in [
        "effects.sqlite3",
        "effects.sqlite3-wal",
        "effects.sqlite3-shm",
        "effects.sqlite3-journal",
    ] {
        match fchmodat_regular_if_needed(root_dir, OsStr::new(name), 0o600) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("tighten sqlite sidecar '{name}' failed: {e}"));
            }
        }
    }
    Ok(())
}

fn activate_wal_and_durability(conn: &Connection) -> Result<(), String> {
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(|e| format!("sqlite WAL activation failed: {e}"))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(format!("sqlite WAL activation returned '{mode}'"));
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA fullfsync = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA trusted_schema = OFF;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -1000;",
    )
    .map_err(|e| format!("sqlite durability pragma setup failed: {e}"))?;

    let sync_mode: i32 = conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .map_err(|e| format!("sqlite synchronous readback failed: {e}"))?;
    if sync_mode != 2 {
        return Err(format!("sqlite synchronous expected 2, found {sync_mode}"));
    }
    let fullfsync: i32 = conn
        .query_row("PRAGMA fullfsync", [], |r| r.get(0))
        .map_err(|e| format!("sqlite fullfsync readback failed: {e}"))?;
    if fullfsync != 1 {
        return Err(format!("sqlite fullfsync expected 1, found {fullfsync}"));
    }
    Ok(())
}

fn verify_work_projections_conn(conn: &Connection) -> Result<(), String> {
    let mut w_stmt = conn
        .prepare(
            "SELECT w.work_id, w.work_key, w.current_revision, w.close_seal_seq, w.close_attempt_ref,
                    w.action_basis, w.attempt_count, w.local_abort_count,
                    EXISTS(SELECT 1 FROM work_tombstones t WHERE t.work_key = w.work_key)
             FROM works w ORDER BY w.work_id ASC",
        )
        .map_err(|e| format!("works projection verify prepare: {e}"))?;
    let mut a_stmt = conn
        .prepare(
            "SELECT attempt_ref, revision, state, execution_id, execution_source, nonexec_id, receipt_json
             FROM attempts WHERE work_id = ?1 ORDER BY admission_seq ASC",
        )
        .map_err(|e| format!("works projection attempts prepare: {e}"))?;
    let mut close_ev_stmt = conn
        .prepare(
            "SELECT EXISTS(SELECT 1 FROM evidence WHERE work_id = ?1 AND attempt_ref = ?2 AND kind = 'work_closed')",
        )
        .map_err(|e| format!("closeout evidence prepare: {e}"))?;

    let mut w_rows = w_stmt
        .query([])
        .map_err(|e| format!("works projection verify query: {e}"))?;
    while let Some(r) = w_rows
        .next()
        .map_err(|e| format!("works projection verify next: {e}"))?
    {
        let wid: String = r.get(0).map_err(|e| format!("proj wid: {e}"))?;
        let _wkey: String = r.get(1).map_err(|e| format!("proj wkey: {e}"))?;
        let cur_rev: u32 = r.get(2).map_err(|e| format!("proj rev: {e}"))?;
        let close_seq: Option<i64> = r.get(3).map_err(|e| format!("proj close: {e}"))?;
        let close_att_ref: Option<String> = r.get(4).map_err(|e| format!("proj close_att: {e}"))?;
        let stored_basis_str: String = r.get(5).map_err(|e| format!("proj basis: {e}"))?;
        let stored_att_cnt: u32 = r.get(6).map_err(|e| format!("proj att_cnt: {e}"))?;
        let stored_abort_cnt: u32 = r.get(7).map_err(|e| format!("proj abort_cnt: {e}"))?;
        let has_tombstone: bool = r.get::<_, i64>(8).map_err(|e| format!("proj tomb: {e}"))? != 0;
        let stored_basis = ActionBasis::parse(&stored_basis_str)?;

        let mut summary = empty_work_summary(
            true,
            close_seq.is_some(),
            cur_rev.saturating_add(1),
            u32::MAX,
            u32::MAX,
            u32::MAX,
        );
        summary.is_tombstoned = has_tombstone;

        let mut a_rows = a_stmt
            .query(params![wid])
            .map_err(|e| format!("proj att query: {e}"))?;
        let mut prev_rev: Option<u32> = None;
        let mut prev_rev_had_replacement_basis = false;
        let mut close_att_matched = false;

        while let Some(ar) = a_rows.next().map_err(|e| format!("proj att next: {e}"))? {
            let aref: String = ar.get(0).map_err(|e| format!("proj att ref: {e}"))?;
            let rev: u32 = ar.get(1).map_err(|e| format!("proj att rev: {e}"))?;
            let state: String = ar.get(2).map_err(|e| format!("proj att state: {e}"))?;
            let exec_id: Option<String> =
                ar.get(3).map_err(|e| format!("proj att exec_id: {e}"))?;
            let exec_src: Option<String> =
                ar.get(4).map_err(|e| format!("proj att exec_src: {e}"))?;
            let nonexec_id: Option<String> =
                ar.get(5).map_err(|e| format!("proj att nonexec_id: {e}"))?;
            let receipt_raw: Option<String> =
                ar.get(6).map_err(|e| format!("proj att receipt: {e}"))?;

            let kind = AttemptStateKind::parse(&state)?;
            if kind == AttemptStateKind::NotExecuted
                && nonexec_id.as_deref().is_none_or(|s| s.trim().is_empty())
            {
                return Err(format!("attempt '{aref}' not_executed missing nonexec_id"));
            }
            if kind == AttemptStateKind::ExecutionConfirmed {
                match exec_src.as_deref() {
                    Some("route_lookup") => {
                        if exec_id.as_deref().is_none_or(|s| s.trim().is_empty()) {
                            return Err(format!(
                                "attempt '{aref}' route_lookup execution_confirmed missing execution_id"
                            ));
                        }
                    }
                    Some("operator_attestation") => {}
                    _ => {
                        return Err(format!(
                            "attempt '{aref}' execution_confirmed has invalid execution_source"
                        ));
                    }
                }
            }
            if let Some(ref raw_rcpt) = receipt_raw {
                serde_json::from_str::<serde_json::Value>(raw_rcpt)
                    .map_err(|e| format!("attempt '{aref}' corrupt receipt_json: {e}"))?;
            }

            if rev > cur_rev {
                return Err(format!(
                    "work '{wid}' has attempt '{aref}' at revision {rev} > current_revision {cur_rev}"
                ));
            }
            match prev_rev {
                None => {
                    if rev != 0 {
                        return Err(format!(
                            "work '{wid}' first attempt '{aref}' starts at revision {rev}, expected 0"
                        ));
                    }
                    prev_rev = Some(0);
                    prev_rev_had_replacement_basis = matches!(
                        kind,
                        AttemptStateKind::NotExecuted | AttemptStateKind::Disputed
                    );
                }
                Some(pr) if rev == pr => {
                    if matches!(
                        kind,
                        AttemptStateKind::NotExecuted | AttemptStateKind::Disputed
                    ) {
                        prev_rev_had_replacement_basis = true;
                    }
                }
                Some(pr) if rev == pr.saturating_add(1) => {
                    if !prev_rev_had_replacement_basis {
                        return Err(format!(
                            "work '{wid}' advanced from revision {pr} to {rev} without not_executed or disputed prior revision"
                        ));
                    }
                    prev_rev = Some(rev);
                    prev_rev_had_replacement_basis = matches!(
                        kind,
                        AttemptStateKind::NotExecuted | AttemptStateKind::Disputed
                    );
                }
                Some(pr) => {
                    return Err(format!(
                        "work '{wid}' has non-monotonic or gapped revision sequence ({pr} -> {rev})"
                    ));
                }
            }

            if close_att_ref.as_deref() == Some(aref.as_str()) && rev == cur_rev {
                close_att_matched = true;
            }
            summary = fold_attempt_into_summary(summary, cur_rev, rev, kind);
        }

        if summary.total_attempts == 0 {
            return Err(format!("work '{wid}' has zero attempts"));
        }
        if prev_rev != Some(cur_rev) {
            return Err(format!(
                "work '{wid}' missing attempts for current_revision {cur_rev}"
            ));
        }

        if let Some(ref cref) = close_att_ref {
            if !close_att_matched {
                return Err(format!(
                    "closed work '{wid}' close_attempt_ref '{cref}' does not match an attempt in current_revision {cur_rev}"
                ));
            }
            let has_close_ev: bool = close_ev_stmt
                .query_row(params![wid, cref], |r| r.get::<_, i64>(0))
                .map_err(|e| format!("closeout evidence query: {e}"))?
                != 0;
            if !has_close_ev {
                return Err(format!(
                    "closed work '{wid}' missing work_closed evidence for '{cref}'"
                ));
            }
            if !summary.any_disputed {
                let valid_close_basis = summary.current_rev_not_executed
                    || (summary.current_rev_attempts > 0
                        && summary.current_rev_local_aborts == summary.current_rev_attempts);
                if !valid_close_basis
                    || summary.any_in_flight
                    || summary.any_unknown
                    || summary.any_execution_confirmed
                    || summary.any_http_success_validated
                    || summary.any_http_refusal_validated
                {
                    return Err(format!(
                        "closed work '{wid}' has incompatible non-disputed attempt history"
                    ));
                }
            }
        }

        let expected_basis = derive_action_basis(summary);
        if stored_basis != expected_basis
            || stored_att_cnt != summary.total_attempts
            || stored_abort_cnt != summary.current_rev_local_aborts
        {
            return Err(format!(
                "work '{wid}' projection mismatch: stored=({}, {}, {}), expected=({}, {}, {})",
                stored_basis.as_str(),
                stored_att_cnt,
                stored_abort_cnt,
                expected_basis.as_str(),
                summary.total_attempts,
                summary.current_rev_local_aborts
            ));
        }
    }
    Ok(())
}

fn verify_sqlite_integrity_and_invariants(conn: &Connection) -> Result<(), String> {
    let mut ic_stmt = conn
        .prepare("PRAGMA integrity_check")
        .map_err(|e| format!("integrity_check prepare failed: {e}"))?;
    let ic_rows: Vec<String> = ic_stmt
        .query_map([], |r| r.get(0))
        .map_err(|e| format!("integrity_check query failed: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("integrity_check collect failed: {e}"))?;
    if ic_rows.len() != 1 || ic_rows[0] != "ok" {
        return Err("effects database failed integrity_check".into());
    }

    let mut fk_stmt = conn
        .prepare("PRAGMA foreign_key_check")
        .map_err(|e| format!("foreign_key_check prepare failed: {e}"))?;
    let fk_count = fk_stmt
        .query_map([], |_| Ok(()))
        .map_err(|e| format!("foreign_key_check query failed: {e}"))?
        .count();
    if fk_count != 0 {
        return Err("effects database failed foreign_key_check".into());
    }

    for tbl in ["authority", "traffic_state", "allowance"] {
        let cnt: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
            .map_err(|e| format!("singleton count check failed for {tbl}: {e}"))?;
        if cnt != 1 {
            return Err(format!(
                "effects relational invariant violation: {tbl} has {cnt} rows (expected 1)"
            ));
        }
    }

    let auth = load_authority_conn(conn)?;
    let (att_count, max_seq): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(admission_seq), 0) FROM attempts",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| format!("attempts relational invariant query failed: {e}"))?;
    let expected_seq = i64::try_from(auth.admission_seq)
        .map_err(|_| "authority.admission_seq exceeds i64::MAX".to_owned())?;
    if att_count != expected_seq || max_seq != expected_seq {
        return Err(format!(
            "attempts relational invariant violation: count={att_count}, max_seq={max_seq}, admission_seq={expected_seq}"
        ));
    }

    let sum_used: i64 = conn
        .query_row("SELECT sum_used FROM allowance WHERE id = 1", [], |r| {
            r.get(0)
        })
        .map_err(|e| format!("allowance sum_used query failed: {e}"))?;
    let mut debit_stmt = conn
        .prepare("SELECT sum_debit FROM attempts")
        .map_err(|e| format!("sum_debit invariant prepare failed: {e}"))?;
    let mut debit_rows = debit_stmt
        .query([])
        .map_err(|e| format!("sum_debit invariant query failed: {e}"))?;
    let mut sum_acc: i64 = 0;
    while let Some(r) = debit_rows
        .next()
        .map_err(|e| format!("sum_debit invariant next failed: {e}"))?
    {
        let debit: i64 = r
            .get(0)
            .map_err(|e| format!("sum_debit invariant value failed: {e}"))?;
        if debit < 0 {
            return Err(format!("negative attempts.sum_debit: {debit}"));
        }
        sum_acc = sum_acc
            .checked_add(debit)
            .ok_or_else(|| "attempts.sum_debit sum overflowed i64".to_owned())?;
    }
    if sum_acc != sum_used {
        return Err(format!(
            "allowance relational invariant violation: SUM(attempts.sum_debit)={sum_acc}, allowance.sum_used={sum_used}"
        ));
    }

    let overlap_att: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM approvals a JOIN attempts t ON a.approval_ref = t.approval_ref",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("approval overlap invariant query failed: {e}"))?;
    if overlap_att != 0 {
        return Err(
            "relational invariant violation: approval_ref present in both approvals and attempts"
                .into(),
        );
    }

    let overlap_tomb_ref: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM approvals a JOIN work_tombstones t ON a.approval_ref = t.approval_ref",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("approval tombstone ref overlap query failed: {e}"))?;
    if overlap_tomb_ref != 0 {
        return Err(
            "relational invariant violation: approval_ref present in both approvals and work_tombstones"
                .into(),
        );
    }

    let overlap_pending_tomb_key: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM approvals a JOIN work_tombstones t ON a.work_key = t.work_key WHERE a.state = 'pending'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("pending tombstone work_key overlap query failed: {e}"))?;
    if overlap_pending_tomb_key != 0 {
        return Err(
            "relational invariant violation: work_key has both pending approval and permanent tombstone"
                .into(),
        );
    }

    let overlap_tomb_att_ref: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM work_tombstones t JOIN attempts a ON t.approval_ref = a.approval_ref",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("tombstone attempt ref overlap query failed: {e}"))?;
    if overlap_tomb_att_ref != 0 {
        return Err(
            "relational invariant violation: approval_ref present in both work_tombstones and attempts"
                .into(),
        );
    }

    let overlap_withdrawn_works: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM work_tombstones t JOIN works w ON t.work_key = w.work_key WHERE t.state = 'withdrawn'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("withdrawn work overlap query failed: {e}"))?;
    if overlap_withdrawn_works != 0 {
        return Err(
            "relational invariant violation: withdrawn tombstone overlaps admitted work".into(),
        );
    }

    let missing_consumed_ev: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM attempts a
             WHERE a.approval_ref IS NOT NULL
               AND (
                   a.approved_by_uid IS NULL
                   OR NOT EXISTS (
                       SELECT 1 FROM evidence e
                       WHERE e.work_id = a.work_id
                         AND e.attempt_ref = a.attempt_ref
                         AND e.kind = 'approval_consumed'
                         AND e.value_id = a.approval_ref
                         AND e.operator_uid = a.approved_by_uid
                   )
               )",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("consumed approval provenance query failed: {e}"))?;
    if missing_consumed_ev != 0 {
        return Err(
            "relational invariant violation: consumed approval attempt missing matching approval_consumed evidence"
                .into(),
        );
    }

    let ev_work_mismatch: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM evidence e JOIN attempts a ON e.attempt_ref = a.attempt_ref WHERE e.work_id <> a.work_id",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("evidence work_id invariant query failed: {e}"))?;
    if ev_work_mismatch != 0 {
        return Err(
            "relational invariant violation: evidence.work_id disagrees with attempts.work_id"
                .into(),
        );
    }

    let startup_now = now_unix_secs().max(auth.clock_high_water_unix);
    approval::verify_approvals_invariants_conn(conn, startup_now)?;

    Ok(())
}

pub(super) fn load_authority_conn(conn: &Connection) -> Result<AuthorityRow, String> {
    let mut stmt = conn
        .prepare(
            "SELECT a.authority_uuid, a.root_path, a.target_origin, a.principal_id,
                    a.credential_fp, a.binding_fp, a.lifecycle_state, a.pause_reason,
                    a.admission_seq, a.continuity_seq, a.prev_witness_digest,
                    a.seal_seq, a.seal_commitment, a.policy_digest,
                    a.clock_high_water_unix, a.clock_discontinuity,
                    t.server_not_before_unix, t.restriction_reason, t.breaker_json
             FROM authority a JOIN traffic_state t ON a.id = t.id
             WHERE a.id = 1",
        )
        .map_err(|e| format!("failed to prepare authority query: {e}"))?;
    let row = stmt
        .query_row([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, i64>(14)?,
                r.get::<_, Option<String>>(15)?,
                r.get::<_, i64>(16)?,
                r.get::<_, Option<String>>(17)?,
                r.get::<_, String>(18)?,
            ))
        })
        .map_err(|e| format!("failed to load authority row: {e}"))?;
    let lifecycle = LifecycleState::parse(&row.6)?;
    let admission_seq = u64::try_from(row.8)
        .map_err(|_| format!("invalid negative admission_seq in authority: {}", row.8))?;
    let continuity_seq = u64::try_from(row.9)
        .map_err(|_| format!("invalid negative continuity_seq in authority: {}", row.9))?;
    let seal_seq = u64::try_from(row.11)
        .map_err(|_| format!("invalid negative seal_seq in authority: {}", row.11))?;
    let breaker = deserialize_breaker(&row.18)?;
    Ok(AuthorityRow {
        authority_uuid: row.0,
        root_path: row.1,
        target_origin: row.2,
        principal_id: row.3,
        credential_fp: row.4,
        binding_fp: row.5,
        lifecycle,
        pause_reason: row.7,
        admission_seq,
        continuity_seq,
        prev_witness_digest: row.10,
        seal_seq,
        seal_commitment: row.12,
        policy_digest: row.13,
        clock_high_water_unix: row.14,
        clock_discontinuity: row.15,
        server_not_before_unix: row.16,
        restriction_reason: row.17,
        breaker,
    })
}

impl AuthorityStore {
    pub fn init(
        canonical_root: &Path,
        target_origin: &str,
        credential_fp: &str,
        policy_digest: &str,
        sum_domain: Option<SumDomainSpec<'_>>,
        anchor_base: Option<&Path>,
    ) -> Result<Self, String> {
        let now = now_unix_secs();
        if now <= 0 {
            return Err("host wall clock must be positive to initialize authority".into());
        }
        let root_dir = open_dir_nofollow(canonical_root)
            .map_err(|e| format!("cannot open root dir {}: {e}", canonical_root.display()))?;
        let root_dev_ino =
            fstat_identity(root_dir.as_fd()).map_err(|e| format!("cannot stat root dir: {e}"))?;

        let db_path = canonical_root.join("effects.sqlite3");
        if db_path.exists() {
            return Err(
                "effects.sqlite3 already exists; refusing to initialize over it. Use `spent health` if running, or `spent run` to open the existing authority."
                    .into(),
            );
        }

        let anchor_path = match anchor_base {
            Some(p) => p.to_path_buf(),
            None => default_anchor_dir_path()?,
        };
        let anchor_dir = open_verified_anchor_dir(&anchor_path)?;
        let prefix = anchor_prefix(canonical_root);
        let lock_name = format!("{prefix}.lock");
        let witness_filename = format!("{prefix}.witness");
        let witness_tmp_filename = format!("{prefix}.witness.tmp");
        let lock_file = acquire_lock_file(&anchor_dir, &lock_name)?;
        let _ = unlink_in_dir(&anchor_dir, OsStr::new(&witness_tmp_filename));

        if read_witness(&anchor_dir, &witness_filename)?.is_some() {
            return Err(
                "external witness already exists for this root without effects.sqlite3; operator investigation required"
                    .into(),
            );
        }

        verify_sqlite_sidecars_regular(&root_dir)?;
        let db_file = openat_create_new(&root_dir, OsStr::new("effects.sqlite3"), 0o600)
            .map_err(|e| format!("cannot create effects.sqlite3: {e}"))?;
        fchmod_fd(&db_file, 0o600).map_err(|e| format!("chmod effects.sqlite3 failed: {e}"))?;
        drop(db_file);

        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("cannot open effects.sqlite3: {e}"))?;
        activate_wal_and_durability(&conn)?;
        tighten_sqlite_sidecar_modes(&root_dir)?;

        let authority_uuid = random_uuid_v4().map_err(|e| format!("entropy failed: {e}"))?;
        let seal_commitment = seal_genesis_digest(&authority_uuid);
        let breaker_json = serialize_breaker(&Breaker::new())?;
        let root_str = canonical_root.to_string_lossy().to_string();
        let (sum_field, sum_unit_mode, sum_unit_field, sum_unit_value) = match sum_domain {
            Some(spec) => {
                let (f, m, uf, uv) = spec.as_columns();
                (Some(f), Some(m), uf, Some(uv))
            }
            None => (None, None, None, None),
        };

        let genesis_cp = {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("init txn: {e}"))?;
            tx.execute_batch(SCHEMA_SQL)
                .map_err(|e| format!("schema init failed: {e}"))?;
            tx.execute_batch(&format!(
                "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = {EFFECTS_VERSION};"
            ))
            .map_err(|e| format!("header pragma init failed: {e}"))?;
            tx.execute(
                "INSERT INTO authority (
                    id, authority_uuid, root_path, target_origin, principal_id,
                    credential_fp, binding_fp, lifecycle_state, pause_reason,
                    admission_seq, continuity_seq, prev_witness_digest,
                    seal_seq, seal_commitment, policy_digest,
                    clock_high_water_unix, clock_discontinuity
                 ) VALUES (1, ?1, ?2, ?3, NULL, ?4, NULL, 'unbound', 'initial_init', 0, 0, NULL, 0, ?5, ?6, ?7, NULL)",
                params![
                    authority_uuid,
                    root_str,
                    target_origin,
                    credential_fp,
                    seal_commitment,
                    policy_digest,
                    now
                ],
            )
            .map_err(|e| format!("authority insert failed: {e}"))?;
            tx.execute(
                "INSERT INTO traffic_state (id, server_not_before_unix, restriction_reason, breaker_json)
                 VALUES (1, 0, NULL, ?1)",
                params![breaker_json],
            )
            .map_err(|e| format!("traffic_state insert failed: {e}"))?;
            tx.execute(
                "INSERT INTO allowance (id, sum_field, sum_unit_mode, sum_unit_field, sum_unit_value, sum_used)
                 VALUES (1, ?1, ?2, ?3, ?4, 0)",
                params![sum_field, sum_unit_mode, sum_unit_field, sum_unit_value],
            )
            .map_err(|e| format!("allowance insert failed: {e}"))?;
            let cp = compute_checkpoint_conn(&tx)?;
            tx.commit()
                .map_err(|e| format!("init commit failed: {e}"))?;
            cp
        };

        write_witness_atomic(
            &anchor_dir,
            &witness_filename,
            &witness_tmp_filename,
            &genesis_cp,
        )?;
        tighten_sqlite_sidecar_modes(&root_dir)?;

        Ok(Self {
            root_path: canonical_root.to_path_buf(),
            root_dir: Arc::new(root_dir),
            root_dev_ino,
            anchor_dir,
            _lock_file: lock_file,
            witness_filename,
            witness_tmp_filename,
            conn,
            dirty_writes: 0,
            committed_works: Some(0),
            committed_disjoint_tombstones: Some(0),
            committed_unresolved: 0,
            checkpoint_due: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn peek_existing_admission_seq_readonly(
        canonical_root: &Path,
    ) -> Result<Option<u64>, String> {
        let root_dir = open_dir_nofollow(canonical_root)
            .map_err(|e| format!("cannot open root dir {}: {e}", canonical_root.display()))?;
        let db_file =
            match openat_nofollow_rdonly_nonblock(&root_dir, OsStr::new("effects.sqlite3")) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Ok(None),
            };
        if !db_file.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return Ok(None);
        }
        drop(db_file);
        let db_path = canonical_root.join("effects.sqlite3");
        let conn = match Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(c) => c,
            Err(_) => return Ok(None),
        };
        let app_id: i32 = match conn.query_row("PRAGMA application_id", [], |r| r.get(0)) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let user_ver: i32 = match conn.query_row("PRAGMA user_version", [], |r| r.get(0)) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        if app_id != APPLICATION_ID || user_ver != EFFECTS_VERSION {
            return Ok(None);
        }
        let seq: i64 = match conn.query_row(
            "SELECT admission_seq FROM authority WHERE id = 1",
            [],
            |r| r.get(0),
        ) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        Ok(u64::try_from(seq).ok())
    }

    pub fn open_existing(
        canonical_root: &Path,
        anchor_base: Option<&Path>,
    ) -> Result<(Self, u64), String> {
        let root_dir = open_dir_nofollow(canonical_root)
            .map_err(|e| format!("cannot open root dir {}: {e}", canonical_root.display()))?;
        let root_dev_ino =
            fstat_identity(root_dir.as_fd()).map_err(|e| format!("cannot stat root dir: {e}"))?;

        let db_path = canonical_root.join("effects.sqlite3");
        let db_check = openat_nofollow_rdonly_nonblock(&root_dir, OsStr::new("effects.sqlite3"))
            .map_err(|e| format!("effects.sqlite3 missing or unreadable: {e}"))?;
        let db_meta = db_check
            .metadata()
            .map_err(|e| format!("cannot stat effects.sqlite3: {e}"))?;
        if !db_meta.is_file()
            || db_meta.uid() != euid()
            || (db_meta.mode() & 0o7777) != 0o600
            || db_meta.nlink() != 1
        {
            return Err(
                "effects.sqlite3 must be a regular controller-owned mode 0600 file with nlink=1"
                    .into(),
            );
        }
        let db_dev_ino = fstat_identity(db_check.as_fd())
            .map_err(|e| format!("cannot fstat effects.sqlite3: {e}"))?;
        drop(db_check);

        let anchor_path = match anchor_base {
            Some(p) => p.to_path_buf(),
            None => default_anchor_dir_path()?,
        };
        let anchor_dir = open_verified_anchor_dir(&anchor_path)?;
        let prefix = anchor_prefix(canonical_root);
        let lock_name = format!("{prefix}.lock");
        let witness_filename = format!("{prefix}.witness");
        let witness_tmp_filename = format!("{prefix}.witness.tmp");
        let lock_file = acquire_lock_file(&anchor_dir, &lock_name)?;
        let _ = unlink_in_dir(&anchor_dir, OsStr::new(&witness_tmp_filename));
        verify_sqlite_sidecars_regular(&root_dir)?;

        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("cannot open effects.sqlite3: {e}"))?;
        let cur_db_id = stat_path_identity(&db_path)
            .map_err(|e| format!("cannot re-stat effects.sqlite3: {e}"))?;
        if cur_db_id != db_dev_ino
            || db_has_moved(&conn).map_err(|e| format!("sqlite file identity check failed: {e}"))?
        {
            return Err("effects.sqlite3 identity changed during open; failing closed".into());
        }

        verify_format_and_schema_non_mutating(&conn)?;
        activate_wal_and_durability(&conn)?;
        tighten_sqlite_sidecar_modes(&root_dir)?;
        verify_sqlite_integrity_and_invariants(&conn)?;

        let mut store = Self {
            root_path: canonical_root.to_path_buf(),
            root_dir: Arc::new(root_dir),
            root_dev_ino,
            anchor_dir,
            _lock_file: lock_file,
            witness_filename,
            witness_tmp_filename,
            conn,
            dirty_writes: 0,
            committed_works: None,
            committed_disjoint_tombstones: None,
            committed_unresolved: 0,
            checkpoint_due: Arc::new(AtomicBool::new(false)),
        };

        let auth = store.load_authority()?;
        verify_seal_chain_streaming_conn(&store.conn, &auth)?;
        verify_work_projections_conn(&store.conn)?;

        let db_cp = compute_checkpoint_conn(&store.conn)?;
        let witness = read_witness(&store.anchor_dir, &store.witness_filename)?.ok_or_else(|| {
            "missing external witness for existing authority; refusing automatic recreation — operator reconciliation required"
                .to_owned()
        })?;

        let expected_prev = witness_digest(&witness)?;
        let recovery_decision = evaluate_witness_startup_recovery_core(
            true,
            db_cp.authority_uuid == witness.authority_uuid,
            db_cp == witness,
            db_cp.continuity_seq,
            witness.continuity_seq,
            db_cp.admission_seq,
            witness.admission_seq,
            auth.prev_witness_digest.as_deref() == Some(expected_prev.as_str()),
        );
        match recovery_decision {
            WitnessRecoveryDecisionCore::Matched => {
                if store.has_any_admitted_attempt()? {
                    store.anchor_dir.sync_all().map_err(|e| {
                        format!("anchor dir sync before orphan recovery failed: {e}")
                    })?;
                }
            }
            WitnessRecoveryDecisionCore::AdvanceOneStep => {
                write_witness_atomic(
                    &store.anchor_dir,
                    &store.witness_filename,
                    &store.witness_tmp_filename,
                    &db_cp,
                )?;
            }
            WitnessRecoveryDecisionCore::RejectMismatch => {
                return Err(format!(
                    "witness continuity mismatch (db={}/c{}/a{}, witness={}/c{}/a{}); operator investigation required",
                    db_cp.authority_uuid,
                    db_cp.continuity_seq,
                    db_cp.admission_seq,
                    witness.authority_uuid,
                    witness.continuity_seq,
                    witness.admission_seq
                ));
            }
        }

        let orphans = store.recover_orphans()?;
        store.committed_works = Some(store.count_works()?);
        store.committed_disjoint_tombstones = Some(store.count_disjoint_tombstones()?);
        store.committed_unresolved = store.count_unresolved_unknowns()?;
        Ok((store, orphans))
    }

    pub(crate) fn run_witnessed_tx<T, E, F>(&mut self, f: F) -> Result<T, WitnessedError<E>>
    where
        F: FnOnce(&Transaction<'_>, &AuthorityRow) -> Result<WitnessedAction<T>, E>,
    {
        self.verify_file_identity()
            .map_err(WitnessedError::Continuity)?;
        let witness = read_witness(&self.anchor_dir, &self.witness_filename)
            .map_err(WitnessedError::Continuity)?
            .ok_or_else(|| {
                WitnessedError::Continuity(
                    "external witness disappeared during operation; failing closed".into(),
                )
            })?;
        let before_digest = witness_digest(&witness).map_err(WitnessedError::Continuity)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| WitnessedError::Continuity(format!("witnessed txn start: {e}")))?;

        let (db_before, auth) =
            compute_checkpoint_with_authority_conn(&tx).map_err(WitnessedError::Continuity)?;
        if db_before != witness {
            return Err(WitnessedError::Continuity(format!(
                "witness mismatch before transaction (db={}/c{}/a{}, witness={}/c{}/a{})",
                db_before.authority_uuid,
                db_before.continuity_seq,
                db_before.admission_seq,
                witness.authority_uuid,
                witness.continuity_seq,
                witness.admission_seq
            )));
        }

        let action = f(&tx, &auth).map_err(WitnessedError::PreCommit)?;
        let (value, clock, attempt_ref) = match action {
            WitnessedAction::NoChange(val) => return Ok(val),
            WitnessedAction::Commit {
                value,
                clock,
                attempt_ref,
            } => (value, clock, attempt_ref),
        };

        let next_cont = auth
            .continuity_seq
            .checked_add(1)
            .and_then(|n| i64::try_from(n).ok())
            .ok_or_else(|| WitnessedError::Continuity("continuity_seq overflow".into()))?;
        match clock {
            ClockWaterUpdate::Keep => {
                tx.execute(
                    "UPDATE authority SET continuity_seq = ?1, prev_witness_digest = ?2 WHERE id = 1",
                    params![next_cont, before_digest],
                )
                .map_err(|e| WitnessedError::Continuity(format!("continuity advance: {e}")))?;
            }
            ClockWaterUpdate::Max(ts) => {
                tx.execute(
                    "UPDATE authority
                     SET continuity_seq = ?1,
                         prev_witness_digest = ?2,
                         clock_high_water_unix = MAX(clock_high_water_unix, ?3)
                     WHERE id = 1",
                    params![next_cont, before_digest, ts],
                )
                .map_err(|e| WitnessedError::Continuity(format!("continuity advance: {e}")))?;
            }
            ClockWaterUpdate::Reset(ts) => {
                tx.execute(
                    "UPDATE authority
                     SET continuity_seq = ?1,
                         prev_witness_digest = ?2,
                         clock_high_water_unix = ?3
                     WHERE id = 1",
                    params![next_cont, before_digest, ts],
                )
                .map_err(|e| WitnessedError::Continuity(format!("continuity advance: {e}")))?;
            }
        }

        let after = compute_checkpoint_conn(&tx).map_err(WitnessedError::Continuity)?;
        tx.commit().map_err(|e| WitnessedError::PostCommit {
            detail: format!("witnessed commit: {e}"),
            attempt_ref: attempt_ref.clone(),
        })?;
        write_witness_atomic(
            &self.anchor_dir,
            &self.witness_filename,
            &self.witness_tmp_filename,
            &after,
        )
        .map_err(|detail| WitnessedError::PostCommit {
            detail,
            attempt_ref,
        })?;
        self.note_write_committed();
        Ok(value)
    }

    pub fn root_dir(&self) -> &File {
        &self.root_dir
    }

    #[cfg(test)]
    pub(crate) fn resync_witness_for_test(
        canonical_root: &Path,
        anchor_dir_path: &Path,
    ) -> Result<(), String> {
        let db_path = canonical_root.join("effects.sqlite3");
        let conn = Connection::open(&db_path).map_err(|e| format!("open db: {e}"))?;
        let cp = compute_checkpoint_conn(&conn)?;
        let anchor_dir = open_verified_anchor_dir(anchor_dir_path)?;
        let prefix = anchor_prefix(canonical_root);
        let witness_filename = format!("{prefix}.witness");
        let witness_tmp_filename = format!("{prefix}.witness.tmp");
        write_witness_atomic(&anchor_dir, &witness_filename, &witness_tmp_filename, &cp)
    }

    pub(crate) fn root_dir_arc(&self) -> Arc<File> {
        Arc::clone(&self.root_dir)
    }

    pub(crate) fn checkpoint_due_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.checkpoint_due)
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub(super) fn note_write_committed(&mut self) {
        self.dirty_writes = self.dirty_writes.saturating_add(1);
        if self.dirty_writes >= 64 {
            self.dirty_writes = 0;
            self.checkpoint_due.store(true, Ordering::Release);
        }
    }

    pub(crate) fn load_authority_gate(&self) -> Result<AuthorityGateRow, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT target_origin, lifecycle_state, credential_fp
                 FROM authority WHERE id = 1",
            )
            .map_err(|e| format!("failed to prepare authority gate query: {e}"))?;
        let (target_origin, lifecycle_str, credential_fp): (String, String, String) = stmt
            .query_row([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| format!("failed to load authority gate row: {e}"))?;
        let lifecycle = LifecycleState::parse(&lifecycle_str)?;
        Ok(AuthorityGateRow {
            target_origin,
            lifecycle,
            credential_fp,
        })
    }

    pub fn load_authority(&self) -> Result<AuthorityRow, String> {
        load_authority_conn(&self.conn)
    }

    pub(crate) fn load_work_caller_uid(&self, work_id: &str) -> Result<u32, String> {
        self.conn
            .query_row(
                "SELECT caller_uid FROM works WHERE work_id = ?1",
                params![work_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("load work caller_uid failed: {e}"))
    }

    #[cfg(test)]
    pub fn update_binding(
        &mut self,
        principal_id: &str,
        credential_fp: &str,
        binding_fp: &str,
        transition_to_paused_if_unbound: bool,
    ) -> Result<(), String> {
        flatten_witnessed_error(self.run_witnessed_tx(|tx, auth| {
            let next_lifecycle =
                if auth.lifecycle == LifecycleState::Unbound && transition_to_paused_if_unbound {
                    LifecycleState::Paused
                } else {
                    auth.lifecycle
                };
            tx.execute(
                "UPDATE authority
                 SET principal_id = ?1, credential_fp = ?2, binding_fp = ?3, lifecycle_state = ?4
                 WHERE id = 1",
                params![
                    principal_id,
                    credential_fp,
                    binding_fp,
                    next_lifecycle.as_str()
                ],
            )
            .map_err(|e| format!("binding update: {e}"))?;
            Ok(WitnessedAction::Commit {
                value: (),
                clock: ClockWaterUpdate::Max(now_unix_secs()),
                attempt_ref: None,
            })
        }))
    }

    pub fn activate_rotated_credential(
        &mut self,
        authority_uuid: &str,
        target_origin: &str,
        principal_id: &str,
        binding_fp: &str,
        prior_credential_fp: &str,
        new_credential_fp: &str,
    ) -> Result<bool, String> {
        flatten_witnessed_error(self.run_witnessed_tx(|tx, _auth| {
            let affected = tx
                .execute(
                    "UPDATE authority
                     SET credential_fp = ?1
                     WHERE id = 1
                       AND authority_uuid = ?2
                       AND lifecycle_state = 'running'
                       AND target_origin = ?3
                       AND principal_id = ?4
                       AND binding_fp = ?5
                       AND credential_fp = ?6",
                    params![
                        new_credential_fp,
                        authority_uuid,
                        target_origin,
                        principal_id,
                        binding_fp,
                        prior_credential_fp,
                    ],
                )
                .map_err(|e| format!("rotation activation update: {e}"))?;
            if affected != 1 {
                return Ok(WitnessedAction::NoChange(false));
            }
            let now = now_unix_secs();
            if new_credential_fp != prior_credential_fp {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'invalidated',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = 'credential_drift'
                     WHERE state = 'pending'",
                    params![now],
                )
                .map_err(|e| format!("rotation approval invalidation: {e}"))?;
            }
            Ok(WitnessedAction::Commit {
                value: true,
                clock: ClockWaterUpdate::Max(now),
                attempt_ref: None,
            })
        }))
    }

    pub(crate) fn commit_guarded_binding(
        &mut self,
        upd: GuardedBindingUpdate<'_>,
    ) -> Result<bool, String> {
        let breaker_json = match upd.reset_breaker {
            Some(b) => Some(serialize_breaker(b)?),
            None => None,
        };
        flatten_witnessed_error(self.run_witnessed_tx(|tx, _auth| {
            let affected = tx
                .execute(
                    "UPDATE authority
                     SET principal_id = ?1,
                         credential_fp = ?2,
                         binding_fp = ?3,
                         lifecycle_state = ?4,
                         pause_reason = CASE WHEN ?5 = 1 THEN NULL ELSE pause_reason END,
                         clock_discontinuity = CASE WHEN ?6 = 1 THEN NULL ELSE clock_discontinuity END
                     WHERE id = 1
                       AND authority_uuid = ?7
                       AND target_origin = ?8
                       AND lifecycle_state = ?9
                       AND principal_id IS ?10
                       AND binding_fp IS ?11
                       AND credential_fp = ?12",
                    params![
                        upd.new_principal_id,
                        upd.new_credential_fp,
                        upd.new_binding_fp,
                        upd.next_lifecycle.as_str(),
                        i64::from(upd.clear_pause_reason),
                        i64::from(upd.clear_clock_discontinuity_to.is_some()),
                        upd.authority_uuid,
                        upd.target_origin,
                        upd.prior_lifecycle.as_str(),
                        upd.prior_principal_id,
                        upd.prior_binding_fp,
                        upd.prior_credential_fp,
                    ],
                )
                .map_err(|e| format!("guarded binding update: {e}"))?;
            if affected != 1 {
                return Ok(WitnessedAction::NoChange(false));
            }
            if let Some(ref bj) = breaker_json {
                tx.execute(
                    "UPDATE traffic_state SET breaker_json = ?1 WHERE id = 1",
                    params![bj],
                )
                .map_err(|e| format!("guarded binding breaker reset: {e}"))?;
            }
            let clock = match upd.clear_clock_discontinuity_to {
                Some(wall_now) => {
                    let next_pending =
                        resume_stored_approval_state_core(StoredApprovalStateCore::Pending)
                            .as_str();
                    let tr = apply_approval_transition_core(ApprovalTransitionInputCore {
                        state: ApprovalLifecycleCore::Pending,
                        work_exists: false,
                        approval_ref_matches: true,
                        caller_matches: false,
                        expired: false,
                        operator_distinct: false,
                        policy_and_digest_match: false,
                        credential_matches: false,
                        allowance_ok: false,
                        risk_headroom_ok: false,
                        lifecycle_running: false,
                        clock_discontinuity: true,
                        action: ApprovalActionCore::ResumeClockReset,
                    });
                    if !tr.mutated {
                        return Err("clock reset approval transition guard failed".into());
                    }
                    tx.execute(
                        "UPDATE approvals
                         SET state = ?1,
                             frozen_request_digest = NULL,
                             frozen_request_json = NULL,
                             decided_at_unix = ?2,
                             invalidation_reason = 'clock_discontinuity_reset'
                         WHERE state = 'pending'",
                        params![next_pending, wall_now],
                    )
                    .map_err(|e| format!("clock reset approval invalidation: {e}"))?;
                    ClockWaterUpdate::Reset(wall_now)
                }
                None => {
                    let now = now_unix_secs();
                    if upd.new_credential_fp != upd.prior_credential_fp
                        || upd.prior_binding_fp != Some(upd.new_binding_fp)
                    {
                        tx.execute(
                            "UPDATE approvals
                             SET state = 'invalidated',
                                 frozen_request_digest = NULL,
                                 frozen_request_json = NULL,
                                 decided_at_unix = ?1,
                                 invalidation_reason = 'credential_drift'
                             WHERE state = 'pending'",
                            params![now],
                        )
                        .map_err(|e| format!("binding drift approval invalidation: {e}"))?;
                    }
                    ClockWaterUpdate::Max(now)
                }
            };
            Ok(WitnessedAction::Commit {
                value: true,
                clock,
                attempt_ref: None,
            })
        }))
    }

    pub fn set_lifecycle(
        &mut self,
        state: LifecycleState,
        pause_reason: Option<&str>,
    ) -> Result<(), String> {
        flatten_witnessed_error(self.run_witnessed_tx(|tx, _auth| {
            tx.execute(
                "UPDATE authority SET lifecycle_state = ?1, pause_reason = ?2 WHERE id = 1",
                params![state.as_str(), pause_reason],
            )
            .map_err(|e| format!("lifecycle update: {e}"))?;
            Ok(WitnessedAction::Commit {
                value: (),
                clock: ClockWaterUpdate::Max(now_unix_secs()),
                attempt_ref: None,
            })
        }))
    }

    pub fn apply_startup_state(
        &mut self,
        new_policy_digest: &str,
        configured_sum_domain: Option<SumDomainSpec<'_>>,
        pause_reason: Option<&str>,
        clock_discontinuity: Option<&str>,
        effective_now: i64,
    ) -> Result<(), String> {
        flatten_witnessed_error(self.run_witnessed_tx(|tx, auth| {
            let stored_domain: (Option<String>, Option<String>, Option<String>, Option<String>) = tx
                .query_row(
                    "SELECT sum_field, sum_unit_mode, sum_unit_field, sum_unit_value FROM allowance WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .map_err(|e| format!("startup allowance load: {e}"))?;
            let stored_spec = match (
                stored_domain.0.as_deref(),
                stored_domain.1.as_deref(),
                stored_domain.2.as_deref(),
                stored_domain.3.as_deref(),
            ) {
                (Some(f), Some("body_field"), Some(uf), Some(uv)) => Some(SumDomainSpec::BodyField {
                    field: f,
                    unit_field: uf,
                    unit_value: uv,
                }),
                (Some(f), Some("implicit"), None, Some(uv)) => Some(SumDomainSpec::Implicit {
                    field: f,
                    unit_value: uv,
                }),
                (None, None, None, None) => None,
                _ => return Err("corrupt allowance sum domain in effects.sqlite3".into()),
            };
            let domain_changed = stored_spec != configured_sum_domain;
            if domain_changed && auth.admission_seq > 0 {
                return Err(
                    "cannot add, change, or remove [allowance.sum] domain after admissions have occurred (admission_seq > 0)"
                        .into(),
                );
            }
            let policy_changed = auth.policy_digest != new_policy_digest;
            let need_pause = pause_reason.is_some();
            let need_clock = clock_discontinuity.is_some() && auth.clock_discontinuity.is_none();
            if !domain_changed && !policy_changed && !need_pause && !need_clock {
                return Ok(WitnessedAction::NoChange(()));
            }
            if domain_changed {
                let (sf, sm, suf, suv) = match configured_sum_domain {
                    Some(spec) => {
                        let (f, m, uf, uv) = spec.as_columns();
                        (Some(f), Some(m), uf, Some(uv))
                    }
                    None => (None, None, None, None),
                };
                tx.execute(
                    "UPDATE allowance SET sum_field = ?1, sum_unit_mode = ?2, sum_unit_field = ?3, sum_unit_value = ?4 WHERE id = 1",
                    params![sf, sm, suf, suv],
                )
                .map_err(|e| format!("startup allowance domain update: {e}"))?;
            }
            if policy_changed {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'invalidated',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = 'policy_drift'
                     WHERE state = 'pending' AND policy_digest <> ?2",
                    params![effective_now, new_policy_digest],
                )
                .map_err(|e| format!("startup policy approval invalidation: {e}"))?;
                tx.execute(
                    "UPDATE authority SET policy_digest = ?1 WHERE id = 1",
                    params![new_policy_digest],
                )
                .map_err(|e| format!("startup policy_digest update: {e}"))?;
            }
            if need_clock && let Some(disc) = clock_discontinuity {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'invalidated',
                         frozen_request_digest = NULL,
                         frozen_request_json = NULL,
                         decided_at_unix = ?1,
                         invalidation_reason = 'clock_discontinuity'
                     WHERE state = 'pending'",
                    params![effective_now],
                )
                .map_err(|e| format!("startup clock approval invalidation: {e}"))?;
                tx.execute(
                    "UPDATE authority SET clock_discontinuity = ?1 WHERE id = 1",
                    params![disc],
                )
                .map_err(|e| format!("startup clock_discontinuity update: {e}"))?;
            }
            if let Some(reason) = pause_reason {
                tx.execute(
                    "UPDATE authority SET lifecycle_state = 'paused', pause_reason = ?1 WHERE id = 1",
                    params![reason],
                )
                .map_err(|e| format!("startup pause update: {e}"))?;
            }
            Ok(WitnessedAction::Commit {
                value: (),
                clock: ClockWaterUpdate::Max(effective_now),
                attempt_ref: None,
            })
        }))
    }

    pub fn latch_clock_discontinuity(&mut self, reason: &str) -> Result<(), String> {
        flatten_witnessed_error(self.run_witnessed_tx(|tx, auth| {
            if auth.clock_discontinuity.as_deref() == Some(reason) {
                return Ok(WitnessedAction::NoChange(()));
            }
            tx.execute(
                "UPDATE authority SET clock_discontinuity = ?1 WHERE id = 1",
                params![reason],
            )
            .map_err(|e| format!("clock discontinuity update: {e}"))?;
            Ok(WitnessedAction::Commit {
                value: (),
                clock: ClockWaterUpdate::Keep,
                attempt_ref: None,
            })
        }))
    }

    pub fn persist_traffic_state(
        &mut self,
        breaker: &Breaker,
        restriction: Option<&RestrictionObservation>,
    ) -> Result<(), String> {
        let breaker_json = serialize_breaker(breaker)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("traffic persist txn: {e}"))?;
        if let Some(r) = restriction {
            tx.execute(
                "UPDATE traffic_state
                 SET breaker_json = ?1,
                     server_not_before_unix = MAX(server_not_before_unix, ?2),
                     restriction_reason = CASE WHEN ?2 >= server_not_before_unix THEN ?3 ELSE restriction_reason END
                 WHERE id = 1",
                params![breaker_json, r.not_before_unix, r.reason],
            )
            .map_err(|e| format!("traffic restriction persist failed: {e}"))?;
        } else {
            tx.execute(
                "UPDATE traffic_state SET breaker_json = ?1 WHERE id = 1",
                params![breaker_json],
            )
            .map_err(|e| format!("traffic breaker persist failed: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("traffic persist commit: {e}"))?;
        self.note_write_committed();
        Ok(())
    }

    pub fn count_unresolved_unknowns(&self) -> Result<u32, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT COUNT(*) FROM attempts WHERE state IN ('outcome_unknown', 'disputed')")
            .map_err(|e| format!("prepare count unknowns: {e}"))?;
        let c: i64 = stmt
            .query_row([], |r| r.get(0))
            .map_err(|e| format!("count unknowns: {e}"))?;
        u32::try_from(c).map_err(|_| format!("invalid unresolved attempt count: {c}"))
    }

    pub fn count_failed_evidence_admitted(
        &self,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<u32, String> {
        if failed_evidence_attempts.is_empty() {
            return Ok(0);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT COUNT(*) FROM attempts WHERE attempt_ref = ?1 AND state = 'admitted'")
            .map_err(|e| format!("prepare count failed evidence attempts: {e}"))?;
        let mut count = 0u32;
        for att_ref in failed_evidence_attempts {
            let matched: i64 = stmt
                .query_row(params![att_ref], |r| r.get(0))
                .map_err(|e| format!("count failed evidence attempts: {e}"))?;
            if matched > 0 {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    pub fn count_works(&self) -> Result<u64, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT COUNT(*) FROM works")
            .map_err(|e| format!("prepare count works: {e}"))?;
        let c: i64 = stmt
            .query_row([], |r| r.get(0))
            .map_err(|e| format!("count works: {e}"))?;
        u64::try_from(c).map_err(|_| format!("invalid work count: {c}"))
    }

    pub fn count_disjoint_tombstones(&self) -> Result<u64, String> {
        let c: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM work_tombstones t
                 WHERE NOT EXISTS (SELECT 1 FROM works w WHERE w.work_key = t.work_key)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("count disjoint tombstones: {e}"))?;
        u64::try_from(c).map_err(|_| format!("invalid tombstone count: {c}"))
    }

    pub(crate) fn committed_works_and_disjoint_tombstones(&self) -> Result<(u64, u64), String> {
        let w = match self.committed_works {
            Some(n) => n,
            None => self.count_works()?,
        };
        let t = match self.committed_disjoint_tombstones {
            Some(n) => n,
            None => self.count_disjoint_tombstones()?,
        };
        Ok((w, t))
    }

    pub fn periodic_maintenance(&self) {
        let _ = self
            .conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE); PRAGMA shrink_memory;");
    }

    pub(crate) fn shrink_memory(&self) {
        let _ = self.conn.execute_batch("PRAGMA shrink_memory;");
    }
}

#[cfg(test)]
mod tests;
