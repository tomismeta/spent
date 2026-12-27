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
    ApprovalCreateOutcome, ApprovalDenyOutcome, FrozenRequest, MAX_APPROVAL_FROZEN_BYTES,
    MAX_APPROVAL_REASON_BYTES, MAX_APPROVAL_ROW_BYTES, MAX_PENDING_APPROVALS,
    MAX_RETAINED_APPROVALS, PendingApprovalRequest, PhaseBApproval,
};
pub use evidence::{
    normalize_acceptance_id_json, normalize_acceptance_id_str, operator_attestation_id,
};
pub use query::{AdminWorkView, AgentWorkView, AttemptView, EvidenceView, WorkListItem};
pub(crate) use query::{PhaseALookup, PhaseAWork, WorkListQuery};
pub use witness::{WitnessCheckpoint, default_anchor_dir_path, witness_digest};

use crate::json_strict::fingerprint_u64;
use crate::os::{
    db_has_moved, euid, fchmod_fd, fstat_identity, now_unix_secs, open_dir_nofollow,
    openat_create_new, openat_nofollow_rdonly_nonblock, random_uuid_v4, stat_path_identity,
    unlink_in_dir,
};
use crate::policy_core::{
    LifecycleCore, StoredApprovalStateCore, resume_stored_approval_state_core,
};
use crate::route::RouteConfig;
use crate::traffic::{Breaker, RestrictionObservation, deserialize_breaker, serialize_breaker};
use crate::work::{
    ApprovalActionCore, ApprovalLifecycleCore, ApprovalTransitionInputCore, AttemptState,
    apply_approval_transition_core,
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
    write_witness_atomic,
};

const APPLICATION_ID: i32 = i32::from_be_bytes(*b"SPNT");
const EFFECTS_VERSION: i32 = 2;
const SCHEMA_SQL: &str = include_str!("storage/schema.sql");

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
    pub acceptance_id: Option<String>,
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
            "unknown" => Ok(AttemptState::Unknown),
            "dispatched_unverified" => Ok(AttemptState::DispatchedUnverified {
                receipt_fp: self.receipt_fp,
            }),
            "accepted" => {
                let acc = self
                    .acceptance_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "accepted attempt missing acceptance_id".to_owned())?;
                let acceptance_id = if acc.starts_with("operator-attestation:") {
                    None
                } else {
                    Some(fingerprint_u64("spent.accept.v1", acc.as_bytes()))
                };
                Ok(AttemptState::Accepted {
                    acceptance_id,
                    receipt_fp: self.receipt_fp,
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
    Unauthorized,
    WorkBindingConflict(String),
    WorkIntentMismatch(String),
    ApprovalDenied {
        approval_ref: String,
        expires_at_unix: i64,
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
            a.state = "unknown".to_owned();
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
    pub(super) committed_unresolved: u32,
    pub(super) checkpoint_due: Arc<AtomicBool>,
    _lock_file: AuthorityLockGuard,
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

    let overlap: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM approvals a JOIN attempts t ON a.approval_ref = t.approval_ref",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("approval overlap invariant query failed: {e}"))?;
    if overlap != 0 {
        return Err(
            "relational invariant violation: approval_ref present in both approvals and attempts"
                .into(),
        );
    }

    approval::verify_approvals_invariants_conn(conn)?;

    Ok(())
}

pub(super) fn load_authority_conn(conn: &Connection) -> Result<AuthorityRow, String> {
    let mut stmt = conn
        .prepare(
            "SELECT a.authority_uuid, a.root_path, a.target_origin, a.principal_id,
                    a.credential_fp, a.binding_fp, a.lifecycle_state, a.pause_reason,
                    a.admission_seq, a.continuity_seq, a.prev_witness_digest, a.policy_digest,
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
                r.get::<_, String>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, i64>(14)?,
                r.get::<_, Option<String>>(15)?,
                r.get::<_, String>(16)?,
            ))
        })
        .map_err(|e| format!("failed to load authority row: {e}"))?;
    let lifecycle = LifecycleState::parse(&row.6)?;
    let admission_seq = u64::try_from(row.8)
        .map_err(|_| format!("invalid negative admission_seq in authority: {}", row.8))?;
    let continuity_seq = u64::try_from(row.9)
        .map_err(|_| format!("invalid negative continuity_seq in authority: {}", row.9))?;
    let breaker = deserialize_breaker(&row.16)?;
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
        policy_digest: row.11,
        clock_high_water_unix: row.12,
        clock_discontinuity: row.13,
        server_not_before_unix: row.14,
        restriction_reason: row.15,
        breaker,
    })
}

impl AuthorityStore {
    pub fn init(
        canonical_root: &Path,
        target_origin: &str,
        credential_fp: &str,
        policy_digest: &str,
        sum_domain: Option<(&str, &str, &str)>,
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

        let authority_uuid = random_uuid_v4().map_err(|e| format!("entropy failed: {e}"))?;
        let breaker_json = serialize_breaker(&Breaker::new())?;
        let root_str = canonical_root.to_string_lossy().to_string();
        let (sum_field, sum_unit_field, sum_unit_value) = match sum_domain {
            Some((f, uf, uv)) => (Some(f), Some(uf), Some(uv)),
            None => (None, None, None),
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
                    policy_digest, clock_high_water_unix, clock_discontinuity
                 ) VALUES (1, ?1, ?2, ?3, NULL, ?4, NULL, 'unbound', 'initial_init', 0, 0, NULL, ?5, ?6, NULL)",
                params![
                    authority_uuid,
                    root_str,
                    target_origin,
                    credential_fp,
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
                "INSERT INTO allowance (id, sum_field, sum_unit_field, sum_unit_value, sum_used)
                 VALUES (1, ?1, ?2, ?3, 0)",
                params![sum_field, sum_unit_field, sum_unit_value],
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
            committed_unresolved: 0,
            checkpoint_due: Arc::new(AtomicBool::new(false)),
        };

        let auth = store.load_authority()?;
        let db_cp = compute_checkpoint_conn(&store.conn)?;
        let witness = read_witness(&store.anchor_dir, &store.witness_filename)?.ok_or_else(|| {
            "missing external witness for existing authority; refusing automatic recreation — operator reconciliation required"
                .to_owned()
        })?;

        if db_cp == witness {
            if store.has_any_admitted_attempt()? {
                store
                    .anchor_dir
                    .sync_all()
                    .map_err(|e| format!("anchor dir sync before orphan recovery failed: {e}"))?;
            }
        } else {
            let expected_prev = witness_digest(&witness)?;
            let valid_one_step = db_cp.authority_uuid == witness.authority_uuid
                && witness
                    .continuity_seq
                    .checked_add(1)
                    .is_some_and(|next| db_cp.continuity_seq == next)
                && (db_cp.admission_seq == witness.admission_seq
                    || witness
                        .admission_seq
                        .checked_add(1)
                        .is_some_and(|next| db_cp.admission_seq == next))
                && auth.prev_witness_digest.as_deref() == Some(expected_prev.as_str());
            if valid_one_step {
                write_witness_atomic(
                    &store.anchor_dir,
                    &store.witness_filename,
                    &store.witness_tmp_filename,
                    &db_cp,
                )?;
            } else {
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

    pub fn load_allowance(&self) -> Result<AllowanceRow, String> {
        self.conn
            .query_row(
                "SELECT sum_field, sum_unit_field, sum_unit_value, sum_used
                 FROM allowance WHERE id = 1",
                [],
                |r| {
                    Ok(AllowanceRow {
                        sum_field: r.get(0)?,
                        sum_unit_field: r.get(1)?,
                        sum_unit_value: r.get(2)?,
                        sum_used: r.get(3)?,
                    })
                },
            )
            .map_err(|e| format!("failed to load allowance row: {e}"))
    }

    pub fn update_binding(
        &mut self,
        principal_id: &str,
        credential_fp: &str,
        binding_fp: &str,
        transition_to_paused_if_unbound: bool,
    ) -> Result<(), String> {
        self.run_witnessed_tx(|tx, auth| {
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
        })
        .map_err(|e| match e {
            WitnessedError::PreCommit(m)
            | WitnessedError::Continuity(m)
            | WitnessedError::PostCommit { detail: m, .. } => m,
        })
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
        self.run_witnessed_tx(|tx, _auth| {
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
                     SET state = 'invalidated', decided_at_unix = ?1, operator_uid = NULL, reason = 'credential_drift'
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
        })
        .map_err(|e| match e {
            WitnessedError::PreCommit(m)
            | WitnessedError::Continuity(m)
            | WitnessedError::PostCommit { detail: m, .. } => m,
        })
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
                        expired: false,
                        operator_distinct: false,
                        policy_and_digest_match: false,
                        allowance_ok: false,
                        lifecycle_running: false,
                        clock_discontinuity: true,
                        action: ApprovalActionCore::ResumeClockReset,
                    });
                    if !tr.mutated {
                        return Err("clock reset approval transition guard failed".into());
                    }
                    tx.execute(
                        "UPDATE approvals
                         SET state = ?1, decided_at_unix = ?2, operator_uid = NULL, reason = 'clock_discontinuity_reset'
                         WHERE state = 'pending'",
                        params![next_pending, wall_now],
                    )
                    .map_err(|e| format!("clock reset approval invalidation: {e}"))?;
                    tx.execute(
                        "UPDATE approvals
                         SET expires_at_unix = MIN(expires_at_unix, ?1 + MAX(1, expires_at_unix - COALESCE(decided_at_unix, created_at_unix))),
                             decided_at_unix = MIN(COALESCE(decided_at_unix, ?1), ?1),
                             created_at_unix = MIN(created_at_unix, ?1)
                         WHERE state = 'denied'
                           AND (created_at_unix > ?1
                                OR decided_at_unix > ?1
                                OR expires_at_unix > ?1 + MAX(1, expires_at_unix - COALESCE(decided_at_unix, created_at_unix)))",
                        params![wall_now],
                    )
                    .map_err(|e| format!("clock reset denied clamp: {e}"))?;
                    ClockWaterUpdate::Reset(wall_now)
                }
                None => {
                    let now = now_unix_secs();
                    if upd.new_credential_fp != upd.prior_credential_fp
                        || upd.prior_binding_fp != Some(upd.new_binding_fp)
                    {
                        tx.execute(
                            "UPDATE approvals
                             SET state = 'invalidated', decided_at_unix = ?1, operator_uid = NULL, reason = 'credential_drift'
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
        self.run_witnessed_tx(|tx, _auth| {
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
        })
        .map_err(|e| match e {
            WitnessedError::PreCommit(m)
            | WitnessedError::Continuity(m)
            | WitnessedError::PostCommit { detail: m, .. } => m,
        })
    }

    pub fn apply_startup_state(
        &mut self,
        new_policy_digest: &str,
        configured_sum_domain: Option<(&str, &str, &str)>,
        pause_reason: Option<&str>,
        clock_discontinuity: Option<&str>,
        effective_now: i64,
    ) -> Result<(), String> {
        self.run_witnessed_tx(|tx, auth| {
            let stored_domain: (Option<String>, Option<String>, Option<String>) = tx
                .query_row(
                    "SELECT sum_field, sum_unit_field, sum_unit_value FROM allowance WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|e| format!("startup allowance load: {e}"))?;
            let stored_tuple = match (
                stored_domain.0.as_deref(),
                stored_domain.1.as_deref(),
                stored_domain.2.as_deref(),
            ) {
                (Some(f), Some(uf), Some(uv)) => Some((f, uf, uv)),
                (None, None, None) => None,
                _ => return Err("corrupt allowance sum domain in effects.sqlite3".into()),
            };
            let domain_changed = stored_tuple != configured_sum_domain;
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
                let (sf, suf, suv) = match configured_sum_domain {
                    Some((f, uf, uv)) => (Some(f), Some(uf), Some(uv)),
                    None => (None, None, None),
                };
                tx.execute(
                    "UPDATE allowance SET sum_field = ?1, sum_unit_field = ?2, sum_unit_value = ?3 WHERE id = 1",
                    params![sf, suf, suv],
                )
                .map_err(|e| format!("startup allowance domain update: {e}"))?;
            }
            if policy_changed {
                tx.execute(
                    "UPDATE approvals
                     SET state = 'invalidated', decided_at_unix = ?1, operator_uid = NULL, reason = 'policy_drift'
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
                     SET state = 'invalidated', decided_at_unix = ?1, operator_uid = NULL, reason = 'clock_discontinuity'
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
        })
        .map_err(|e| match e {
            WitnessedError::PreCommit(m)
            | WitnessedError::Continuity(m)
            | WitnessedError::PostCommit { detail: m, .. } => m,
        })
    }

    pub fn latch_clock_discontinuity(&mut self, reason: &str) -> Result<(), String> {
        self.run_witnessed_tx(|tx, auth| {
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
        })
        .map_err(|e| match e {
            WitnessedError::PreCommit(m)
            | WitnessedError::Continuity(m)
            | WitnessedError::PostCommit { detail: m, .. } => m,
        })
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
            .prepare("SELECT COUNT(*) FROM attempts WHERE state IN ('unknown', 'disputed')")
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
mod tests {
    use super::*;
    use crate::json_strict::sha256_hex;
    use crate::route::{TargetConfig, TargetLimits};

    fn test_dirs() -> (PathBuf, PathBuf) {
        let id = random_uuid_v4().unwrap();
        let base = std::env::temp_dir().join(format!("spent-st-{}", &id[..8]));
        let root = base.join("r");
        let anchor = base.join("a");
        std::fs::create_dir_all(&root).unwrap();
        let root_c = std::fs::canonicalize(&root).unwrap();
        (root_c, anchor)
    }

    #[test]
    fn schema_sql_sha256_change_guard_is_pinned() {
        let actual = sha256_hex(SCHEMA_SQL.as_bytes());
        assert_eq!(
            actual,
            "bf658d199eb0fcc45928053ccc667d96a15f904e99d6e372d7fb1a727a7cdc0c"
        );
        assert!(!SCHEMA_SQL.contains("--"));
        assert!(!SCHEMA_SQL.contains("IF NOT EXISTS"));
        assert!(!SCHEMA_SQL.contains("AUTOINCREMENT"));
    }

    #[test]
    fn witness_regression_and_orphan_recovery_work_end_to_end() {
        let (root, anchor) = test_dirs();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let policy_digest = cfg.policy_digest().unwrap();
        let route = &cfg.routes["create_issue"];
        let prep = route
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg.target.headers,
                br#"{"title":"hi"}"#,
            )
            .unwrap();

        let mut st = AuthorityStore::init(
            &root,
            &cfg.target.origin,
            "none",
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap();
        st.update_binding("1", "none", "bfp", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let dec = st
            .admit_ordinary_mutation(OrdinaryAdmissionRequest {
                work_key: "k-1",
                caller_uid: 501,
                effective_now: now_unix_secs(),
                binding_fp: "bfp",
                policy_digest: &policy_digest,
                allowance: AllowanceLimits {
                    admissions: None,
                    sum: None,
                },
                sum_debit: 0,
                prepared: &prep,
                route,
                limits: &cfg.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &std::collections::HashSet::new(),
            })
            .unwrap();
        let att_ref = match dec {
            AdmissionDecision::Admitted { permit, .. } => permit.attempt().attempt_ref.clone(),
            other => panic!("expected Admitted, got {other:?}"),
        };
        st.conn
            .execute(
                "UPDATE works SET updated_at_unix = 100 WHERE work_key = 'k-1'",
                [],
            )
            .unwrap();
        drop(st);

        let (st2, orphans) = AuthorityStore::open_existing(&root, Some(&anchor)).unwrap();
        assert_eq!(orphans, 1);
        let att = st2.load_attempt_by_ref(&att_ref).unwrap().unwrap();
        assert_eq!(att.state, "unknown");
        let touched: i64 = st2
            .conn
            .query_row(
                "SELECT updated_at_unix FROM works WHERE work_key = 'k-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(touched > 100);
        drop(st2);

        let prefix = anchor_prefix(&root);
        let wpath = anchor.join(format!("{prefix}.witness"));
        let raw = std::fs::read(&wpath).unwrap();
        let mut cp: WitnessCheckpoint =
            serde_json::from_slice(&raw[b"SPENT-WITNESS-2\n".len()..]).unwrap();
        cp.admission_seq += 5;
        let tampered = format!("SPENT-WITNESS-2\n{}\n", serde_json::to_string(&cp).unwrap());
        std::fs::write(&wpath, tampered).unwrap();
        assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());

        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn clean_break_format_and_structural_rejections_leave_db_unmutated() {
        use std::os::unix::fs::PermissionsExt;

        let (root, anchor) = test_dirs();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let policy_digest = cfg.policy_digest().unwrap();
        let st = AuthorityStore::init(
            &root,
            &cfg.target.origin,
            "none",
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap();
        drop(st);

        let db_path = root.join("effects.sqlite3");
        let prefix = anchor_prefix(&root);
        let wpath = anchor.join(format!("{prefix}.witness"));

        let saved_witness = std::fs::read(&wpath).unwrap();
        for bad_w in [
            br#"{"schema":1,"authority_uuid":"x","dispatch_seq":0}"#.as_slice(),
            b"SPENT-WITNESS-1\n{}\n".as_slice(),
            b"SPENT-WITNESS-".as_slice(),
        ] {
            std::fs::write(&wpath, bad_w).unwrap();
            let err = AuthorityStore::open_existing(&root, Some(&anchor))
                .err()
                .expect("bad witness header must fail");
            assert!(
                err.contains("invalid or unsupported witness header"),
                "unexpected err: {err}"
            );
        }
        std::fs::write(&wpath, &saved_witness).unwrap();

        let (root_old, anchor_old) = test_dirs();
        let old_db = root_old.join("effects.sqlite3");
        {
            let c = Connection::open(&old_db).unwrap();
            c.execute_batch("CREATE TABLE t (x INTEGER); PRAGMA user_version = 1;")
                .unwrap();
        }
        std::fs::set_permissions(&old_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bytes_before = std::fs::read(&old_db).unwrap();
        let err_app = AuthorityStore::open_existing(&root_old, Some(&anchor_old))
            .err()
            .unwrap();
        assert!(err_app.contains("not a spent effects database"));
        assert_eq!(std::fs::read(&old_db).unwrap(), bytes_before);
        assert!(!root_old.join("effects.sqlite3-wal").exists());

        {
            let c = Connection::open(&old_db).unwrap();
            c.execute_batch(&format!(
                "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = 1;"
            ))
            .unwrap();
        }
        let bytes_before_ver = std::fs::read(&old_db).unwrap();
        let err_ver = AuthorityStore::open_existing(&root_old, Some(&anchor_old))
            .err()
            .unwrap();
        assert!(err_ver.contains("unsupported effects format: expected 2, found 1"));
        assert_eq!(std::fs::read(&old_db).unwrap(), bytes_before_ver);
        assert!(!root_old.join("effects.sqlite3-wal").exists());

        {
            let c = Connection::open(&db_path).unwrap();
            c.execute_batch("DROP INDEX idx_works_updated;").unwrap();
        }
        let err_schema = AuthorityStore::open_existing(&root, Some(&anchor))
            .err()
            .unwrap();
        assert!(err_schema.contains("effects schema mismatch"));

        let _ = std::fs::remove_dir_all(root.parent().unwrap());
        let _ = std::fs::remove_dir_all(root_old.parent().unwrap());
    }

    #[test]
    fn sqlite_check_constraints_and_fail_closed_decoding_reject_corrupt_states() {
        let (root, anchor) = test_dirs();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let policy_digest = cfg.policy_digest().unwrap();
        let route = &cfg.routes["create_issue"];
        let prep = route
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg.target.headers,
                br#"{"title":"hi"}"#,
            )
            .unwrap();

        let mut st = AuthorityStore::init(
            &root,
            &cfg.target.origin,
            "none",
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap();
        st.update_binding("1", "none", "bfp", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let dec = st
            .admit_ordinary_mutation(OrdinaryAdmissionRequest {
                work_key: "k-chk",
                caller_uid: 501,
                effective_now: now_unix_secs(),
                binding_fp: "bfp",
                policy_digest: &policy_digest,
                allowance: AllowanceLimits {
                    admissions: None,
                    sum: None,
                },
                sum_debit: 0,
                prepared: &prep,
                route,
                limits: &cfg.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &std::collections::HashSet::new(),
            })
            .unwrap();
        let att_ref = match dec {
            AdmissionDecision::Admitted { permit, .. } => permit.attempt().attempt_ref.clone(),
            other => panic!("expected Admitted, got {other:?}"),
        };

        assert!(
            st.conn
                .execute(
                    "UPDATE attempts SET state = 'bogus_state' WHERE attempt_ref = ?1",
                    params![att_ref],
                )
                .is_err()
        );
        assert!(
            st.conn
                .execute("UPDATE authority SET admission_seq = -1 WHERE id = 1", [])
                .is_err()
        );

        st.conn
            .execute(
                "UPDATE attempts SET state = 'accepted', acceptance_id = NULL WHERE attempt_ref = ?1",
                params![att_ref],
            )
            .unwrap();
        assert!(st.load_attempt_by_ref(&att_ref).is_err());
        st.conn
            .execute(
                "UPDATE attempts SET acceptance_id = '101', receipt_json = '{not-json' WHERE attempt_ref = ?1",
                params![att_ref],
            )
            .unwrap();
        assert!(st.load_attempt_by_ref(&att_ref).is_err());

        let norm_num = normalize_acceptance_id_json(&serde_json::json!(101)).unwrap();
        let norm_str = normalize_acceptance_id_json(&serde_json::json!("101")).unwrap();
        let norm_cli = normalize_acceptance_id_str(" 101 ").unwrap();
        assert_eq!(norm_num, "101");
        assert_eq!(norm_str, "101");
        assert_eq!(norm_cli, "101");
        assert!(normalize_acceptance_id_str("operator-attestation:att-1").is_err());
        assert!(normalize_acceptance_id_json(&serde_json::Value::Null).is_err());

        drop(st);
        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn bounded_list_cte_uses_ordered_indexes_and_matches_canonical_dispositions() {
        let (root, anchor) = test_dirs();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let policy_digest = cfg.policy_digest().unwrap();
        let mut st = AuthorityStore::init(
            &root,
            "https://api.example.com",
            "none",
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap();
        st.update_binding("p1", "none", "bfp-1", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let route_snap = serde_json::to_string(&cfg.routes["create_issue"]).unwrap();
        let limits = TargetLimits::default();
        let now = crate::os::now_unix_secs();
        let dummy_dig = "a".repeat(64);

        {
            let tx = st.conn.transaction().unwrap();
            for i in 0..600i64 {
                let wid = format!("wrk-{i:04}");
                let wkey = format!("wk-{i:04}");
                let route = if i % 3 == 0 { "route_a" } else { "route_b" };
                let uid = if i % 4 == 0 { 1001 } else { 2002 };
                let ts = now - (i / 5);
                let cur_rev = if i % 10 == 0 { 1 } else { 0 };
                tx.execute(
                    "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, ?3, 'bfp-1', ?4, ?4, ?5, ?6, ?7, ?7)",
                    params![wid, wkey, route, dummy_dig, cur_rev, uid, ts],
                )
                .unwrap();
                let state = match i % 7 {
                    0 => "accepted",
                    1 => "unknown",
                    2 => "disputed",
                    3 => "admitted",
                    4 => "aborted_local",
                    5 => "dispatched_unverified",
                    _ => "not_executed",
                };
                let acc_id = (state == "accepted").then_some("acc-1");
                let ne_id = (state == "not_executed").then_some("ne-1");
                tx.execute(
                    "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, acceptance_id, nonexec_id, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, '{}', '/x', 'POST', ?7, 0, ?8, ?9, ?10, ?10)",
                    params![
                        format!("att-{i:04}"),
                        wid,
                        cur_rev,
                        i + 1,
                        state,
                        route_snap,
                        policy_digest,
                        acc_id,
                        ne_id,
                        ts
                    ],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        let expected_indexes = [
            (true, false, "idx_works_updated"),
            (true, true, "idx_works_route_updated"),
            (false, false, "idx_works_uid_updated"),
            (false, true, "idx_works_uid_route_updated"),
        ];
        for (is_admin, has_route, expected_idx) in expected_indexes {
            let sql = format!(
                "EXPLAIN QUERY PLAN {}",
                query::list_works_sql(is_admin, has_route)
            );
            let mut stmt = st.conn.prepare(&sql).unwrap();
            let details: Vec<String> = match (is_admin, has_route) {
                (true, false) => stmt
                    .query_map(rusqlite::named_params! { ":since": 0i64, ":limit": 20i64 }, |r| {
                        r.get::<_, String>(3)
                    })
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
                (true, true) => stmt
                    .query_map(
                        rusqlite::named_params! { ":route": "route_a", ":since": 0i64, ":limit": 20i64 },
                        |r| r.get::<_, String>(3),
                    )
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
                (false, false) => stmt
                    .query_map(
                        rusqlite::named_params! { ":uid": 1001u32, ":since": 0i64, ":limit": 20i64 },
                        |r| r.get::<_, String>(3),
                    )
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
                (false, true) => stmt
                    .query_map(
                        rusqlite::named_params! { ":uid": 1001u32, ":route": "route_a", ":since": 0i64, ":limit": 20i64 },
                        |r| r.get::<_, String>(3),
                    )
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
            };
            let joined = details.join(" | ");
            assert!(joined.contains("MATERIALIZE page"));
            assert!(joined.contains(expected_idx));
            assert!(joined.contains("idx_attempts_work_id"));
        }

        let mut failed = std::collections::HashSet::new();
        failed.insert("att-0003".to_owned());

        let page_uid = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 1001,
                viewer_is_admin: false,
                route_filter: None,
                since_unix: Some(now - 50),
                limit: 25,
                unresolved_only: false,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        assert_eq!(page_uid.len(), 25);
        for item in &page_uid {
            let canonical = st
                .inspect_work_admin(&item.work_key, &limits, &failed)
                .unwrap()
                .unwrap();
            assert_eq!(canonical.caller_uid, 1001);
            assert!(item.updated_at_unix >= now - 50);
            assert_eq!(item.disposition, canonical.disposition);
            assert_eq!(item.next, canonical.next);
        }

        let page_admin = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 9999,
                viewer_is_admin: true,
                route_filter: Some("route_a"),
                since_unix: Some(now - 2),
                limit: 20,
                unresolved_only: false,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        assert!(!page_admin.is_empty());
        for w in page_admin.windows(2) {
            assert!(
                w[0].updated_at_unix > w[1].updated_at_unix
                    || (w[0].updated_at_unix == w[1].updated_at_unix
                        && w[0].work_key < w[1].work_key)
            );
        }
        let all_top = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 0,
                viewer_is_admin: true,
                route_filter: None,
                since_unix: None,
                limit: 10,
                unresolved_only: false,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        let wk3 = all_top.iter().find(|w| w.work_key == "wk-0003").unwrap();
        assert_eq!(wk3.disposition, "unknown");

        for (is_admin, has_route) in [(true, false), (true, true), (false, false), (false, true)] {
            let sql = format!(
                "EXPLAIN QUERY PLAN {}",
                query::list_unresolved_works_sql(is_admin, has_route)
            );
            let mut stmt = st.conn.prepare(&sql).unwrap();
            let details: Vec<String> = match (is_admin, has_route) {
                (true, false) => stmt
                    .query_map(rusqlite::named_params! { ":since": 0i64, ":limit": 20i64 }, |r| {
                        r.get::<_, String>(3)
                    })
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
                (true, true) => stmt
                    .query_map(
                        rusqlite::named_params! { ":route": "route_a", ":since": 0i64, ":limit": 20i64 },
                        |r| r.get::<_, String>(3),
                    )
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
                (false, false) => stmt
                    .query_map(
                        rusqlite::named_params! { ":uid": 1001u32, ":since": 0i64, ":limit": 20i64 },
                        |r| r.get::<_, String>(3),
                    )
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
                (false, true) => stmt
                    .query_map(
                        rusqlite::named_params! { ":uid": 1001u32, ":route": "route_a", ":since": 0i64, ":limit": 20i64 },
                        |r| r.get::<_, String>(3),
                    )
                    .unwrap()
                    .map(Result::unwrap)
                    .collect(),
            };
            let joined = details.join(" | ");
            assert!(joined.contains("idx_attempts_state"));
            assert!(joined.contains("MATERIALIZE page"));
        }

        let unres_uid = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 1001,
                viewer_is_admin: false,
                route_filter: Some("route_a"),
                since_unix: None,
                limit: 50,
                unresolved_only: true,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        assert!(!unres_uid.is_empty());
        for item in &unres_uid {
            let canonical = st
                .inspect_work_admin(&item.work_key, &limits, &failed)
                .unwrap()
                .unwrap();
            assert_eq!(canonical.caller_uid, 1001);
            assert_eq!(canonical.route, "route_a");
            assert!(matches!(item.disposition.as_str(), "unknown" | "disputed"));
            assert_eq!(item.disposition, canonical.disposition);
            assert_eq!(item.next, canonical.next);
        }

        drop(st);
        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn list_unresolved_finds_buried_sparse_works_deduplicates_and_excludes_non_unresolved() {
        let (root, anchor) = test_dirs();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let policy_digest = cfg.policy_digest().unwrap();
        let mut st = AuthorityStore::init(
            &root,
            "https://api.example.com",
            "none",
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap();
        st.update_binding("p1", "none", "bfp-1", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let route_snap = serde_json::to_string(&cfg.routes["create_issue"]).unwrap();
        let limits = TargetLimits::default();
        let now = crate::os::now_unix_secs();
        let dummy_dig = "b".repeat(64);

        {
            let tx = st.conn.transaction().unwrap();
            let mut seq = 1i64;
            for i in 0..350i64 {
                let wid = format!("ok-w-{i:04}");
                let wkey = format!("ok-k-{i:04}");
                let uid = if i % 2 == 0 { 1001 } else { 2002 };
                let ts = now - i;
                tx.execute(
                    "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, 'shared_route', 'bfp-1', ?3, ?3, 0, ?4, ?5, ?5)",
                    params![wid, wkey, dummy_dig, uid, ts],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, acceptance_id, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, 0, ?3, 'accepted', ?4, '{}', '/x', 'POST', ?5, 0, 'acc', ?6, ?6)",
                    params![format!("ok-a-{i:04}"), wid, seq, route_snap, policy_digest, ts],
                )
                .unwrap();
                seq += 1;
            }

            let special_ts = now - 500;
            for (wid, wkey, uid, state, count) in [
                ("sp-inflight", "k-inflight", 1001, "admitted", 1),
                ("sp-replace", "k-replace", 1001, "not_executed", 1),
                ("sp-abort-lim", "k-abort-lim", 1001, "aborted_local", 3),
                ("sp-cap", "k-cap", 1001, "aborted_local", 8),
                ("sp-failed-ev", "k-failed-ev", 1001, "admitted", 1),
                ("sp-buried-u1", "k-buried-u1", 1001, "unknown", 1),
                ("sp-buried-u2", "k-buried-u2", 2002, "unknown", 1),
                ("sp-multi", "k-multi", 1001, "unknown", 2),
            ] {
                tx.execute(
                    "INSERT INTO works (work_id, work_key, route, binding_fp, intent_digest, params_digest, current_revision, caller_uid, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, 'shared_route', 'bfp-1', ?3, ?3, 0, ?4, ?5, ?5)",
                    params![wid, wkey, dummy_dig, uid, special_ts],
                )
                .unwrap();
                for n in 0..count {
                    let st_i = if wid == "sp-multi" && n == 1 {
                        "disputed"
                    } else {
                        state
                    };
                    let ne_id = (st_i == "not_executed").then_some("ne-1");
                    tx.execute(
                        "INSERT INTO attempts (attempt_ref, work_id, revision, admission_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, policy_digest, sum_debit, nonexec_id, created_at_unix, updated_at_unix)
                         VALUES (?1, ?2, 0, ?3, ?4, ?5, '{}', '/x', 'POST', ?6, 0, ?7, ?8, ?8)",
                        params![
                            format!("{wid}-a-{n}"),
                            wid,
                            seq,
                            st_i,
                            route_snap,
                            policy_digest,
                            ne_id,
                            special_ts
                        ],
                    )
                    .unwrap();
                    seq += 1;
                }
            }
            tx.commit().unwrap();
        }

        let mut failed = HashSet::new();
        failed.insert("sp-failed-ev-a-0".to_owned());

        let ordinary_top50 = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 0,
                viewer_is_admin: true,
                route_filter: Some("shared_route"),
                since_unix: None,
                limit: 50,
                unresolved_only: false,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        assert_eq!(ordinary_top50.len(), 50);
        assert!(
            ordinary_top50
                .iter()
                .all(|w| w.work_key.starts_with("ok-k-"))
        );

        let admin_unres = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 0,
                viewer_is_admin: true,
                route_filter: Some("shared_route"),
                since_unix: None,
                limit: 50,
                unresolved_only: true,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        let admin_keys: Vec<&str> = admin_unres.iter().map(|w| w.work_key.as_str()).collect();
        assert_eq!(
            admin_keys,
            vec!["k-buried-u1", "k-buried-u2", "k-failed-ev", "k-multi"]
        );

        let uid1001_unres = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 1001,
                viewer_is_admin: false,
                route_filter: Some("shared_route"),
                since_unix: None,
                limit: 50,
                unresolved_only: true,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        let uid1001_keys: Vec<&str> = uid1001_unres.iter().map(|w| w.work_key.as_str()).collect();
        assert_eq!(uid1001_keys, vec!["k-buried-u1", "k-failed-ev", "k-multi"]);

        let uid2002_unres = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 2002,
                viewer_is_admin: false,
                route_filter: Some("shared_route"),
                since_unix: None,
                limit: 50,
                unresolved_only: true,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        let uid2002_keys: Vec<&str> = uid2002_unres.iter().map(|w| w.work_key.as_str()).collect();
        assert_eq!(uid2002_keys, vec!["k-buried-u2"]);

        let limited_unres = st
            .list_works_for_caller(WorkListQuery {
                caller_uid: 0,
                viewer_is_admin: true,
                route_filter: Some("shared_route"),
                since_unix: None,
                limit: 2,
                unresolved_only: true,
                limits: &limits,
                failed_evidence_attempts: &failed,
            })
            .unwrap();
        let limited_keys: Vec<&str> = limited_unres.iter().map(|w| w.work_key.as_str()).collect();
        assert_eq!(limited_keys, vec!["k-buried-u1", "k-buried-u2"]);

        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn open_existing_and_witness_reject_fifos_without_blocking() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let id = random_uuid_v4().unwrap();
        let base = std::env::temp_dir().join(format!("spent-fifo-store-{}", &id[..8]));
        let root = base.join("root");
        let anchor = base.join("anchor");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&anchor).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            Command::new("mkfifo")
                .arg(root.join("effects.sqlite3"))
                .status()
                .unwrap()
                .success()
        );
        let err = AuthorityStore::open_existing(&root, Some(&anchor))
            .err()
            .expect("fifo effects.sqlite3 must fail");
        assert!(err.contains("regular"), "unexpected err: {err}");

        let root2 = base.join("root2");
        std::fs::create_dir_all(&root2).unwrap();
        std::fs::set_permissions(&root2, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let policy_digest = cfg.policy_digest().unwrap();
        let store = AuthorityStore::init(
            &root2,
            "https://api.example.com",
            "unbound",
            &policy_digest,
            None,
            Some(&anchor),
        )
        .unwrap();
        drop(store);
        let witness_path = anchor.join(format!("{}.witness", anchor_prefix(&root2)));
        std::fs::remove_file(&witness_path).unwrap();
        assert!(
            Command::new("mkfifo")
                .arg(&witness_path)
                .status()
                .unwrap()
                .success()
        );
        std::fs::set_permissions(&witness_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err2 = AuthorityStore::open_existing(&root2, Some(&anchor))
            .err()
            .expect("fifo witness must fail");
        assert!(err2.contains("witness"), "unexpected err: {err2}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn storage_hardening_clock_water_operator_uid_and_health_counter_parity() {
        use crate::route::{BodyEncoding, FieldThreshold, RequestProjection, TargetConfig};
        use crate::work::{AcceptanceSource, Evidence};
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        let id = random_uuid_v4().unwrap();
        let base = std::env::temp_dir().join(format!("spent-store-{}", &id[..8]));
        let root = base.join("root");
        let anchor = base.join("anchor");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&anchor).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o700)).unwrap();

        let toml = r#"
[target]
origin = "https://api.example.com"
identity_path = "/user"
identity_pointer = "/id"
operator_uid = 1000

[allowance.admissions]
limit = 10

[allowance.sum]
field = "amount"
unit_field = "currency"
unit_value = "usd"
limit = 1000

[routes.pay]
kind = "mutation"
method = "POST"
path = "/pay"
body_encoding = "json"
body_required = ["amount", "currency"]
body_allowed = ["amount", "currency"]
idempotency_key_header = "Idempotency-Key"
success_statuses = [201]
response = "json"
receipt_pointer = "/id"

[routes.pay.body_bounds]
amount = { min_int = 1, max_int = 1000 }
currency = { enum = ["usd"] }

[routes.pay.approval]
above = { field = "amount", value = 100 }
ttl_secs = 60
"#;
        let cfg = TargetConfig::parse_str(toml).unwrap();
        let policy_digest = cfg.policy_digest().unwrap();
        let sum_domain = cfg.sum_domain_tuple();
        let bfp = "a".repeat(64);
        let cred_fp = "b".repeat(64);
        let empty_failed = HashSet::new();

        let mut store = AuthorityStore::init(
            &root,
            &cfg.target.origin,
            &cred_fp,
            &policy_digest,
            sum_domain,
            Some(&anchor),
        )
        .unwrap();
        store
            .update_binding("user-1", &cred_fp, &bfp, false)
            .unwrap();
        store.set_lifecycle(LifecycleState::Running, None).unwrap();

        let base_t = now_unix_secs() + 10_000;
        let make_frozen = |wid: &str, amt: i64| FrozenRequest {
            work_id: wid.to_owned(),
            revision: 0,
            prior_attempt_ref: None,
            binding_fp: bfp.clone(),
            credential_fp: cred_fp.clone(),
            canonical_params: format!(r#"{{"amount":{amt},"currency":"usd"}}"#),
            intent_digest: "c".repeat(64),
            sum_debit: amt,
            threshold: Some(FieldThreshold {
                field: "amount".into(),
                value: 100,
            }),
            projection: RequestProjection {
                method: "POST".into(),
                origin: cfg.target.origin.clone(),
                resolved_path: "/pay".into(),
                headers: BTreeMap::new(),
                body_encoding: BodyEncoding::Json,
                wire_body: Some(format!(r#"{{"amount":{amt},"currency":"usd"}}"#)),
                idempotency_key: Some("spent-00000000000000000000000000000001".into()),
            },
        };
        let allowance_lim = AllowanceLimits {
            admissions: cfg.admissions_limit(),
            sum: cfg.sum_limit(),
        };
        let params_dig = "d".repeat(64);
        let caller_uid = 2000u32;
        let op_uid = 1000u32;
        let bogus_op_uid = 777u32;

        let create_a = store
            .create_or_reuse_pending_approval(PendingApprovalRequest {
                work_key: "wk-exp-deny",
                route: "pay",
                caller_uid,
                params_digest: &params_dig,
                policy_digest: &policy_digest,
                binding_fp: &bfp,
                credential_fp: &cred_fp,
                frozen: &make_frozen("wrk-a", 200),
                allowance: allowance_lim,
                effective_now: base_t,
                ttl_secs: 60,
                limits: &cfg.target.limits,
                failed_evidence_attempts: &empty_failed,
            })
            .unwrap();
        let ref_a = match create_a {
            ApprovalCreateOutcome::Created { approval_ref, .. } => approval_ref,
            other => panic!("expected Created, got {other:?}"),
        };

        let seq_before_unauth = store.load_authority().unwrap().continuity_seq;
        assert!(matches!(
            store
                .deny_approval(
                    &ref_a,
                    Some(op_uid),
                    bogus_op_uid,
                    "nope",
                    base_t + 10,
                    |_| Some(60)
                )
                .unwrap(),
            ApprovalDenyOutcome::Unauthorized
        ));
        assert!(matches!(
            store
                .deny_approval(&ref_a, Some(op_uid), 0, "nope", base_t + 10, |_| Some(60))
                .unwrap(),
            ApprovalDenyOutcome::Unauthorized
        ));
        assert_eq!(
            store.load_authority().unwrap().continuity_seq,
            seq_before_unauth
        );

        let deny_ok = store
            .deny_approval(&ref_a, Some(op_uid), op_uid, "denied", base_t + 5, |_| {
                Some(60)
            })
            .unwrap();
        assert!(matches!(deny_ok, ApprovalDenyOutcome::Denied { .. }));

        let seq_before_unauth_exp = store.load_authority().unwrap().continuity_seq;
        let hw_before_unauth_exp = store.load_authority().unwrap().clock_high_water_unix;
        assert!(matches!(
            store
                .deny_approval(
                    &ref_a,
                    Some(op_uid),
                    bogus_op_uid,
                    "nope",
                    base_t + 70,
                    |_| Some(60)
                )
                .unwrap(),
            ApprovalDenyOutcome::Unauthorized
        ));
        assert!(matches!(
            store
                .admit_approved_mutation(
                    ApprovedAdmissionRequest {
                        approval_ref: &ref_a,
                        operator_uid: bogus_op_uid,
                        configured_operator_uid: Some(op_uid),
                        effective_now: base_t + 70,
                        live_binding_fp: &bfp,
                        live_credential_fp: &cred_fp,
                        loaded_policy_digest: &policy_digest,
                        allowance: allowance_lim,
                        limits: &cfg.target.limits,
                        traffic_deferral: None,
                        active_senders_at_limit: false,
                        reconciling_works: &HashSet::new(),
                        failed_evidence_attempts: &HashSet::new(),
                    },
                    |_, _| Ok(None),
                )
                .unwrap(),
            ApprovalConsumeOutcome::Unauthorized
        ));
        assert_eq!(
            store.load_authority().unwrap().continuity_seq,
            seq_before_unauth_exp
        );
        assert_eq!(
            store.load_authority().unwrap().clock_high_water_unix,
            hw_before_unauth_exp
        );

        let exp_via_deny = store
            .deny_approval(&ref_a, Some(op_uid), op_uid, "late", base_t + 70, |_| {
                Some(60)
            })
            .unwrap();
        assert!(matches!(exp_via_deny, ApprovalDenyOutcome::Expired { .. }));
        drop(store);

        let (mut store, _) = AuthorityStore::open_existing(&root, Some(&anchor)).unwrap();
        assert!(
            store.load_authority().unwrap().clock_high_water_unix >= base_t + 70,
            "expired denied row observed via deny must advance durable clock_high_water_unix"
        );

        let exp_via_approve = store
            .admit_approved_mutation(
                ApprovedAdmissionRequest {
                    approval_ref: &ref_a,
                    operator_uid: op_uid,
                    configured_operator_uid: Some(op_uid),
                    effective_now: base_t + 90,
                    live_binding_fp: &bfp,
                    live_credential_fp: &cred_fp,
                    loaded_policy_digest: &policy_digest,
                    allowance: allowance_lim,
                    limits: &cfg.target.limits,
                    traffic_deferral: None,
                    active_senders_at_limit: false,
                    reconciling_works: &HashSet::new(),
                    failed_evidence_attempts: &HashSet::new(),
                },
                |_, _| Ok(None),
            )
            .unwrap();
        assert!(matches!(
            exp_via_approve,
            ApprovalConsumeOutcome::Expired { .. }
        ));
        drop(store);

        let (mut store, _) = AuthorityStore::open_existing(&root, Some(&anchor)).unwrap();
        assert!(
            store.load_authority().unwrap().clock_high_water_unix >= base_t + 90,
            "expired denied row observed via approve must advance durable clock_high_water_unix"
        );

        let route = &cfg.routes["pay"];
        let prep_ord = route
            .prepare_request(
                "pay",
                &bfp,
                &cfg.target.headers,
                br#"{"amount":50,"currency":"usd"}"#,
            )
            .unwrap();
        let adm = store
            .admit_ordinary_mutation(OrdinaryAdmissionRequest {
                work_key: "wk-ord-1",
                caller_uid,
                effective_now: base_t + 95,
                binding_fp: &bfp,
                policy_digest: &policy_digest,
                allowance: allowance_lim,
                sum_debit: 50,
                prepared: &prep_ord,
                route,
                limits: &cfg.target.limits,
                traffic_deferral: None,
                active_senders_at_limit: false,
                reconciling_works: &HashSet::new(),
            })
            .unwrap();
        let permit = match adm {
            AdmissionDecision::Admitted { permit, .. } => permit,
            other => panic!("expected Admitted, got {other:?}"),
        };
        let att_ref = permit.attempt().attempt_ref.clone();
        let snap1 = store.verify_continuity_for_health(|_| base_t + 95).unwrap();
        assert!(snap1.continuity_verified);
        assert_eq!(snap1.committed_works, 1);
        assert_eq!(snap1.committed_unresolved, 0);
        assert_eq!(snap1.allowance.sum_used, 50);

        store
            .record_evidence(
                &att_ref,
                Evidence::Uncertain,
                None,
                None,
                "test",
                "system",
                None,
                None,
                "{}",
            )
            .unwrap();
        let snap_unk = store.verify_continuity_for_health(|_| base_t + 96).unwrap();
        assert_eq!(snap_unk.committed_unresolved, 1);
        assert_eq!(
            snap_unk.committed_unresolved,
            store.count_unresolved_unknowns().unwrap()
        );

        store
            .record_evidence(
                &att_ref,
                AuthorityStore::build_not_executed_evidence("ne-1"),
                Some("ne-1"),
                None,
                "operator_resolve",
                "operator_attestation",
                Some(op_uid),
                Some("confirmed not executed"),
                "{}",
            )
            .unwrap();
        let snap_ne = store.verify_continuity_for_health(|_| base_t + 97).unwrap();
        assert_eq!(snap_ne.committed_unresolved, 0);
        assert_eq!(
            snap_ne.committed_unresolved,
            store.count_unresolved_unknowns().unwrap()
        );

        let seq_before_repl = store.load_authority().unwrap().continuity_seq;
        let bad_repl_unconfigured = store.admit_operator_replacement(ReplacementAdmissionRequest {
            prior_attempt_ref: &att_ref,
            operator_uid: bogus_op_uid,
            configured_operator_uid: Some(op_uid),
            binding_fp: &bfp,
            policy_digest: &policy_digest,
            allowance: allowance_lim,
            sum_debit: 50,
            approved_by_uid: Some(bogus_op_uid),
            prepared: &prep_ord,
            route,
            limits: &cfg.target.limits,
            traffic_deferral: None,
            active_senders_at_limit: false,
        });
        assert!(matches!(
            bad_repl_unconfigured,
            Err(ReplacementError::Refused(_))
        ));
        let bad_repl_missing_meta = store.admit_operator_replacement(ReplacementAdmissionRequest {
            prior_attempt_ref: &att_ref,
            operator_uid: op_uid,
            configured_operator_uid: Some(op_uid),
            binding_fp: &bfp,
            policy_digest: &policy_digest,
            allowance: allowance_lim,
            sum_debit: 50,
            approved_by_uid: None,
            prepared: &prep_ord,
            route,
            limits: &cfg.target.limits,
            traffic_deferral: None,
            active_senders_at_limit: false,
        });
        assert!(matches!(
            bad_repl_missing_meta,
            Err(ReplacementError::Refused(_))
        ));
        assert_eq!(
            store.load_authority().unwrap().continuity_seq,
            seq_before_repl
        );

        store
            .record_evidence(
                &att_ref,
                AuthorityStore::build_accepted_evidence(
                    Some("acc-conflict"),
                    None,
                    AcceptanceSource::OperatorAttestation,
                ),
                Some("acc-conflict"),
                None,
                "operator_resolve",
                "operator_attestation",
                Some(op_uid),
                Some("conflict triggers disputed"),
                "{}",
            )
            .unwrap();
        let snap_disp = store.verify_continuity_for_health(|_| base_t + 98).unwrap();
        assert_eq!(snap_disp.committed_unresolved, 1);
        assert_eq!(
            snap_disp.committed_unresolved,
            store.count_unresolved_unknowns().unwrap()
        );

        store
            .apply_startup_state(
                &policy_digest,
                sum_domain,
                None,
                Some("wall_clock_backward_60s_at_startup"),
                base_t + 100,
            )
            .unwrap();
        let auth_latched = store.load_authority().unwrap();
        assert_eq!(
            auth_latched.clock_discontinuity.as_deref(),
            Some("wall_clock_backward_60s_at_startup")
        );
        let seq_latched = auth_latched.continuity_seq;
        store
            .apply_startup_state(
                &policy_digest,
                sum_domain,
                None,
                Some("wall_clock_backward_50s_at_startup"),
                base_t + 105,
            )
            .unwrap();
        let auth_after_restart = store.load_authority().unwrap();
        assert_eq!(
            auth_after_restart.clock_discontinuity.as_deref(),
            Some("wall_clock_backward_60s_at_startup")
        );
        assert_eq!(auth_after_restart.continuity_seq, seq_latched);

        let repl_root = base.join("root-evict");
        let repl_anchor = base.join("anchor-evict");
        std::fs::create_dir_all(&repl_root).unwrap();
        std::fs::create_dir_all(&repl_anchor).unwrap();
        std::fs::set_permissions(&repl_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&repl_anchor, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut ev_store = AuthorityStore::init(
            &repl_root,
            &cfg.target.origin,
            &cred_fp,
            &policy_digest,
            sum_domain,
            Some(&repl_anchor),
        )
        .unwrap();
        ev_store
            .update_binding("user-1", &cred_fp, &bfp, false)
            .unwrap();
        ev_store
            .set_lifecycle(LifecycleState::Running, None)
            .unwrap();
        let mut big_frozen = make_frozen("wrk-pad", 200);
        big_frozen.projection.wire_body = Some("x".repeat(200_000));
        for i in 0..41usize {
            let created = ev_store
                .create_or_reuse_pending_approval(PendingApprovalRequest {
                    work_key: &format!("wk-pad-{i}"),
                    route: "pay",
                    caller_uid,
                    params_digest: &params_dig,
                    policy_digest: &policy_digest,
                    binding_fp: &bfp,
                    credential_fp: &cred_fp,
                    frozen: &big_frozen,
                    allowance: allowance_lim,
                    effective_now: base_t,
                    ttl_secs: 600,
                    limits: &cfg.target.limits,
                    failed_evidence_attempts: &empty_failed,
                })
                .unwrap();
            let aref = match created {
                ApprovalCreateOutcome::Created { approval_ref, .. } => approval_ref,
                other => panic!("pad {i} expected Created, got {other:?}"),
            };
            ev_store
                .deny_approval(&aref, Some(op_uid), op_uid, "hold", base_t + 1, |_| {
                    Some(600)
                })
                .unwrap();
        }
        let small_frozen = make_frozen("wrk-rep", 200);
        let rep_created = ev_store
            .create_or_reuse_pending_approval(PendingApprovalRequest {
                work_key: "wk-replaceable",
                route: "pay",
                caller_uid,
                params_digest: &params_dig,
                policy_digest: &policy_digest,
                binding_fp: &bfp,
                credential_fp: &cred_fp,
                frozen: &small_frozen,
                allowance: allowance_lim,
                effective_now: base_t,
                ttl_secs: 10,
                limits: &cfg.target.limits,
                failed_evidence_attempts: &empty_failed,
            })
            .unwrap();
        let rep_ref = match rep_created {
            ApprovalCreateOutcome::Created { approval_ref, .. } => approval_ref,
            other => panic!("expected replaceable Created, got {other:?}"),
        };
        let seq_before_sat = ev_store.load_authority().unwrap().continuity_seq;
        let sat_out = ev_store
            .create_or_reuse_pending_approval(PendingApprovalRequest {
                work_key: "wk-replaceable",
                route: "pay",
                caller_uid,
                params_digest: &params_dig,
                policy_digest: &policy_digest,
                binding_fp: &bfp,
                credential_fp: &cred_fp,
                frozen: &big_frozen,
                allowance: allowance_lim,
                effective_now: base_t + 20,
                ttl_secs: 60,
                limits: &cfg.target.limits,
                failed_evidence_attempts: &empty_failed,
            })
            .unwrap();
        assert!(matches!(sat_out, ApprovalCreateOutcome::CapacityExceeded));
        assert_eq!(
            ev_store.load_authority().unwrap().continuity_seq,
            seq_before_sat
        );
        let still_there: i64 = ev_store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM approvals WHERE approval_ref = ?1",
                params![rep_ref],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(still_there, 1);

        let _ = std::fs::remove_dir_all(&base);
    }
}
