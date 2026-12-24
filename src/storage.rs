#![forbid(unsafe_code)]

mod admission;
mod evidence;
mod query;
mod witness;

pub use admission::DispatchPermit;
pub use evidence::{
    normalize_acceptance_id_json, normalize_acceptance_id_str, operator_attestation_id,
};
pub(crate) use query::FastWorkCheck;
pub use query::{
    AdminWorkView, AgentWorkView, AttemptView, EvidenceView, ExistingWorkCheck, WorkListItem,
};
pub use witness::default_anchor_dir_path;

use crate::json_strict::fingerprint_u64;
use crate::os::{
    euid, fchmod_fd, fstat_identity, open_dir_nofollow, openat_create_new,
    openat_nofollow_rdonly_nonblock, random_uuid_v4,
};
use crate::policy_core::LifecycleCore;
use crate::route::RouteConfig;
use crate::traffic::{Breaker, RestrictionObservation, deserialize_breaker, serialize_breaker};
use crate::work::{AttemptState, WorkDisposition};
use rusqlite::{Connection, TransactionBehavior, params};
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
    AuthorityLockGuard, acquire_lock_file, anchor_prefix, open_verified_anchor_dir, read_witness,
    write_witness_atomic,
};

pub const EFFECTS_SCHEMA_VERSION: u32 = 1;
pub const WITNESS_SCHEMA_VERSION: u32 = 1;

const SCHEMA_SQL: &str = include_str!("storage/schema.sql");
const LIST_INDEXES_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_works_updated ON works(updated_at_unix DESC, work_id ASC);
CREATE INDEX IF NOT EXISTS idx_works_uid_updated ON works(caller_uid, updated_at_unix DESC, work_id ASC);
CREATE INDEX IF NOT EXISTS idx_works_route_updated ON works(route_name, updated_at_unix DESC, work_id ASC);
CREATE INDEX IF NOT EXISTS idx_works_uid_route_updated ON works(caller_uid, route_name, updated_at_unix DESC, work_id ASC);
";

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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessRecord {
    pub schema: u32,
    pub authority_uuid: String,
    pub dispatch_seq: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct AuthorityGateRow {
    pub target_origin: String,
    pub lifecycle: LifecycleState,
    pub credential_fp: String,
    pub binding_fp: Option<String>,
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
    pub dispatch_seq: u64,
    pub server_not_before_unix: i64,
    pub restriction_reason: Option<String>,
    pub breaker: Breaker,
    pub clock_discontinuity: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AttemptRecord {
    pub attempt_ref: String,
    pub work_id: String,
    pub work_key: String,
    pub route_name: String,
    pub intent_revision: u32,
    pub dispatch_seq: u64,
    pub state: String,
    pub route_snapshot_json: String,
    pub request_canonical_json: String,
    pub resolved_path: String,
    pub method: String,
    pub idempotency_key: Option<String>,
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
        disposition: WorkDisposition,
        attempt: AttemptRecord,
    },
    WorkBindingConflict(String),
    BlockedDisposition {
        disposition: WorkDisposition,
        latest_attempt: Option<AttemptRecord>,
    },
    TargetGated {
        status: String,
        detail: Option<String>,
        retry_after_secs: u64,
    },
}

pub struct AuthorityStore {
    pub(super) root_path: PathBuf,
    pub(super) root_dir: Arc<File>,
    pub(super) root_dev_ino: (u64, u64),
    pub(super) anchor_dir: File,
    pub(super) witness_filename: String,
    pub(super) conn: Connection,
    pub(super) dirty_writes: u64,
    pub(super) checkpoint_due: Arc<AtomicBool>,
    _lock_file: AuthorityLockGuard,
}

fn configure_sqlite(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -1000;",
    )
    .map_err(|e| format!("sqlite pragma setup failed: {e}"))
}

impl AuthorityStore {
    pub fn init(
        canonical_root: &Path,
        target_origin: &str,
        credential_fp: &str,
        anchor_base: Option<&Path>,
    ) -> Result<Self, String> {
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
        let lock_file = acquire_lock_file(&anchor_dir, &lock_name)?;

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

        let conn =
            Connection::open(&db_path).map_err(|e| format!("cannot open effects.sqlite3: {e}"))?;
        configure_sqlite(&conn)?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("schema init failed: {e}"))?;

        let authority_uuid = random_uuid_v4().map_err(|e| format!("entropy failed: {e}"))?;
        let breaker_json = serialize_breaker(&Breaker::new())?;
        let root_str = canonical_root.to_string_lossy().to_string();

        conn.execute(
            "INSERT INTO authority (
                id, schema_version, authority_uuid, root_path, target_origin, principal_id,
                credential_fp, binding_fp, lifecycle_state, pause_reason, dispatch_seq,
                server_not_before_unix, restriction_reason, breaker_json, clock_discontinuity
             ) VALUES (1, ?1, ?2, ?3, ?4, NULL, ?5, NULL, 'unbound', 'initial_init', 0, 0, NULL, ?6, NULL)",
            params![
                EFFECTS_SCHEMA_VERSION,
                authority_uuid,
                root_str,
                target_origin,
                credential_fp,
                breaker_json
            ],
        )
        .map_err(|e| format!("authority insert failed: {e}"))?;

        write_witness_atomic(
            &anchor_dir,
            &witness_filename,
            &WitnessRecord {
                schema: WITNESS_SCHEMA_VERSION,
                authority_uuid: authority_uuid.clone(),
                dispatch_seq: 0,
            },
        )?;

        Ok(Self {
            root_path: canonical_root.to_path_buf(),
            root_dir: Arc::new(root_dir),
            root_dev_ino,
            anchor_dir,
            _lock_file: lock_file,
            witness_filename,
            conn,
            dirty_writes: 0,
            checkpoint_due: Arc::new(AtomicBool::new(false)),
        })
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
        if !db_meta.is_file() || db_meta.uid() != euid() || (db_meta.mode() & 0o077) != 0 {
            return Err("effects.sqlite3 must be a regular controller-owned 0600 file".into());
        }
        drop(db_check);

        let anchor_path = match anchor_base {
            Some(p) => p.to_path_buf(),
            None => default_anchor_dir_path()?,
        };
        let anchor_dir = open_verified_anchor_dir(&anchor_path)?;
        let prefix = anchor_prefix(canonical_root);
        let lock_name = format!("{prefix}.lock");
        let witness_filename = format!("{prefix}.witness");
        let lock_file = acquire_lock_file(&anchor_dir, &lock_name)?;

        let conn =
            Connection::open(&db_path).map_err(|e| format!("cannot open effects.sqlite3: {e}"))?;
        configure_sqlite(&conn)?;

        let mut store = Self {
            root_path: canonical_root.to_path_buf(),
            root_dir: Arc::new(root_dir),
            root_dev_ino,
            anchor_dir,
            _lock_file: lock_file,
            witness_filename,
            conn,
            dirty_writes: 0,
            checkpoint_due: Arc::new(AtomicBool::new(false)),
        };

        let auth = store.load_authority()?;
        let witness = read_witness(&store.anchor_dir, &store.witness_filename)?
            .ok_or_else(|| {
                "missing external witness for existing authority; refusing automatic recreation — operator reconciliation required"
                    .to_owned()
            })?;

        if witness.authority_uuid != auth.authority_uuid {
            return Err(format!(
                "authority UUID mismatch: db={} witness={}",
                auth.authority_uuid, witness.authority_uuid
            ));
        }

        if witness.dispatch_seq > auth.dispatch_seq {
            return Err(format!(
                "witness dispatch_seq ({}) is ahead of database dispatch_seq ({}); stale database restore detected",
                witness.dispatch_seq, auth.dispatch_seq
            ));
        }

        if auth.dispatch_seq > witness.dispatch_seq {
            if auth.dispatch_seq == witness.dispatch_seq + 1
                && store.has_admitted_attempt_at_seq(auth.dispatch_seq)?
            {
                write_witness_atomic(
                    &store.anchor_dir,
                    &store.witness_filename,
                    &WitnessRecord {
                        schema: WITNESS_SCHEMA_VERSION,
                        authority_uuid: auth.authority_uuid,
                        dispatch_seq: auth.dispatch_seq,
                    },
                )?;
            } else {
                return Err(format!(
                    "witness dispatch_seq ({}) lags database dispatch_seq ({}) without matching crash-window orphan; operator investigation required",
                    witness.dispatch_seq, auth.dispatch_seq
                ));
            }
        } else if store.has_any_admitted_attempt()? {
            store
                .anchor_dir
                .sync_all()
                .map_err(|e| format!("anchor dir sync before orphan recovery failed: {e}"))?;
        }

        let orphans = store.recover_orphans()?;
        store
            .conn
            .execute_batch(LIST_INDEXES_SQL)
            .map_err(|e| format!("failed to install list indexes: {e}"))?;

        Ok((store, orphans))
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
                "SELECT schema_version, target_origin, lifecycle_state, credential_fp, binding_fp
                 FROM authority WHERE id = 1",
            )
            .map_err(|e| format!("failed to prepare authority gate query: {e}"))?;
        let (schema, target_origin, lifecycle_str, credential_fp, binding_fp): (
            u32,
            String,
            String,
            String,
            Option<String>,
        ) = stmt
            .query_row([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .map_err(|e| format!("failed to load authority gate row: {e}"))?;
        if schema != EFFECTS_SCHEMA_VERSION {
            return Err(format!(
                "unsupported effects.sqlite3 schema {schema} (expected {EFFECTS_SCHEMA_VERSION})"
            ));
        }
        let lifecycle = LifecycleState::parse(&lifecycle_str)?;
        Ok(AuthorityGateRow {
            target_origin,
            lifecycle,
            credential_fp,
            binding_fp,
        })
    }

    pub fn load_authority(&self) -> Result<AuthorityRow, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT schema_version, authority_uuid, root_path, target_origin, principal_id,
                        credential_fp, binding_fp, lifecycle_state, pause_reason, dispatch_seq,
                        server_not_before_unix, restriction_reason, breaker_json, clock_discontinuity
                 FROM authority WHERE id = 1",
            )
            .map_err(|e| format!("failed to prepare authority query: {e}"))?;
        stmt.query_row([], |row| {
            let schema: u32 = row.get(0)?;
            let authority_uuid: String = row.get(1)?;
            let root_path: String = row.get(2)?;
            let target_origin: String = row.get(3)?;
            let principal_id: Option<String> = row.get(4)?;
            let credential_fp: String = row.get(5)?;
            let binding_fp: Option<String> = row.get(6)?;
            let lifecycle_str: String = row.get(7)?;
            let pause_reason: Option<String> = row.get(8)?;
            let dispatch_seq: i64 = row.get(9)?;
            let server_not_before_unix: i64 = row.get(10)?;
            let restriction_reason: Option<String> = row.get(11)?;
            let breaker_json: String = row.get(12)?;
            let clock_discontinuity: Option<String> = row.get(13)?;
            Ok((
                schema,
                authority_uuid,
                root_path,
                target_origin,
                principal_id,
                credential_fp,
                binding_fp,
                lifecycle_str,
                pause_reason,
                dispatch_seq,
                server_not_before_unix,
                restriction_reason,
                breaker_json,
                clock_discontinuity,
            ))
        })
        .map_err(|e| format!("failed to load authority row: {e}"))
        .and_then(|t| {
            if t.0 != EFFECTS_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported effects.sqlite3 schema {} (expected {EFFECTS_SCHEMA_VERSION})",
                    t.0
                ));
            }
            let lifecycle = LifecycleState::parse(&t.7)?;
            let breaker = deserialize_breaker(&t.12)?;
            let dispatch_seq = u64::try_from(t.9)
                .map_err(|_| format!("invalid negative dispatch_seq in authority: {}", t.9))?;
            Ok(AuthorityRow {
                authority_uuid: t.1,
                root_path: t.2,
                target_origin: t.3,
                principal_id: t.4,
                credential_fp: t.5,
                binding_fp: t.6,
                lifecycle,
                pause_reason: t.8,
                dispatch_seq,
                server_not_before_unix: t.10,
                restriction_reason: t.11,
                breaker,
                clock_discontinuity: t.13,
            })
        })
    }

    pub fn update_binding(
        &mut self,
        principal_id: &str,
        credential_fp: &str,
        binding_fp: &str,
        transition_to_paused_if_unbound: bool,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("binding txn: {e}"))?;
        let cur: String = tx
            .query_row(
                "SELECT lifecycle_state FROM authority WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("load lifecycle: {e}"))?;
        let next_lifecycle = if cur == "unbound" && transition_to_paused_if_unbound {
            "paused"
        } else {
            cur.as_str()
        };
        tx.execute(
            "UPDATE authority
             SET principal_id = ?1, credential_fp = ?2, binding_fp = ?3, lifecycle_state = ?4
             WHERE id = 1",
            params![principal_id, credential_fp, binding_fp, next_lifecycle],
        )
        .map_err(|e| format!("binding update: {e}"))?;
        tx.commit().map_err(|e| format!("binding commit: {e}"))?;
        self.note_write_committed();
        Ok(())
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
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("rotation activation txn: {e}"))?;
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
            return Ok(false);
        }
        tx.commit()
            .map_err(|e| format!("rotation activation commit: {e}"))?;
        self.note_write_committed();
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_guarded_binding(
        &mut self,
        authority_uuid: &str,
        target_origin: &str,
        prior_lifecycle: LifecycleState,
        prior_principal_id: Option<&str>,
        prior_binding_fp: Option<&str>,
        prior_credential_fp: &str,
        new_principal_id: &str,
        new_credential_fp: &str,
        new_binding_fp: &str,
        next_lifecycle: LifecycleState,
        clear_pause_reason: bool,
        reset_breaker: Option<&Breaker>,
    ) -> Result<bool, String> {
        let breaker_json = match reset_breaker {
            Some(b) => Some(serialize_breaker(b)?),
            None => None,
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("guarded binding txn: {e}"))?;
        let affected = tx
            .execute(
                "UPDATE authority
                 SET principal_id = ?1,
                     credential_fp = ?2,
                     binding_fp = ?3,
                     lifecycle_state = ?4,
                     pause_reason = CASE WHEN ?5 = 1 THEN NULL ELSE pause_reason END,
                     breaker_json = COALESCE(?6, breaker_json)
                 WHERE id = 1
                   AND authority_uuid = ?7
                   AND target_origin = ?8
                   AND lifecycle_state = ?9
                   AND principal_id IS ?10
                   AND binding_fp IS ?11
                   AND credential_fp = ?12",
                params![
                    new_principal_id,
                    new_credential_fp,
                    new_binding_fp,
                    next_lifecycle.as_str(),
                    i64::from(clear_pause_reason),
                    breaker_json,
                    authority_uuid,
                    target_origin,
                    prior_lifecycle.as_str(),
                    prior_principal_id,
                    prior_binding_fp,
                    prior_credential_fp,
                ],
            )
            .map_err(|e| format!("guarded binding update: {e}"))?;
        if affected != 1 {
            return Ok(false);
        }
        tx.commit()
            .map_err(|e| format!("guarded binding commit: {e}"))?;
        self.note_write_committed();
        Ok(true)
    }

    pub fn set_lifecycle(
        &mut self,
        state: LifecycleState,
        pause_reason: Option<&str>,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("lifecycle txn: {e}"))?;
        tx.execute(
            "UPDATE authority SET lifecycle_state = ?1, pause_reason = ?2 WHERE id = 1",
            params![state.as_str(), pause_reason],
        )
        .map_err(|e| format!("lifecycle update: {e}"))?;
        tx.commit().map_err(|e| format!("lifecycle commit: {e}"))?;
        self.note_write_committed();
        Ok(())
    }

    pub fn persist_traffic_state(
        &mut self,
        breaker: &Breaker,
        restriction: Option<&RestrictionObservation>,
        clock_discontinuity: Option<&str>,
    ) -> Result<(), String> {
        let breaker_json = serialize_breaker(breaker)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("traffic persist txn: {e}"))?;
        if let Some(r) = restriction {
            tx.execute(
                "UPDATE authority
                 SET breaker_json = ?1,
                     server_not_before_unix = MAX(server_not_before_unix, ?2),
                     restriction_reason = CASE WHEN ?2 >= server_not_before_unix THEN ?3 ELSE restriction_reason END,
                     clock_discontinuity = COALESCE(?4, clock_discontinuity)
                 WHERE id = 1",
                params![breaker_json, r.not_before_unix, r.reason, clock_discontinuity],
            )
            .map_err(|e| format!("traffic restriction persist failed: {e}"))?;
        } else {
            tx.execute(
                "UPDATE authority
                 SET breaker_json = ?1,
                     clock_discontinuity = COALESCE(?2, clock_discontinuity)
                 WHERE id = 1",
                params![breaker_json, clock_discontinuity],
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
    fn witness_regression_and_orphan_recovery_work_end_to_end() {
        let (root, anchor) = test_dirs();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let route = &cfg.routes["create_issue"];
        let prep = route
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg.target.headers,
                br#"{"title":"hi"}"#,
            )
            .unwrap();

        let mut st =
            AuthorityStore::init(&root, &cfg.target.origin, "none", Some(&anchor)).unwrap();
        st.update_binding("1", "none", "bfp", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let dec = st
            .admit_ordinary_mutation(
                "k-1",
                501,
                "bfp",
                &prep,
                route,
                &cfg.target.limits,
                None,
                false,
                &std::collections::HashSet::new(),
            )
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
        assert!(
            touched > 100,
            "orphan recovery must touch parent work updated_at_unix"
        );
        drop(st2);

        let prefix = anchor_prefix(&root);
        let wpath = anchor.join(format!("{prefix}.witness"));
        let mut w: WitnessRecord = serde_json::from_slice(&std::fs::read(&wpath).unwrap()).unwrap();
        w.dispatch_seq += 5;
        std::fs::write(&wpath, serde_json::to_vec(&w).unwrap()).unwrap();
        assert!(AuthorityStore::open_existing(&root, Some(&anchor)).is_err());

        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn sqlite_check_constraints_and_fail_closed_decoding_reject_corrupt_states() {
        let (root, anchor) = test_dirs();
        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let route = &cfg.routes["create_issue"];
        let prep = route
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg.target.headers,
                br#"{"title":"hi"}"#,
            )
            .unwrap();

        let mut st =
            AuthorityStore::init(&root, &cfg.target.origin, "none", Some(&anchor)).unwrap();
        st.update_binding("1", "none", "bfp", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let dec = st
            .admit_ordinary_mutation(
                "k-chk",
                501,
                "bfp",
                &prep,
                route,
                &cfg.target.limits,
                None,
                false,
                &std::collections::HashSet::new(),
            )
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
                .is_err(),
            "SQLite CHECK constraint must reject invalid attempt state"
        );
        assert!(
            st.conn
                .execute("UPDATE authority SET dispatch_seq = -1 WHERE id = 1", [])
                .is_err(),
            "SQLite CHECK constraint must reject negative dispatch_seq"
        );

        st.conn
            .execute(
                "UPDATE attempts SET state = 'accepted', acceptance_id = NULL WHERE attempt_ref = ?1",
                params![att_ref],
            )
            .unwrap();
        assert!(
            st.load_attempt_by_ref(&att_ref).is_err(),
            "accepted row missing acceptance_id must fail closed"
        );
        st.conn
            .execute(
                "UPDATE attempts SET acceptance_id = '101', receipt_json = '{not-json' WHERE attempt_ref = ?1",
                params![att_ref],
            )
            .unwrap();
        assert!(
            st.load_attempt_by_ref(&att_ref).is_err(),
            "corrupt receipt_json must fail closed"
        );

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
        let mut st =
            AuthorityStore::init(&root, "https://api.example.com", "none", Some(&anchor)).unwrap();
        st.update_binding("p1", "none", "bfp-1", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let route_snap = serde_json::to_string(&cfg.routes["create_issue"]).unwrap();
        let limits = TargetLimits::default();
        let now = crate::os::now_unix_secs();

        {
            let tx = st.conn.transaction().unwrap();
            for i in 0..600i64 {
                let wid = format!("wrk-{i:04}");
                let wkey = format!("wk-{i:04}");
                let route = if i % 3 == 0 { "route_a" } else { "route_b" };
                let uid = if i % 4 == 0 { 1001 } else { 2002 };
                let ts = now - (i / 5);
                let (cur_rev, revs_used) = if i % 10 == 0 { (1, 2) } else { (0, 1) };
                tx.execute(
                    "INSERT INTO works (work_id, work_key, route_name, binding_fp, intent_digest, current_revision, revisions_used, caller_uid, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, ?3, 'bfp-1', 'dig', ?4, ?5, ?6, ?7, ?7)",
                    params![wid, wkey, route, cur_rev, revs_used, uid, ts],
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
                    "INSERT INTO attempts (attempt_ref, work_id, intent_revision, dispatch_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, acceptance_id, nonexec_id, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, '{}', '/x', 'POST', ?7, ?8, ?9, ?9)",
                    params![
                        format!("att-{i:04}"),
                        wid,
                        cur_rev,
                        i + 1,
                        state,
                        route_snap,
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
            assert!(
                joined.contains("MATERIALIZE page"),
                "missing MATERIALIZE page for ({is_admin},{has_route}): {joined}"
            );
            assert!(
                joined.contains(expected_idx),
                "expected {expected_idx} for ({is_admin},{has_route}): {joined}"
            );
            assert!(
                joined.contains("idx_attempts_work_id"),
                "expected idx_attempts_work_id for ({is_admin},{has_route}): {joined}"
            );
        }

        let mut failed = std::collections::HashSet::new();
        failed.insert("att-0003".to_owned());

        let page_uid = st
            .list_works_for_caller(
                1001,
                false,
                None,
                Some(now - 50),
                25,
                false,
                &limits,
                &failed,
            )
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
            .list_works_for_caller(
                9999,
                true,
                Some("route_a"),
                Some(now - 2),
                20,
                false,
                &limits,
                &failed,
            )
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
            .list_works_for_caller(0, true, None, None, 10, false, &limits, &failed)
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
            assert!(
                joined.contains("idx_attempts_state"),
                "expected idx_attempts_state in unresolved plan ({is_admin},{has_route}): {joined}"
            );
            assert!(
                joined.contains("MATERIALIZE page"),
                "expected MATERIALIZE page in unresolved plan ({is_admin},{has_route}): {joined}"
            );
        }

        let unres_uid = st
            .list_works_for_caller(
                1001,
                false,
                Some("route_a"),
                None,
                50,
                true,
                &limits,
                &failed,
            )
            .unwrap();
        assert!(!unres_uid.is_empty());
        for item in &unres_uid {
            let canonical = st
                .inspect_work_admin(&item.work_key, &limits, &failed)
                .unwrap()
                .unwrap();
            assert_eq!(canonical.caller_uid, 1001);
            assert_eq!(canonical.route, "route_a");
            assert!(
                matches!(item.disposition.as_str(), "unknown" | "disputed"),
                "unexpected unresolved item: {item:?}"
            );
            assert_eq!(item.disposition, canonical.disposition);
            assert_eq!(item.next, canonical.next);
        }

        st.conn
            .execute_batch(
                "DROP INDEX idx_works_updated;
                 DROP INDEX idx_works_uid_updated;
                 DROP INDEX idx_works_route_updated;
                 DROP INDEX idx_works_uid_route_updated;",
            )
            .unwrap();
        drop(st);
        let (reopened, _) = AuthorityStore::open_existing(&root, Some(&anchor)).unwrap();
        let idx_count: i64 = reopened
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_works_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_count, 4);

        drop(reopened);
        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn list_unresolved_finds_buried_sparse_works_deduplicates_and_excludes_non_unresolved() {
        let (root, anchor) = test_dirs();
        let mut st =
            AuthorityStore::init(&root, "https://api.example.com", "none", Some(&anchor)).unwrap();
        st.update_binding("p1", "none", "bfp-1", true).unwrap();
        st.set_lifecycle(LifecycleState::Running, None).unwrap();

        let cfg = TargetConfig::parse_str(include_str!("../examples/github.toml")).unwrap();
        let route_snap = serde_json::to_string(&cfg.routes["create_issue"]).unwrap();
        let limits = TargetLimits::default();
        let now = crate::os::now_unix_secs();

        {
            let tx = st.conn.transaction().unwrap();
            let mut seq = 1i64;
            for i in 0..350i64 {
                let wid = format!("ok-w-{i:04}");
                let wkey = format!("ok-k-{i:04}");
                let uid = if i % 2 == 0 { 1001 } else { 2002 };
                let ts = now - i;
                tx.execute(
                    "INSERT INTO works (work_id, work_key, route_name, binding_fp, intent_digest, current_revision, revisions_used, caller_uid, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, 'shared_route', 'bfp-1', 'dig', 0, 1, ?3, ?4, ?4)",
                    params![wid, wkey, uid, ts],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO attempts (attempt_ref, work_id, intent_revision, dispatch_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, acceptance_id, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, 0, ?3, 'accepted', ?4, '{}', '/x', 'POST', 'acc', ?5, ?5)",
                    params![format!("ok-a-{i:04}"), wid, seq, route_snap, ts],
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
                    "INSERT INTO works (work_id, work_key, route_name, binding_fp, intent_digest, current_revision, revisions_used, caller_uid, created_at_unix, updated_at_unix)
                     VALUES (?1, ?2, 'shared_route', 'bfp-1', 'dig', 0, 1, ?3, ?4, ?4)",
                    params![wid, wkey, uid, special_ts],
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
                        "INSERT INTO attempts (attempt_ref, work_id, intent_revision, dispatch_seq, state, route_snapshot_json, request_canonical_json, resolved_path, method, nonexec_id, created_at_unix, updated_at_unix)
                         VALUES (?1, ?2, 0, ?3, ?4, ?5, '{}', '/x', 'POST', ?6, ?7, ?7)",
                        params![
                            format!("{wid}-a-{n}"),
                            wid,
                            seq,
                            st_i,
                            route_snap,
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
            .list_works_for_caller(
                0,
                true,
                Some("shared_route"),
                None,
                50,
                false,
                &limits,
                &failed,
            )
            .unwrap();
        assert_eq!(ordinary_top50.len(), 50);
        assert!(
            ordinary_top50
                .iter()
                .all(|w| w.work_key.starts_with("ok-k-"))
        );

        let admin_unres = st
            .list_works_for_caller(
                0,
                true,
                Some("shared_route"),
                None,
                50,
                true,
                &limits,
                &failed,
            )
            .unwrap();
        let admin_keys: Vec<&str> = admin_unres.iter().map(|w| w.work_key.as_str()).collect();
        assert_eq!(
            admin_keys,
            vec!["k-buried-u1", "k-buried-u2", "k-failed-ev", "k-multi"]
        );
        for item in &admin_unres {
            let canonical = st
                .inspect_work_admin(&item.work_key, &limits, &failed)
                .unwrap()
                .unwrap();
            assert_eq!(item.disposition, canonical.disposition);
            assert_eq!(item.next, canonical.next);
        }
        assert_eq!(
            admin_unres
                .iter()
                .find(|w| w.work_key == "k-multi")
                .unwrap()
                .disposition,
            "disputed"
        );
        assert_eq!(
            admin_unres
                .iter()
                .find(|w| w.work_key == "k-failed-ev")
                .unwrap()
                .disposition,
            "unknown"
        );

        let uid1001_unres = st
            .list_works_for_caller(
                1001,
                false,
                Some("shared_route"),
                None,
                50,
                true,
                &limits,
                &failed,
            )
            .unwrap();
        let uid1001_keys: Vec<&str> = uid1001_unres.iter().map(|w| w.work_key.as_str()).collect();
        assert_eq!(uid1001_keys, vec!["k-buried-u1", "k-failed-ev", "k-multi"]);

        let uid2002_unres = st
            .list_works_for_caller(
                2002,
                false,
                Some("shared_route"),
                None,
                50,
                true,
                &limits,
                &failed,
            )
            .unwrap();
        let uid2002_keys: Vec<&str> = uid2002_unres.iter().map(|w| w.work_key.as_str()).collect();
        assert_eq!(uid2002_keys, vec!["k-buried-u2"]);

        let limited_unres = st
            .list_works_for_caller(
                0,
                true,
                Some("shared_route"),
                None,
                2,
                true,
                &limits,
                &failed,
            )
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
        let store =
            AuthorityStore::init(&root2, "https://api.example.com", "unbound", Some(&anchor))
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
}
