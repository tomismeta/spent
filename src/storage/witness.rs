#![forbid(unsafe_code)]

use crate::json_strict::{
    Sha256Hasher, canonical_json, decode_strict_object, sha256_hex, sha256_hex_parts,
};
use crate::os::{
    account_home_for_uid, db_has_moved, euid, mkdirat_mode, now_unix_secs, open_dir_nofollow,
    openat_create_new, openat_nofollow_rdonly_nonblock, openat_rdwr_nofollow, rename_in_dir,
    stat_path_identity, try_lock_exclusive, unlink_in_dir, unlock_file,
};
use crate::storage::approval::ApprovalHealthStats;
use crate::storage::{
    AllowanceRow, AuthorityRow, AuthorityStore, load_authority_conn,
    recompute_and_update_work_projection_tx,
};
use crate::work::{AttemptState, apply_orphan_scan};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const WITNESS_HEADER: &[u8] = b"SPENT-WITNESS-3\n";
const MAX_WITNESS_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessCheckpoint {
    pub authority_uuid: String,
    pub continuity_seq: u64,
    pub admission_seq: u64,
    pub authority_digest: String,
    pub allowance_digest: String,
    pub approvals_digest: String,
}

pub fn witness_digest(cp: &WitnessCheckpoint) -> Result<String, String> {
    let val = serde_json::to_value(cp).map_err(|e| format!("witness serialize: {e}"))?;
    let canon = canonical_json(&val);
    Ok(sha256_hex_parts(&[b"spent.witness.v2\0", canon.as_bytes()]))
}

pub(crate) fn seal_genesis_digest(authority_uuid: &str) -> String {
    sha256_hex_parts(&[b"spent.seal.genesis.v1\0", authority_uuid.as_bytes()])
}

pub(crate) struct TombstoneSealInput<'a> {
    pub seal_seq: u64,
    pub work_key: &'a str,
    pub route: &'a str,
    pub caller_uid: u32,
    pub approval_ref: &'a str,
    pub params_digest: &'a str,
    pub policy_digest: &'a str,
    pub state: &'a str,
    pub decided_at_unix: i64,
    pub operator_uid: Option<u32>,
    pub reason: Option<&'a str>,
}

pub(crate) fn tombstone_seal_step_digest(
    prev_commitment: &str,
    entry: &TombstoneSealInput<'_>,
) -> String {
    let canon = canonical_json(&json!({
        "kind": "tombstone",
        "seal_seq": entry.seal_seq,
        "work_key": entry.work_key,
        "route": entry.route,
        "caller_uid": entry.caller_uid,
        "approval_ref": entry.approval_ref,
        "params_digest": entry.params_digest,
        "policy_digest": entry.policy_digest,
        "state": entry.state,
        "decided_at_unix": entry.decided_at_unix,
        "operator_uid": entry.operator_uid,
        "reason": entry.reason,
    }));
    sha256_hex_parts(&[
        b"spent.seal.step.v1\0",
        prev_commitment.as_bytes(),
        b"\0",
        canon.as_bytes(),
    ])
}

pub(crate) struct CloseoutSealInput<'a> {
    pub seal_seq: u64,
    pub work_id: &'a str,
    pub work_key: &'a str,
    pub closed_at_unix: i64,
    pub closed_by_uid: u32,
    pub close_reason: &'a str,
    pub close_attempt_ref: &'a str,
}

pub(crate) fn closeout_seal_step_digest(
    prev_commitment: &str,
    entry: &CloseoutSealInput<'_>,
) -> String {
    let canon = canonical_json(&json!({
        "kind": "work_closeout",
        "seal_seq": entry.seal_seq,
        "work_id": entry.work_id,
        "work_key": entry.work_key,
        "closed_at_unix": entry.closed_at_unix,
        "closed_by_uid": entry.closed_by_uid,
        "close_reason": entry.close_reason,
        "close_attempt_ref": entry.close_attempt_ref,
    }));
    sha256_hex_parts(&[
        b"spent.seal.step.v1\0",
        prev_commitment.as_bytes(),
        b"\0",
        canon.as_bytes(),
    ])
}

pub(super) fn verify_seal_chain_streaming_conn(
    conn: &Connection,
    auth: &AuthorityRow,
) -> Result<(), String> {
    let mut tomb_stmt = conn
        .prepare(
            "SELECT seal_seq, work_key, route, caller_uid, approval_ref, params_digest,
                    policy_digest, state, decided_at_unix, operator_uid, reason
             FROM work_tombstones ORDER BY seal_seq ASC",
        )
        .map_err(|e| format!("seal replay prepare tombstones: {e}"))?;
    let mut close_stmt = conn
        .prepare(
            "SELECT close_seal_seq, work_id, work_key, closed_at_unix, closed_by_uid,
                    close_reason, close_attempt_ref
             FROM works WHERE close_seal_seq IS NOT NULL ORDER BY close_seal_seq ASC",
        )
        .map_err(|e| format!("seal replay prepare closeouts: {e}"))?;

    let mut tomb_rows = tomb_stmt
        .query([])
        .map_err(|e| format!("seal replay query tombstones: {e}"))?;
    let mut close_rows = close_stmt
        .query([])
        .map_err(|e| format!("seal replay query closeouts: {e}"))?;

    struct TombItem {
        seal_seq: u64,
        work_key: String,
        route: String,
        caller_uid: u32,
        approval_ref: String,
        params_digest: String,
        policy_digest: String,
        state: String,
        decided_at_unix: i64,
        operator_uid: Option<u32>,
        reason: Option<String>,
    }

    struct CloseItem {
        seal_seq: u64,
        work_id: String,
        work_key: String,
        closed_at_unix: i64,
        closed_by_uid: u32,
        close_reason: String,
        close_attempt_ref: String,
    }

    let next_tomb = |rows: &mut rusqlite::Rows<'_>| -> Result<Option<TombItem>, String> {
        let Some(r) = rows
            .next()
            .map_err(|e| format!("seal replay tomb next: {e}"))?
        else {
            return Ok(None);
        };
        let raw_seq: i64 = r.get(0).map_err(|e| format!("seal replay tomb seq: {e}"))?;
        let seal_seq = u64::try_from(raw_seq)
            .ok()
            .filter(|&s| s > 0)
            .ok_or_else(|| format!("invalid tombstone seal_seq: {raw_seq}"))?;
        Ok(Some(TombItem {
            seal_seq,
            work_key: r.get(1).map_err(|e| format!("tomb col 1: {e}"))?,
            route: r.get(2).map_err(|e| format!("tomb col 2: {e}"))?,
            caller_uid: r.get(3).map_err(|e| format!("tomb col 3: {e}"))?,
            approval_ref: r.get(4).map_err(|e| format!("tomb col 4: {e}"))?,
            params_digest: r.get(5).map_err(|e| format!("tomb col 5: {e}"))?,
            policy_digest: r.get(6).map_err(|e| format!("tomb col 6: {e}"))?,
            state: r.get(7).map_err(|e| format!("tomb col 7: {e}"))?,
            decided_at_unix: r.get(8).map_err(|e| format!("tomb col 8: {e}"))?,
            operator_uid: r.get(9).map_err(|e| format!("tomb col 9: {e}"))?,
            reason: r.get(10).map_err(|e| format!("tomb col 10: {e}"))?,
        }))
    };

    let next_close = |rows: &mut rusqlite::Rows<'_>| -> Result<Option<CloseItem>, String> {
        let Some(r) = rows
            .next()
            .map_err(|e| format!("seal replay close next: {e}"))?
        else {
            return Ok(None);
        };
        let raw_seq: i64 = r
            .get(0)
            .map_err(|e| format!("seal replay close seq: {e}"))?;
        let seal_seq = u64::try_from(raw_seq)
            .ok()
            .filter(|&s| s > 0)
            .ok_or_else(|| format!("invalid closeout seal_seq: {raw_seq}"))?;
        Ok(Some(CloseItem {
            seal_seq,
            work_id: r.get(1).map_err(|e| format!("close col 1: {e}"))?,
            work_key: r.get(2).map_err(|e| format!("close col 2: {e}"))?,
            closed_at_unix: r.get(3).map_err(|e| format!("close col 3: {e}"))?,
            closed_by_uid: r.get(4).map_err(|e| format!("close col 4: {e}"))?,
            close_reason: r.get(5).map_err(|e| format!("close col 5: {e}"))?,
            close_attempt_ref: r.get(6).map_err(|e| format!("close col 6: {e}"))?,
        }))
    };

    let mut cur_tomb = next_tomb(&mut tomb_rows)?;
    let mut cur_close = next_close(&mut close_rows)?;
    let mut commitment = seal_genesis_digest(&auth.authority_uuid);
    let mut expected_seq = 1u64;

    loop {
        match (&cur_tomb, &cur_close) {
            (None, None) => break,
            (Some(t), Some(c)) if t.seal_seq == c.seal_seq => {
                return Err(format!(
                    "seal chain duplicate seal_seq {} across tombstones and work closeouts",
                    t.seal_seq
                ));
            }
            (Some(t), Some(c)) if t.seal_seq < c.seal_seq => {
                if t.seal_seq != expected_seq {
                    return Err(format!(
                        "seal chain gap or reorder: expected {expected_seq}, found tombstone seal_seq {}",
                        t.seal_seq
                    ));
                }
                commitment = tombstone_seal_step_digest(
                    &commitment,
                    &TombstoneSealInput {
                        seal_seq: t.seal_seq,
                        work_key: &t.work_key,
                        route: &t.route,
                        caller_uid: t.caller_uid,
                        approval_ref: &t.approval_ref,
                        params_digest: &t.params_digest,
                        policy_digest: &t.policy_digest,
                        state: &t.state,
                        decided_at_unix: t.decided_at_unix,
                        operator_uid: t.operator_uid,
                        reason: t.reason.as_deref(),
                    },
                );
                expected_seq = expected_seq
                    .checked_add(1)
                    .ok_or_else(|| "seal_seq replay overflow".to_owned())?;
                cur_tomb = next_tomb(&mut tomb_rows)?;
            }
            (Some(_), Some(c)) | (None, Some(c)) => {
                if c.seal_seq != expected_seq {
                    return Err(format!(
                        "seal chain gap or reorder: expected {expected_seq}, found closeout seal_seq {}",
                        c.seal_seq
                    ));
                }
                commitment = closeout_seal_step_digest(
                    &commitment,
                    &CloseoutSealInput {
                        seal_seq: c.seal_seq,
                        work_id: &c.work_id,
                        work_key: &c.work_key,
                        closed_at_unix: c.closed_at_unix,
                        closed_by_uid: c.closed_by_uid,
                        close_reason: &c.close_reason,
                        close_attempt_ref: &c.close_attempt_ref,
                    },
                );
                expected_seq = expected_seq
                    .checked_add(1)
                    .ok_or_else(|| "seal_seq replay overflow".to_owned())?;
                cur_close = next_close(&mut close_rows)?;
            }
            (Some(t), None) => {
                if t.seal_seq != expected_seq {
                    return Err(format!(
                        "seal chain gap or reorder: expected {expected_seq}, found tombstone seal_seq {}",
                        t.seal_seq
                    ));
                }
                commitment = tombstone_seal_step_digest(
                    &commitment,
                    &TombstoneSealInput {
                        seal_seq: t.seal_seq,
                        work_key: &t.work_key,
                        route: &t.route,
                        caller_uid: t.caller_uid,
                        approval_ref: &t.approval_ref,
                        params_digest: &t.params_digest,
                        policy_digest: &t.policy_digest,
                        state: &t.state,
                        decided_at_unix: t.decided_at_unix,
                        operator_uid: t.operator_uid,
                        reason: t.reason.as_deref(),
                    },
                );
                expected_seq = expected_seq
                    .checked_add(1)
                    .ok_or_else(|| "seal_seq replay overflow".to_owned())?;
                cur_tomb = next_tomb(&mut tomb_rows)?;
            }
        }
    }

    let replayed_count = expected_seq - 1;
    if replayed_count != auth.seal_seq {
        return Err(format!(
            "seal chain count mismatch: replayed {replayed_count}, authority.seal_seq={}",
            auth.seal_seq
        ));
    }
    if commitment != auth.seal_commitment {
        return Err("seal chain commitment mismatch against authority.seal_commitment".into());
    }
    Ok(())
}

pub fn default_anchor_dir_path() -> Result<PathBuf, String> {
    let home = account_home_for_uid(euid())
        .map_err(|e| format!("cannot resolve controller passwd home: {e}"))?;
    Ok(home.join(".spent-targets"))
}

pub(super) fn open_verified_anchor_dir(anchor_path: &Path) -> Result<File, String> {
    if !anchor_path.exists() {
        let parent = anchor_path
            .parent()
            .ok_or_else(|| "anchor directory missing parent".to_owned())?;
        let name = anchor_path
            .file_name()
            .ok_or_else(|| "anchor directory missing name".to_owned())?;
        let parent_fd = open_dir_nofollow(parent)
            .map_err(|e| format!("cannot open anchor parent {}: {e}", parent.display()))?;
        match mkdirat_mode(&parent_fd, name, 0o700) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot create anchor dir: {e}")),
        }
    }
    let dir = open_dir_nofollow(anchor_path)
        .map_err(|e| format!("cannot open anchor dir {}: {e}", anchor_path.display()))?;
    let meta = dir
        .metadata()
        .map_err(|e| format!("cannot stat anchor dir: {e}"))?;
    if !meta.is_dir() || meta.uid() != euid() || (meta.mode() & 0o077) != 0 {
        return Err(format!(
            "anchor directory {} must be controller-owned mode 0700",
            anchor_path.display()
        ));
    }
    Ok(dir)
}

pub(super) fn anchor_prefix(canonical_root: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let hex = sha256_hex(canonical_root.as_os_str().as_bytes());
    hex[..32].to_owned()
}

pub(super) struct AuthorityLockGuard(File);

impl Drop for AuthorityLockGuard {
    fn drop(&mut self) {
        let _ = unlock_file(&self.0);
    }
}

pub(super) fn acquire_lock_file(
    anchor_dir: &File,
    lock_name: &str,
) -> Result<AuthorityLockGuard, String> {
    let lock_file = openat_rdwr_nofollow(anchor_dir, OsStr::new(lock_name), Some(0o600))
        .map_err(|e| format!("cannot open lock file {lock_name}: {e}"))?;
    let meta = lock_file
        .metadata()
        .map_err(|e| format!("cannot stat lock file {lock_name}: {e}"))?;
    if !meta.is_file() || meta.uid() != euid() || (meta.mode() & 0o077) != 0 || meta.nlink() != 1 {
        return Err(format!(
            "lock file {lock_name} must be regular, controller-owned, mode 0600, nlink=1"
        ));
    }
    if !try_lock_exclusive(&lock_file).map_err(|e| format!("flock failed: {e}"))? {
        return Err("another spent daemon already holds the exclusive authority lock".into());
    }
    Ok(AuthorityLockGuard(lock_file))
}

pub(super) fn read_witness(
    anchor_dir: &File,
    witness_name: &str,
) -> Result<Option<WitnessCheckpoint>, String> {
    let mut file = match openat_nofollow_rdonly_nonblock(anchor_dir, OsStr::new(witness_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open witness {witness_name}: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat witness {witness_name}: {e}"))?;
    if !meta.is_file() || meta.uid() != euid() || (meta.mode() & 0o7077) != 0 || meta.nlink() != 1 {
        return Err(format!(
            "witness file {witness_name} has invalid ownership, permissions, or hardlinks"
        ));
    }
    let mut raw = Vec::new();
    Read::by_ref(&mut file)
        .take((MAX_WITNESS_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read witness: {e}"))?;
    if raw.len() > MAX_WITNESS_BYTES {
        return Err(format!("witness file exceeds {MAX_WITNESS_BYTES} bytes"));
    }
    if !raw.starts_with(WITNESS_HEADER) {
        return Err("invalid or unsupported witness header".into());
    }
    let body = &raw[WITNESS_HEADER.len()..];
    let val = decode_strict_object(body, None).map_err(|e| format!("corrupt witness JSON: {e}"))?;
    let cp: WitnessCheckpoint =
        serde_json::from_value(val).map_err(|e| format!("corrupt witness JSON: {e}"))?;
    Ok(Some(cp))
}

pub(super) fn write_witness_atomic(
    anchor_dir: &File,
    witness_name: &str,
    tmp_name: &str,
    cp: &WitnessCheckpoint,
) -> Result<(), String> {
    let val = serde_json::to_value(cp).map_err(|e| format!("witness serialize: {e}"))?;
    let canon = canonical_json(&val);
    let mut payload = Vec::with_capacity(WITNESS_HEADER.len() + canon.len() + 1);
    payload.extend_from_slice(WITNESS_HEADER);
    payload.extend_from_slice(canon.as_bytes());
    payload.push(b'\n');

    let _ = unlink_in_dir(anchor_dir, OsStr::new(tmp_name));
    let mut tmp = openat_create_new(anchor_dir, OsStr::new(tmp_name), 0o600)
        .map_err(|e| format!("cannot create witness temp file: {e}"))?;
    if let Err(e) = tmp.write_all(&payload).and_then(|()| tmp.sync_all()) {
        let _ = unlink_in_dir(anchor_dir, OsStr::new(tmp_name));
        return Err(format!("cannot write/sync witness temp file: {e}"));
    }
    drop(tmp);
    if let Err(e) = rename_in_dir(anchor_dir, OsStr::new(tmp_name), OsStr::new(witness_name)) {
        let _ = unlink_in_dir(anchor_dir, OsStr::new(tmp_name));
        return Err(format!("cannot atomically replace witness: {e}"));
    }
    anchor_dir
        .sync_all()
        .map_err(|e| format!("cannot fsync anchor dir after witness replace: {e}"))?;
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct HealthContinuitySnapshot {
    pub auth: AuthorityRow,
    pub allowance: AllowanceRow,
    pub approval_stats: ApprovalHealthStats,
    pub committed_works: u64,
    pub committed_disjoint_tombstones: u64,
    pub committed_unresolved: u32,
    pub continuity_verified: bool,
    pub continuity_error: Option<String>,
}

pub(super) fn compute_checkpoint_conn(conn: &Connection) -> Result<WitnessCheckpoint, String> {
    Ok(compute_checkpoint_with_authority_conn(conn)?.0)
}

pub(super) fn compute_checkpoint_with_authority_conn(
    conn: &Connection,
) -> Result<(WitnessCheckpoint, AuthorityRow), String> {
    let (cp, auth, _, _) = compute_checkpoint_with_health_conn(conn, |_| 0)?;
    Ok((cp, auth))
}

fn compute_checkpoint_with_health_conn(
    conn: &Connection,
    effective_now_for_auth: impl FnOnce(i64) -> i64,
) -> Result<
    (
        WitnessCheckpoint,
        AuthorityRow,
        AllowanceRow,
        ApprovalHealthStats,
    ),
    String,
> {
    let auth = load_authority_conn(conn)?;
    let effective_now = effective_now_for_auth(auth.clock_high_water_unix);
    let authority_canon = canonical_json(&json!({
        "authority_uuid": auth.authority_uuid,
        "root_path": auth.root_path,
        "target_origin": auth.target_origin,
        "principal_id": auth.principal_id,
        "credential_fp": auth.credential_fp,
        "binding_fp": auth.binding_fp,
        "lifecycle_state": auth.lifecycle.as_str(),
        "pause_reason": auth.pause_reason,
        "admission_seq": auth.admission_seq,
        "continuity_seq": auth.continuity_seq,
        "prev_witness_digest": auth.prev_witness_digest,
        "seal_seq": auth.seal_seq,
        "seal_commitment": auth.seal_commitment,
        "policy_digest": auth.policy_digest,
        "clock_high_water_unix": auth.clock_high_water_unix,
        "clock_discontinuity": auth.clock_discontinuity,
    }));
    let authority_digest = sha256_hex_parts(&[b"spent.authority.v2\0", authority_canon.as_bytes()]);

    let (sum_field, sum_unit_mode, sum_unit_field, sum_unit_value, sum_used): (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    ) = conn
        .query_row(
            "SELECT sum_field, sum_unit_mode, sum_unit_field, sum_unit_value, sum_used
             FROM allowance WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(|e| format!("failed to load allowance row: {e}"))?;
    let allowance_canon = canonical_json(&json!({
        "sum_field": sum_field,
        "sum_unit_mode": sum_unit_mode,
        "sum_unit_field": sum_unit_field,
        "sum_unit_value": sum_unit_value,
        "sum_used": sum_used,
    }));
    let allowance_digest = sha256_hex_parts(&[b"spent.allowance.v2\0", allowance_canon.as_bytes()]);
    let allowance = AllowanceRow {
        sum_field,
        sum_unit_mode,
        sum_unit_field,
        sum_unit_value,
        sum_used,
    };

    let mut stmt = conn
        .prepare(
            "SELECT a.approval_ref, a.work_key, a.route, a.caller_uid, a.params_digest, a.policy_digest,
                    a.frozen_request_digest, a.state, a.created_at_unix, a.expires_at_unix,
                    a.decided_at_unix, a.invalidation_reason, COALESCE(octet_length(a.frozen_request_json), 0),
                    EXISTS(SELECT 1 FROM works w WHERE w.work_key = a.work_key)
             FROM approvals a ORDER BY a.approval_ref ASC",
        )
        .map_err(|e| format!("failed to prepare approvals digest query: {e}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("failed to query approvals for digest: {e}"))?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"spent.approvals.v2\0");
    let mut pending_count = 0usize;
    let mut disjoint_pending_count = 0usize;
    let mut oldest_pending_created: Option<i64> = None;
    let mut retained_count = 0usize;
    let mut frozen_bytes_used = 0usize;
    let mut non_evictable_count = 0usize;
    let mut non_evictable_bytes = 0usize;
    while let Some(r) = rows
        .next()
        .map_err(|e| format!("failed to read approval row for digest: {e}"))?
    {
        let approval_ref = r
            .get::<_, String>(0)
            .map_err(|e| format!("approval digest col 0: {e}"))?;
        let work_key = r
            .get::<_, String>(1)
            .map_err(|e| format!("approval digest col 1: {e}"))?;
        let route = r
            .get::<_, String>(2)
            .map_err(|e| format!("approval digest col 2: {e}"))?;
        let caller_uid = r
            .get::<_, u32>(3)
            .map_err(|e| format!("approval digest col 3: {e}"))?;
        let params_digest = r
            .get::<_, String>(4)
            .map_err(|e| format!("approval digest col 4: {e}"))?;
        let policy_digest = r
            .get::<_, String>(5)
            .map_err(|e| format!("approval digest col 5: {e}"))?;
        let frozen_request_digest = r
            .get::<_, Option<String>>(6)
            .map_err(|e| format!("approval digest col 6: {e}"))?;
        let state = r
            .get::<_, String>(7)
            .map_err(|e| format!("approval digest col 7: {e}"))?;
        let created_at_unix = r
            .get::<_, i64>(8)
            .map_err(|e| format!("approval digest col 8: {e}"))?;
        let expires_at_unix = r
            .get::<_, i64>(9)
            .map_err(|e| format!("approval digest col 9: {e}"))?;
        let decided_at_unix = r
            .get::<_, Option<i64>>(10)
            .map_err(|e| format!("approval digest col 10: {e}"))?;
        let invalidation_reason = r
            .get::<_, Option<String>>(11)
            .map_err(|e| format!("approval digest col 11: {e}"))?;
        let frozen_bytes = usize::try_from(
            r.get::<_, i64>(12)
                .map_err(|e| format!("approval digest col 12: {e}"))?,
        )
        .unwrap_or(0);
        let has_work = r
            .get::<_, i64>(13)
            .map_err(|e| format!("approval digest col 13: {e}"))?
            != 0;

        retained_count = retained_count.saturating_add(1);
        frozen_bytes_used = frozen_bytes_used.saturating_add(frozen_bytes);
        if state == "pending" && expires_at_unix > effective_now {
            pending_count = pending_count.saturating_add(1);
            if !has_work {
                disjoint_pending_count = disjoint_pending_count.saturating_add(1);
            }
            oldest_pending_created =
                Some(oldest_pending_created.map_or(created_at_unix, |o| o.min(created_at_unix)));
            non_evictable_count = non_evictable_count.saturating_add(1);
            non_evictable_bytes = non_evictable_bytes.saturating_add(frozen_bytes);
        }

        let row_canon = canonical_json(&json!({
            "approval_ref": approval_ref,
            "work_key": work_key,
            "route": route,
            "caller_uid": caller_uid,
            "params_digest": params_digest,
            "policy_digest": policy_digest,
            "frozen_request_digest": frozen_request_digest,
            "state": state,
            "created_at_unix": created_at_unix,
            "expires_at_unix": expires_at_unix,
            "decided_at_unix": decided_at_unix,
            "invalidation_reason": invalidation_reason,
        }));
        hasher.update(row_canon.as_bytes());
        hasher.update(b"\n");
    }
    let approvals_digest = hasher.finish_hex();

    let cp = WitnessCheckpoint {
        authority_uuid: auth.authority_uuid.clone(),
        continuity_seq: auth.continuity_seq,
        admission_seq: auth.admission_seq,
        authority_digest,
        allowance_digest,
        approvals_digest,
    };
    let oldest_pending_age_secs = oldest_pending_created
        .map(|c| u64::try_from(effective_now.saturating_sub(c).max(0)).unwrap_or(0));
    let stats = ApprovalHealthStats {
        pending_count,
        disjoint_pending_count,
        oldest_pending_age_secs,
        retained_count,
        frozen_bytes_used,
        non_evictable_count,
        non_evictable_bytes,
    };
    Ok((cp, auth, allowance, stats))
}

impl AuthorityStore {
    pub(super) fn has_any_admitted_attempt(&self) -> Result<bool, String> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM attempts WHERE state = 'admitted'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("admitted count lookup failed: {e}"))?;
        Ok(count > 0)
    }

    pub(super) fn verify_file_identity(&self) -> Result<(), String> {
        let cur_path_id = stat_path_identity(&self.root_path)
            .map_err(|e| format!("root path disappeared or unstatable: {e}"))?;
        if cur_path_id != self.root_dev_ino {
            return Err("root directory was replaced during operation; failing closed".into());
        }
        if db_has_moved(&self.conn).map_err(|e| format!("sqlite continuity check failed: {e}"))? {
            return Err(
                "effects.sqlite3 moved or unlinked during operation; failing closed".into(),
            );
        }
        Ok(())
    }

    pub(crate) fn verify_continuity_for_health(
        &self,
        effective_now_for_auth: impl FnOnce(i64) -> i64,
    ) -> Result<HealthContinuitySnapshot, String> {
        let pre_err = match self.verify_file_identity() {
            Ok(()) => match read_witness(&self.anchor_dir, &self.witness_filename) {
                Ok(Some(w)) => Ok(w),
                Ok(None) => {
                    Err("external witness disappeared during operation; failing closed".to_owned())
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        let (db_cp, auth, allowance, approval_stats) =
            compute_checkpoint_with_health_conn(&self.conn, effective_now_for_auth).map_err(
                |load_err| match pre_err {
                    Err(ref cont_err) => format!("{cont_err}; authority load failed: {load_err}"),
                    Ok(_) => load_err,
                },
            )?;
        let (continuity_verified, continuity_error) = match pre_err {
            Ok(witness) if witness == db_cp => (true, None),
            Ok(witness) => (
                false,
                Some(format!(
                    "witness mismatch during operation (db={}/c{}/a{}, witness={}/c{}/a{})",
                    db_cp.authority_uuid,
                    db_cp.continuity_seq,
                    db_cp.admission_seq,
                    witness.authority_uuid,
                    witness.continuity_seq,
                    witness.admission_seq
                )),
            ),
            Err(err) => (false, Some(err)),
        };
        let committed_works = match self.committed_works {
            Some(n) => n,
            None => self.count_works()?,
        };
        let committed_disjoint_tombstones = match self.committed_disjoint_tombstones {
            Some(n) => n,
            None => self.count_disjoint_tombstones()?,
        };
        Ok(HealthContinuitySnapshot {
            auth,
            allowance,
            approval_stats,
            committed_works,
            committed_disjoint_tombstones,
            committed_unresolved: self.committed_unresolved,
            continuity_verified,
            continuity_error,
        })
    }

    pub(super) fn recover_orphans(&mut self) -> Result<u64, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("orphan recovery txn: {e}"))?;
        let mut stmt = tx
            .prepare("SELECT attempt_ref, work_id FROM attempts WHERE state = 'admitted'")
            .map_err(|e| format!("orphan query prepare: {e}"))?;
        let refs: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| format!("orphan query: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("orphan collect: {e}"))?;
        drop(stmt);

        let now = now_unix_secs();
        let mut count = 0u64;
        for (attempt_ref, work_id) in refs {
            let next = apply_orphan_scan(AttemptState::Admitted);
            debug_assert_eq!(next, AttemptState::OutcomeUnknown);
            tx.execute(
                "UPDATE attempts SET state = ?1, updated_at_unix = ?2 WHERE attempt_ref = ?3 AND state = 'admitted'",
                params![next.as_str(), now, attempt_ref],
            )
            .map_err(|e| format!("orphan update: {e}"))?;
            tx.execute(
                "INSERT INTO evidence (work_id, attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, ?2, 'uncertain', NULL, 'startup_orphan_recovery', 'system', NULL, 'abandoned_admitted_attempt_on_restart', ?3, '{}')",
                params![work_id, attempt_ref, now],
            )
            .map_err(|e| format!("orphan evidence insert: {e}"))?;
            recompute_and_update_work_projection_tx(&tx, &work_id, now)?;
            count += 1;
        }
        tx.commit().map_err(|e| format!("orphan commit: {e}"))?;
        if count > 0 {
            self.note_write_committed();
        }
        Ok(count)
    }
}
