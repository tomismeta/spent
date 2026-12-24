#![forbid(unsafe_code)]

use crate::json_strict::sha256_hex;
use crate::os::{
    account_home_for_uid, db_has_moved, euid, mkdirat_mode, now_unix_secs, open_dir_nofollow,
    openat_create_new, openat_nofollow_rdonly_nonblock, openat_rdwr_nofollow, random_uuid_v4,
    rename_in_dir, stat_path_identity, try_lock_exclusive, unlink_in_dir, unlock_file,
};
use crate::storage::{AuthorityRow, AuthorityStore, WITNESS_SCHEMA_VERSION, WitnessRecord};
use crate::work::{AttemptState, apply_orphan_scan};
use rusqlite::{TransactionBehavior, params};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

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
) -> Result<Option<WitnessRecord>, String> {
    let mut file = match openat_nofollow_rdonly_nonblock(anchor_dir, OsStr::new(witness_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open witness {witness_name}: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat witness {witness_name}: {e}"))?;
    if !meta.is_file() || meta.uid() != euid() || (meta.mode() & 0o077) != 0 || meta.nlink() != 1 {
        return Err(format!(
            "witness file {witness_name} has invalid ownership, permissions, or hardlinks"
        ));
    }
    let mut raw = Vec::new();
    Read::by_ref(&mut file)
        .take(16 * 1024)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read witness: {e}"))?;
    let rec: WitnessRecord =
        serde_json::from_slice(&raw).map_err(|e| format!("corrupt witness JSON: {e}"))?;
    if rec.schema != WITNESS_SCHEMA_VERSION {
        return Err(format!("unsupported witness schema {}", rec.schema));
    }
    Ok(Some(rec))
}

pub(super) fn write_witness_atomic(
    anchor_dir: &File,
    witness_name: &str,
    rec: &WitnessRecord,
) -> Result<(), String> {
    let rand = random_uuid_v4().map_err(|e| format!("entropy failed: {e}"))?;
    let tmp_name = format!("{witness_name}.{}.tmp", &rand[..12]);
    let payload = format!(
        "{}\n",
        serde_json::to_string(rec).map_err(|e| format!("witness serialize: {e}"))?
    );
    let mut tmp = openat_create_new(anchor_dir, OsStr::new(&tmp_name), 0o600)
        .map_err(|e| format!("cannot create witness temp file: {e}"))?;
    if let Err(e) = tmp
        .write_all(payload.as_bytes())
        .and_then(|()| tmp.sync_all())
    {
        let _ = unlink_in_dir(anchor_dir, OsStr::new(&tmp_name));
        return Err(format!("cannot write/sync witness temp file: {e}"));
    }
    drop(tmp);
    if let Err(e) = rename_in_dir(anchor_dir, OsStr::new(&tmp_name), OsStr::new(witness_name)) {
        let _ = unlink_in_dir(anchor_dir, OsStr::new(&tmp_name));
        return Err(format!("cannot atomically replace witness: {e}"));
    }
    anchor_dir
        .sync_all()
        .map_err(|e| format!("cannot fsync anchor dir after witness replace: {e}"))?;
    Ok(())
}

impl AuthorityStore {
    pub(super) fn has_admitted_attempt_at_seq(&self, dispatch_seq: u64) -> Result<bool, String> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM attempts WHERE dispatch_seq = ?1 AND state = 'admitted'",
                params![dispatch_seq],
                |r| r.get(0),
            )
            .map_err(|e| format!("admitted seq lookup failed: {e}"))?;
        Ok(count > 0)
    }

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

    pub fn verify_continuity(&self) -> Result<AuthorityRow, String> {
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
        let auth = self.load_authority()?;
        let witness = read_witness(&self.anchor_dir, &self.witness_filename)?.ok_or_else(|| {
            "external witness disappeared during operation; failing closed".to_owned()
        })?;
        if witness.authority_uuid != auth.authority_uuid
            || witness.dispatch_seq != auth.dispatch_seq
        {
            return Err(format!(
                "witness mismatch during operation (db={}/{}, witness={}/{})",
                auth.authority_uuid,
                auth.dispatch_seq,
                witness.authority_uuid,
                witness.dispatch_seq
            ));
        }
        Ok(auth)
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
            debug_assert_eq!(next, AttemptState::Unknown);
            tx.execute(
                "UPDATE attempts SET state = ?1, updated_at_unix = ?2 WHERE attempt_ref = ?3 AND state = 'admitted'",
                params![next.as_str(), now, attempt_ref],
            )
            .map_err(|e| format!("orphan update: {e}"))?;
            tx.execute(
                "INSERT INTO evidence (attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
                 VALUES (?1, 'uncertain', NULL, 'startup_orphan_recovery', 'system', NULL, 'abandoned_admitted_attempt_on_restart', ?2, '{}')",
                params![attempt_ref, now],
            )
            .map_err(|e| format!("orphan evidence insert: {e}"))?;
            tx.execute(
                "UPDATE works SET updated_at_unix = ?1 WHERE work_id = ?2",
                params![now, work_id],
            )
            .map_err(|e| format!("orphan touch work: {e}"))?;
            count += 1;
        }
        tx.commit().map_err(|e| format!("orphan commit: {e}"))?;
        if count > 0 {
            self.note_write_committed();
        }
        Ok(count)
    }
}
