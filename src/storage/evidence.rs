#![forbid(unsafe_code)]

use crate::json_strict::fingerprint_u64;
use crate::os::now_unix_secs;
use crate::storage::query::load_attempt_by_ref_tx;
use crate::storage::{AttemptRecord, AuthorityStore};
use crate::work::{AcceptanceSource, AttemptState, Evidence, apply_evidence};
use rusqlite::{TransactionBehavior, params};
use serde_json::Value;

pub fn normalize_acceptance_id_str(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("acceptance_id must be 1..=512 non-blank UTF-8 bytes".into());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("acceptance_id must not contain control characters".into());
    }
    if trimmed.starts_with("operator-attestation:") {
        return Err("acceptance_id uses reserved operator-attestation prefix".into());
    }
    Ok(trimmed.to_owned())
}

pub fn normalize_acceptance_id_json(val: &Value) -> Result<String, String> {
    match val {
        Value::String(s) => normalize_acceptance_id_str(s),
        Value::Number(n) => normalize_acceptance_id_str(&n.to_string()),
        _ => Err("acceptance_id must be a non-null JSON string or number".into()),
    }
}

pub fn operator_attestation_id(attempt_ref: &str) -> String {
    format!("operator-attestation:{attempt_ref}")
}

impl AuthorityStore {
    #[allow(clippy::too_many_arguments)]
    pub fn record_evidence(
        &mut self,
        attempt_ref: &str,
        evidence: Evidence,
        raw_value_id: Option<&str>,
        receipt_json: Option<&str>,
        source: &str,
        provenance: &str,
        operator_uid: Option<u32>,
        reason: Option<&str>,
        metadata_json: &str,
    ) -> Result<AttemptRecord, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("evidence txn: {e}"))?;

        let att = load_attempt_by_ref_tx(&tx, attempt_ref)?
            .ok_or_else(|| format!("attempt '{attempt_ref}' not found"))?;
        let cur_state = att.parsed_state()?;
        let route_snap = att.parsed_route_snapshot()?;
        let route_allows_lookup = route_snap.lookup.is_some();

        let next_state = apply_evidence(cur_state, evidence, route_allows_lookup);
        let now = now_unix_secs();

        let (next_receipt_fp, next_receipt_json, next_acc, next_nonexec) = match next_state {
            AttemptState::DispatchedUnverified { receipt_fp } => (
                receipt_fp.map(|v| v as i64),
                att.receipt_json
                    .clone()
                    .or_else(|| receipt_json.map(str::to_owned)),
                None,
                None,
            ),
            AttemptState::Accepted { receipt_fp, .. } => {
                let upgraded_acc = match (att.acceptance_id.as_deref(), raw_value_id) {
                    (Some(cur), Some(new))
                        if cur.starts_with("operator-attestation:")
                            && !new.starts_with("operator-attestation:") =>
                    {
                        Some(new.to_owned())
                    }
                    (Some(cur), _) => Some(cur.to_owned()),
                    (None, Some(new)) => Some(new.to_owned()),
                    (None, None) => None,
                };
                (
                    receipt_fp.map(|v| v as i64),
                    att.receipt_json
                        .clone()
                        .or_else(|| receipt_json.map(str::to_owned)),
                    upgraded_acc,
                    None,
                )
            }
            AttemptState::NotExecuted { .. } => (
                att.receipt_fp.map(|v| v as i64),
                att.receipt_json.clone(),
                att.acceptance_id.clone(),
                att.nonexec_id
                    .clone()
                    .or_else(|| raw_value_id.map(str::to_owned)),
            ),
            _ => (
                att.receipt_fp.map(|v| v as i64),
                att.receipt_json.clone(),
                att.acceptance_id.clone(),
                att.nonexec_id.clone(),
            ),
        };

        let kind_str = match evidence {
            Evidence::LocalAbort => "local_abort",
            Evidence::Uncertain => "uncertain",
            Evidence::ValidResponse { .. } => "valid_response",
            Evidence::Accepted { .. } => "accepted",
            Evidence::NotExecuted { .. } => "not_executed",
        };

        tx.execute(
            "INSERT INTO evidence (attempt_ref, kind, value_id, source, provenance, operator_uid, reason, observed_at_unix, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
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
             SET state = ?1, receipt_fp = ?2, receipt_json = ?3, acceptance_id = ?4, nonexec_id = ?5, updated_at_unix = ?6
             WHERE attempt_ref = ?7",
            params![
                next_state.as_str(),
                next_receipt_fp,
                next_receipt_json,
                next_acc,
                next_nonexec,
                now,
                attempt_ref
            ],
        )
        .map_err(|e| format!("update attempt state: {e}"))?;

        tx.execute(
            "UPDATE works SET updated_at_unix = ?1 WHERE work_id = ?2",
            params![now, att.work_id],
        )
        .map_err(|e| format!("touch work: {e}"))?;

        tx.commit().map_err(|e| format!("evidence commit: {e}"))?;
        let was_unresolved = matches!(cur_state, AttemptState::Unknown | AttemptState::Disputed);
        let is_unresolved = matches!(next_state, AttemptState::Unknown | AttemptState::Disputed);
        if !was_unresolved && is_unresolved {
            self.committed_unresolved = self.committed_unresolved.saturating_add(1);
        } else if was_unresolved && !is_unresolved {
            self.committed_unresolved = self.committed_unresolved.saturating_sub(1);
        }
        self.note_write_committed();

        self.load_attempt_by_ref(attempt_ref)?
            .ok_or_else(|| "attempt disappeared after evidence commit".into())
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

    pub fn build_accepted_evidence(
        canonical_acceptance_id: Option<&str>,
        receipt_fp: Option<u64>,
        source: AcceptanceSource,
    ) -> Evidence {
        Evidence::Accepted {
            acceptance_id: canonical_acceptance_id
                .map(|id| fingerprint_u64("spent.accept.v1", id.as_bytes())),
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
