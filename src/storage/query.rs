#![forbid(unsafe_code)]

use crate::ipc::{MAX_LIST_LIMIT, MIN_LIST_LIMIT, NextAction, next_action_for_disposition};
use crate::route::{RouteConfig, TargetLimits};
use crate::storage::{AttemptRecord, AuthorityStore, EvidenceRow};
use crate::work::{
    AttemptStateKind, WorkDisposition, WorkSummary, empty_work_summary, evaluate_work_disposition,
    fold_attempt_into_summary,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde_json::Value;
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
    pub acceptance_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance_source: Option<&'static str>,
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
        include_lookup_remaining: bool,
    ) -> Result<Self, String> {
        let receipt = match a.receipt_json.as_deref() {
            Some(s) => Some(
                serde_json::from_str::<Value>(s)
                    .map_err(|e| format!("corrupt receipt_json for '{}': {e}", a.attempt_ref))?,
            ),
            None => None,
        };
        let lookup_remaining = if include_lookup_remaining {
            let snap: RouteConfig = serde_json::from_str(&a.route_snapshot_json)
                .map_err(|e| format!("corrupt route_snapshot_json for '{}': {e}", a.attempt_ref))?;
            snap.lookup
                .map(|lk| lk.max_lookups.saturating_sub(a.lookup_count))
        } else {
            None
        };
        let (acceptance_id, acceptance_source) = match a.acceptance_id.as_deref() {
            Some(id) if id.starts_with("operator-attestation:") => {
                (None, Some("operator_attestation"))
            }
            Some(id) => (Some(id.to_owned()), None),
            None => (None, None),
        };
        let state = if a.state == "admitted" && failed_evidence_attempts.contains(&a.attempt_ref) {
            "unknown".to_owned()
        } else {
            a.state.clone()
        };
        Ok(Self {
            attempt_ref: a.attempt_ref.clone(),
            revision: a.intent_revision,
            state,
            receipt,
            acceptance_id,
            acceptance_source,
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
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkListItem {
    pub work_key: String,
    pub route: String,
    pub revision: u32,
    pub disposition: String,
    pub next: NextAction,
    pub updated_at_unix: i64,
}

pub enum ExistingWorkCheck {
    NotFound,
    Conflict(String),
    Found {
        disposition: crate::work::WorkDisposition,
        latest_attempt: Option<Box<AttemptRecord>>,
    },
}

pub(crate) enum FastWorkCheck {
    NotFound,
    Conflict(String),
    Settled {
        disposition: WorkDisposition,
        attempt_ref: String,
        revision: u32,
        receipt: Option<Value>,
        acceptance_id: Option<String>,
    },
    UncertainOrDisputed {
        disposition: WorkDisposition,
        attempt_ref: Option<String>,
        revision: Option<u32>,
    },
    Other,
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
        let row: Option<(String, String, u32, u32)> = self
            .conn
            .query_row(
                "SELECT work_id, route_name, current_revision, revisions_used
                 FROM works WHERE work_key = ?1",
                params![work_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("inspect disposition query: {e}"))?;
        let Some((work_id, route_name, current_revision, revisions_used)) = row else {
            return Ok(None);
        };
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("inspect disposition txn: {e}"))?;
        let summary =
            summarize_work_light_tx(&tx, &work_id, current_revision, revisions_used, limits)?;
        let _ = route_name;
        Ok(Some(evaluate_work_disposition(summary).as_str().to_owned()))
    }

    pub fn inspect_existing_work_for_call(
        &self,
        work_key: &str,
        route_name: &str,
        binding_fp: &str,
        intent_digest: &str,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<ExistingWorkCheck, String> {
        let row: Option<(String, String, String, String, u32, u32)> = self
            .conn
            .query_row(
                "SELECT work_id, route_name, binding_fp, intent_digest, current_revision, revisions_used
                 FROM works WHERE work_key = ?1",
                params![work_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(|e| format!("existing work check: {e}"))?;
        let Some((work_id, rname, bfp, idig, cur_rev, revs_used)) = row else {
            return Ok(ExistingWorkCheck::NotFound);
        };
        if rname != route_name || bfp != binding_fp || idig != intent_digest {
            return Ok(ExistingWorkCheck::Conflict(format!(
                "work_key '{work_key}' already bound to route '{rname}' with different binding or intent; inspect the original work before changing intent"
            )));
        }
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("existing work txn: {e}"))?;
        let attempts = load_attempts_tx(&tx, &work_id, work_key, &rname)?;
        let summary = summarize_work_with_faults(
            true,
            cur_rev,
            revs_used,
            &attempts,
            limits,
            failed_evidence_attempts,
        )?;
        let disposition = evaluate_work_disposition(summary);
        let latest_attempt = if matches!(
            disposition,
            crate::work::WorkDisposition::Accepted
                | crate::work::WorkDisposition::DispatchedUnverified
        ) {
            attempts
                .into_iter()
                .rev()
                .find(|a| {
                    a.state == "accepted"
                        || (disposition == crate::work::WorkDisposition::DispatchedUnverified
                            && a.state == "dispatched_unverified")
                })
                .map(Box::new)
        } else {
            attempts.into_iter().last().map(Box::new)
        };
        Ok(ExistingWorkCheck::Found {
            disposition,
            latest_attempt,
        })
    }

    pub(crate) fn inspect_existing_work_fast(
        &self,
        work_key: &str,
        route_name: &str,
        binding_fp: &str,
        intent_digest: &str,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<FastWorkCheck, String> {
        let mut work_stmt = self
            .conn
            .prepare(
                "SELECT work_id, route_name, binding_fp, intent_digest, current_revision, revisions_used
                 FROM works WHERE work_key = ?1",
            )
            .map_err(|e| format!("prepare existing work check: {e}"))?;
        let row: Option<(String, String, String, String, u32, u32)> = work_stmt
            .query_row(params![work_key], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .optional()
            .map_err(|e| format!("existing work check: {e}"))?;
        let Some((work_id, rname, bfp, idig, cur_rev, revs_used)) = row else {
            return Ok(FastWorkCheck::NotFound);
        };
        if rname != route_name || bfp != binding_fp || idig != intent_digest {
            return Ok(FastWorkCheck::Conflict(format!(
                "work_key '{work_key}' already bound to route '{rname}' with different binding or intent; inspect the original work before changing intent"
            )));
        }

        let mut att_stmt = self
            .conn
            .prepare(
                "SELECT attempt_ref, intent_revision, dispatch_seq, state, receipt_json, acceptance_id, nonexec_id
                 FROM attempts WHERE work_id = ?1 ORDER BY dispatch_seq ASC",
            )
            .map_err(|e| format!("prepare fast attempts query: {e}"))?;
        let mut rows = att_stmt
            .query(params![work_id])
            .map_err(|e| format!("fast attempts query: {e}"))?;

        let mut summary = empty_work_summary(
            true,
            revs_used,
            limits.max_attempts_per_work,
            limits.max_revisions_per_work,
            limits.max_local_aborts_per_revision,
        );
        let mut last_attempt: Option<(String, u32)> = None;
        let mut last_accepted: Option<(String, u32, Option<Value>, Option<String>)> = None;
        let mut last_dispatched: Option<(String, u32, Option<Value>, Option<String>)> = None;

        while let Some(r) = rows
            .next()
            .map_err(|e| format!("fast attempts next: {e}"))?
        {
            let attempt_ref: String = r.get(0).map_err(|e| format!("fast attempts ref: {e}"))?;
            let intent_revision: u32 = r.get(1).map_err(|e| format!("fast attempts rev: {e}"))?;
            let seq: i64 = r.get(2).map_err(|e| format!("fast attempts seq: {e}"))?;
            if seq < 0 {
                return Err(format!("negative dispatch_seq: {seq}"));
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
            let acceptance_id: Option<String> = r
                .get(5)
                .map_err(|e| format!("fast attempts acceptance_id: {e}"))?;
            let nonexec_id: Option<String> = r
                .get(6)
                .map_err(|e| format!("fast attempts nonexec_id: {e}"))?;
            if kind == AttemptStateKind::Accepted
                && acceptance_id.as_deref().is_none_or(|s| s.trim().is_empty())
            {
                return Err("accepted attempt missing acceptance_id".into());
            }
            if kind == AttemptStateKind::NotExecuted
                && nonexec_id.as_deref().is_none_or(|s| s.trim().is_empty())
            {
                return Err("not_executed attempt missing nonexec_id".into());
            }
            if kind == AttemptStateKind::Admitted && failed_evidence_attempts.contains(&attempt_ref)
            {
                kind = AttemptStateKind::Unknown;
            }
            summary = fold_attempt_into_summary(summary, cur_rev, intent_revision, kind);
            last_attempt = Some((attempt_ref.clone(), intent_revision));
            match kind {
                AttemptStateKind::Accepted => {
                    last_accepted =
                        Some((attempt_ref, intent_revision, receipt_val, acceptance_id));
                }
                AttemptStateKind::DispatchedUnverified => {
                    last_dispatched =
                        Some((attempt_ref, intent_revision, receipt_val, acceptance_id));
                }
                _ => {}
            }
        }

        let disposition = evaluate_work_disposition(summary);
        match disposition {
            WorkDisposition::Accepted => {
                if let Some((attempt_ref, revision, receipt, acceptance_id)) = last_accepted {
                    Ok(FastWorkCheck::Settled {
                        disposition,
                        attempt_ref,
                        revision,
                        receipt,
                        acceptance_id,
                    })
                } else {
                    Ok(FastWorkCheck::Other)
                }
            }
            WorkDisposition::DispatchedUnverified => {
                if let Some((attempt_ref, revision, receipt, acceptance_id)) =
                    last_accepted.or(last_dispatched)
                {
                    Ok(FastWorkCheck::Settled {
                        disposition,
                        attempt_ref,
                        revision,
                        receipt,
                        acceptance_id,
                    })
                } else {
                    Ok(FastWorkCheck::Other)
                }
            }
            WorkDisposition::Unknown | WorkDisposition::Disputed => {
                let (attempt_ref, revision) = match last_attempt {
                    Some((aref, rev)) => (Some(aref), Some(rev)),
                    None => (None, None),
                };
                Ok(FastWorkCheck::UncertainOrDisputed {
                    disposition,
                    attempt_ref,
                    revision,
                })
            }
            _ => Ok(FastWorkCheck::Other),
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
                "SELECT work_id, route_name, current_revision, revisions_used, caller_uid
                 FROM works WHERE work_key = ?1",
            )
            .map_err(|e| format!("prepare inspect work query: {e}"))?;
        let row: Option<(String, String, u32, u32, u32)> = work_stmt
            .query_row(params![work_key], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()
            .map_err(|e| format!("inspect work query: {e}"))?;
        let Some((work_id, route_name, current_revision, revisions_used, caller_uid)) = row else {
            return Ok(None);
        };
        if !viewer_is_admin && caller_uid != viewer_uid {
            return Ok(None);
        }
        let mut att_stmt = self
            .conn
            .prepare(
                "SELECT attempt_ref, intent_revision, dispatch_seq, state, receipt_json,
                        acceptance_id, nonexec_id, lookup_count, created_at_unix, updated_at_unix
                 FROM attempts WHERE work_id = ?1 ORDER BY dispatch_seq ASC",
            )
            .map_err(|e| format!("prepare inspect attempts query: {e}"))?;
        let mut rows = att_stmt
            .query(params![work_id])
            .map_err(|e| format!("inspect attempts query: {e}"))?;

        let mut summary = empty_work_summary(
            true,
            revisions_used,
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
            let intent_revision: u32 =
                r.get(1).map_err(|e| format!("inspect attempts rev: {e}"))?;
            let seq: i64 = r.get(2).map_err(|e| format!("inspect attempts seq: {e}"))?;
            if seq < 0 {
                return Err(format!("negative dispatch_seq: {seq}"));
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
            let raw_acceptance_id: Option<String> = r
                .get(5)
                .map_err(|e| format!("inspect attempts acceptance_id: {e}"))?;
            let raw_nonexec_id: Option<String> = r
                .get(6)
                .map_err(|e| format!("inspect attempts nonexec_id: {e}"))?;
            if kind == AttemptStateKind::Accepted
                && raw_acceptance_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err("accepted attempt missing acceptance_id".into());
            }
            if kind == AttemptStateKind::NotExecuted
                && raw_nonexec_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err("not_executed attempt missing nonexec_id".into());
            }
            let lookup_count: u32 = r
                .get(7)
                .map_err(|e| format!("inspect attempts lookup_count: {e}"))?;
            let created_at_unix: i64 = r
                .get(8)
                .map_err(|e| format!("inspect attempts created_at: {e}"))?;
            let updated_at_unix: i64 = r
                .get(9)
                .map_err(|e| format!("inspect attempts updated_at: {e}"))?;

            let failed_admitted = kind == AttemptStateKind::Admitted
                && failed_evidence_attempts.contains(&attempt_ref);
            if failed_admitted {
                kind = AttemptStateKind::Unknown;
            }
            summary = fold_attempt_into_summary(summary, current_revision, intent_revision, kind);
            let (acceptance_id, acceptance_source) = match raw_acceptance_id.as_deref() {
                Some(id) if id.starts_with("operator-attestation:") => {
                    (None, Some("operator_attestation"))
                }
                Some(id) => (Some(id.to_owned()), None),
                None => (None, None),
            };
            let state = if failed_admitted {
                "unknown".to_owned()
            } else {
                raw_state
            };
            views.push(AttemptView {
                attempt_ref,
                revision: intent_revision,
                state,
                receipt,
                acceptance_id,
                acceptance_source,
                lookup_count,
                lookup_remaining: None,
                created_at_unix,
                updated_at_unix,
            });
        }
        let disposition = evaluate_work_disposition(summary);
        Ok(Some(AgentWorkView {
            work_key: work_key.to_owned(),
            route: route_name,
            revision: current_revision,
            disposition: disposition.as_str().to_owned(),
            next: next_action_for_disposition(disposition),
            attempts: views,
        }))
    }

    pub fn inspect_work_admin(
        &self,
        work_key: &str,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Option<AdminWorkView>, String> {
        let row: Option<(String, String, u32, u32, u32)> = self
            .conn
            .query_row(
                "SELECT work_id, route_name, current_revision, revisions_used, caller_uid
                 FROM works WHERE work_key = ?1",
                params![work_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| format!("inspect work query: {e}"))?;
        let Some((work_id, route_name, current_revision, revisions_used, caller_uid)) = row else {
            return Ok(None);
        };
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("inspect txn: {e}"))?;
        let attempts = load_attempts_tx(&tx, &work_id, work_key, &route_name)?;
        let summary = summarize_work_with_faults(
            true,
            current_revision,
            revisions_used,
            &attempts,
            limits,
            failed_evidence_attempts,
        )?;
        let disposition = evaluate_work_disposition(summary);

        let mut ev_stmt = tx
            .prepare(
                "SELECT e.id, e.attempt_ref, e.kind, e.value_id, e.source, e.provenance,
                        e.operator_uid, e.reason, e.observed_at_unix, e.metadata_json
                 FROM evidence e JOIN attempts a ON e.attempt_ref = a.attempt_ref
                 WHERE a.work_id = ?1
                 ORDER BY e.id ASC",
            )
            .map_err(|e| format!("evidence prepare: {e}"))?;
        let evidence = ev_stmt
            .query_map(params![work_id], |r| {
                Ok(EvidenceRow {
                    id: r.get(0)?,
                    attempt_ref: r.get(1)?,
                    kind: r.get(2)?,
                    value_id: r.get(3)?,
                    source: r.get(4)?,
                    provenance: r.get(5)?,
                    operator_uid: r.get(6)?,
                    reason: r.get(7)?,
                    observed_at_unix: r.get(8)?,
                    metadata_json: r.get(9)?,
                })
            })
            .map_err(|e| format!("evidence map: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("evidence collect: {e}"))?
            .into_iter()
            .map(EvidenceView::from_row)
            .collect();
        drop(ev_stmt);

        let views = attempts
            .iter()
            .map(|a| AttemptView::try_from_admin_record(a, failed_evidence_attempts))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(AdminWorkView {
            work_key: work_key.to_owned(),
            route: route_name,
            revision: current_revision,
            caller_uid,
            disposition: disposition.as_str().to_owned(),
            next: next_action_for_disposition(disposition),
            attempts: views,
            evidence,
        }))
    }
}

type ListWorkRow = (
    String,
    String,
    String,
    u32,
    u32,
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
        r.get::<_, u32>(4)?,
        r.get::<_, i64>(5)?,
        r.get::<_, i64>(6)?,
        r.get::<_, i64>(7)?,
        r.get::<_, i64>(8)?,
        r.get::<_, i64>(9)?,
        r.get::<_, i64>(10)?,
        r.get::<_, i64>(11)?,
        r.get::<_, i64>(12)?,
        r.get::<_, i64>(13)?,
        r.get::<_, i64>(14)?,
    ))
}

const FAILED_WORK_AGG_HEAD: &str = "SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM works AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
WHERE w.work_id = :wid AND ";

const FAILED_WORK_AGG_TAIL: &str = " GROUP BY w.work_id";

const LIST_WORKS_SQL_ADMIN_ALL: &str = "WITH page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

const LIST_WORKS_SQL_ADMIN_ROUTE: &str = "WITH page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE route_name = :route AND updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

const LIST_WORKS_SQL_UID_ALL: &str = "WITH page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE caller_uid = :uid AND updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

const LIST_WORKS_SQL_UID_ROUTE: &str = "WITH page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE caller_uid = :uid AND route_name = :route AND updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

const LIST_UNRESOLVED_SQL_ADMIN_ALL: &str = "WITH unresolved_ids AS (
    SELECT DISTINCT work_id
    FROM attempts
    WHERE state = 'disputed'
    UNION
    SELECT DISTINCT a.work_id
    FROM attempts AS a
    WHERE a.state = 'unknown'
      AND NOT EXISTS (
          SELECT 1 FROM attempts AS b
          WHERE b.work_id = a.work_id AND b.state = 'admitted'
      )
),
page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE work_id IN (SELECT work_id FROM unresolved_ids) AND updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

const LIST_UNRESOLVED_SQL_ADMIN_ROUTE: &str = "WITH unresolved_ids AS (
    SELECT DISTINCT work_id
    FROM attempts
    WHERE state = 'disputed'
    UNION
    SELECT DISTINCT a.work_id
    FROM attempts AS a
    WHERE a.state = 'unknown'
      AND NOT EXISTS (
          SELECT 1 FROM attempts AS b
          WHERE b.work_id = a.work_id AND b.state = 'admitted'
      )
),
page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE work_id IN (SELECT work_id FROM unresolved_ids) AND route_name = :route AND updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

const LIST_UNRESOLVED_SQL_UID_ALL: &str = "WITH unresolved_ids AS (
    SELECT DISTINCT work_id
    FROM attempts
    WHERE state = 'disputed'
    UNION
    SELECT DISTINCT a.work_id
    FROM attempts AS a
    WHERE a.state = 'unknown'
      AND NOT EXISTS (
          SELECT 1 FROM attempts AS b
          WHERE b.work_id = a.work_id AND b.state = 'admitted'
      )
),
page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE work_id IN (SELECT work_id FROM unresolved_ids) AND caller_uid = :uid AND updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

const LIST_UNRESOLVED_SQL_UID_ROUTE: &str = "WITH unresolved_ids AS (
    SELECT DISTINCT work_id
    FROM attempts
    WHERE state = 'disputed'
    UNION
    SELECT DISTINCT a.work_id
    FROM attempts AS a
    WHERE a.state = 'unknown'
      AND NOT EXISTS (
          SELECT 1 FROM attempts AS b
          WHERE b.work_id = a.work_id AND b.state = 'admitted'
      )
),
page AS MATERIALIZED (
    SELECT work_id, work_key, route_name, current_revision, revisions_used, updated_at_unix
    FROM works
    WHERE work_id IN (SELECT work_id FROM unresolved_ids) AND caller_uid = :uid AND route_name = :route AND updated_at_unix >= :since
    ORDER BY updated_at_unix DESC, work_id ASC
    LIMIT :limit
)
SELECT
    w.work_id,
    w.work_key,
    w.route_name,
    w.current_revision,
    w.revisions_used,
    w.updated_at_unix,
    COUNT(a.attempt_ref),
    COUNT(*) FILTER (WHERE a.state = 'disputed'),
    COUNT(*) FILTER (WHERE a.state = 'admitted'),
    COUNT(*) FILTER (WHERE a.state = 'unknown'),
    COUNT(*) FILTER (WHERE a.state = 'accepted'),
    COUNT(*) FILTER (WHERE a.state = 'dispatched_unverified'),
    COUNT(*) FILTER (WHERE a.state = 'not_executed' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state = 'aborted_local' AND a.intent_revision = w.current_revision),
    COUNT(*) FILTER (WHERE a.state NOT IN ('admitted','aborted_local','unknown','dispatched_unverified','accepted','not_executed','disputed'))
FROM page AS w
LEFT JOIN attempts AS a ON a.work_id = w.work_id
GROUP BY w.work_id
ORDER BY w.updated_at_unix DESC, w.work_id ASC";

pub(crate) fn list_works_sql(viewer_is_admin: bool, has_route_filter: bool) -> &'static str {
    match (viewer_is_admin, has_route_filter) {
        (true, false) => LIST_WORKS_SQL_ADMIN_ALL,
        (true, true) => LIST_WORKS_SQL_ADMIN_ROUTE,
        (false, false) => LIST_WORKS_SQL_UID_ALL,
        (false, true) => LIST_WORKS_SQL_UID_ROUTE,
    }
}

pub(crate) fn list_unresolved_works_sql(
    viewer_is_admin: bool,
    has_route_filter: bool,
) -> &'static str {
    match (viewer_is_admin, has_route_filter) {
        (true, false) => LIST_UNRESOLVED_SQL_ADMIN_ALL,
        (true, true) => LIST_UNRESOLVED_SQL_ADMIN_ROUTE,
        (false, false) => LIST_UNRESOLVED_SQL_UID_ALL,
        (false, true) => LIST_UNRESOLVED_SQL_UID_ROUTE,
    }
}

fn single_work_list_sql(viewer_is_admin: bool, has_route_filter: bool) -> String {
    let pred = match (viewer_is_admin, has_route_filter) {
        (true, false) => "w.updated_at_unix >= :since",
        (true, true) => "w.route_name = :route AND w.updated_at_unix >= :since",
        (false, false) => "w.caller_uid = :uid AND w.updated_at_unix >= :since",
        (false, true) => {
            "w.caller_uid = :uid AND w.route_name = :route AND w.updated_at_unix >= :since"
        }
    };
    format!("{FAILED_WORK_AGG_HEAD}{pred}{FAILED_WORK_AGG_TAIL}")
}

impl AuthorityStore {
    #[allow(clippy::too_many_arguments)]
    pub fn list_works_for_caller(
        &self,
        caller_uid: u32,
        viewer_is_admin: bool,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        unresolved_only: bool,
        limits: &TargetLimits,
        failed_evidence_attempts: &HashSet<String>,
    ) -> Result<Vec<WorkListItem>, String> {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return Err(format!(
                "limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}, got {limit}"
            ));
        }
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
        let since = since_unix.unwrap_or(0);
        let lim = limit as i64;
        let sql = if unresolved_only {
            list_unresolved_works_sql(viewer_is_admin, route_filter.is_some())
        } else {
            list_works_sql(viewer_is_admin, route_filter.is_some())
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("list works prepare: {e}"))?;

        let mut rows: Vec<ListWorkRow> = match (viewer_is_admin, route_filter) {
            (true, None) => stmt
                .query_map(
                    rusqlite::named_params! { ":since": since, ":limit": lim },
                    map_list_work_row,
                )
                .map_err(|e| format!("list works query: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("list works collect: {e}"))?,
            (true, Some(route)) => stmt
                .query_map(
                    rusqlite::named_params! { ":route": route, ":since": since, ":limit": lim },
                    map_list_work_row,
                )
                .map_err(|e| format!("list works query: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("list works collect: {e}"))?,
            (false, None) => stmt
                .query_map(
                    rusqlite::named_params! { ":uid": caller_uid, ":since": since, ":limit": lim },
                    map_list_work_row,
                )
                .map_err(|e| format!("list works query: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("list works collect: {e}"))?,
            (false, Some(route)) => stmt
                .query_map(
                    rusqlite::named_params! { ":uid": caller_uid, ":route": route, ":since": since, ":limit": lim },
                    map_list_work_row,
                )
                .map_err(|e| format!("list works query: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("list works collect: {e}"))?,
        };
        drop(stmt);

        if unresolved_only && !failed_work_counts.is_empty() {
            let mut seen: HashSet<String> = rows.iter().map(|r| r.0.clone()).collect();
            let single_sql = single_work_list_sql(viewer_is_admin, route_filter.is_some());
            let mut single_stmt = self
                .conn
                .prepare(&single_sql)
                .map_err(|e| format!("failed work list prepare: {e}"))?;
            for wid in failed_work_counts.keys() {
                if seen.contains(wid) {
                    continue;
                }
                let row: Option<ListWorkRow> = match (viewer_is_admin, route_filter) {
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
                            rusqlite::named_params! { ":wid": wid, ":uid": caller_uid, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("failed work list query: {e}"))?,
                    (false, Some(route)) => single_stmt
                        .query_row(
                            rusqlite::named_params! { ":wid": wid, ":uid": caller_uid, ":route": route, ":since": since },
                            map_list_work_row,
                        )
                        .optional()
                        .map_err(|e| format!("failed work list query: {e}"))?,
                };
                if let Some(r) = row {
                    seen.insert(r.0.clone());
                    rows.push(r);
                }
            }
            drop(single_stmt);
            rows.sort_by(|a, b| Reverse(a.5).cmp(&Reverse(b.5)).then_with(|| a.0.cmp(&b.0)));
            rows.truncate(limit);
        }

        let mut out = Vec::with_capacity(rows.len());
        for (
            wid,
            wkey,
            rname,
            cur_rev,
            revs_used,
            updated,
            total_att,
            disputed,
            in_flight,
            unknown,
            accepted,
            dispatched,
            not_exec,
            local_aborts,
            invalid_states,
        ) in rows
        {
            if invalid_states > 0 {
                return Err(format!(
                    "corrupt unknown attempt state detected while listing work '{wkey}'"
                ));
            }
            let total_attempts = u32::try_from(total_att)
                .map_err(|_| format!("invalid total_attempts count: {total_att}"))?;
            let current_rev_local_aborts = u32::try_from(local_aborts)
                .map_err(|_| format!("invalid local_abort count: {local_aborts}"))?;
            let failed_cnt = failed_work_counts.get(&wid).copied().unwrap_or(0);
            let summary = WorkSummary {
                exists: true,
                total_attempts,
                revisions_used: revs_used,
                max_attempts_per_work: limits.max_attempts_per_work,
                max_revisions_per_work: limits.max_revisions_per_work,
                current_rev_local_aborts,
                max_local_aborts_per_revision: limits.max_local_aborts_per_revision,
                any_disputed: disputed > 0,
                any_in_flight: in_flight > failed_cnt,
                any_unknown: failed_cnt > 0 || unknown > 0,
                any_accepted: accepted > 0,
                any_dispatched_unverified: dispatched > 0,
                current_rev_not_executed: not_exec > 0,
            };
            let disp = evaluate_work_disposition(summary);
            if unresolved_only
                && !matches!(disp, WorkDisposition::Unknown | WorkDisposition::Disputed)
            {
                continue;
            }
            out.push(WorkListItem {
                work_key: wkey,
                route: rname,
                revision: cur_rev,
                disposition: disp.as_str().to_owned(),
                next: next_action_for_disposition(disp),
                updated_at_unix: updated,
            });
        }
        Ok(out)
    }
}

fn summarize_work_light_tx(
    tx: &Transaction<'_>,
    work_id: &str,
    current_revision: u32,
    revisions_used: u32,
    limits: &TargetLimits,
) -> Result<WorkSummary, String> {
    let mut stmt = tx
        .prepare("SELECT intent_revision, state FROM attempts WHERE work_id = ?1")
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
        revisions_used,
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
        "SELECT a.attempt_ref, a.work_id, w.work_key, w.route_name, a.intent_revision,
                a.dispatch_seq, a.state, a.route_snapshot_json, a.request_canonical_json,
                a.resolved_path, a.method, a.idempotency_key, a.receipt_fp, a.receipt_json,
                a.acceptance_id, a.nonexec_id, a.lookup_count, a.created_at_unix, a.updated_at_unix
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
    route_name: &str,
) -> Result<Vec<AttemptRecord>, String> {
    let mut stmt = tx
        .prepare(
            "SELECT attempt_ref, work_id, ?2, ?3, intent_revision, dispatch_seq, state,
                    route_snapshot_json, request_canonical_json, resolved_path, method,
                    idempotency_key, receipt_fp, receipt_json, acceptance_id, nonexec_id,
                    lookup_count, created_at_unix, updated_at_unix
             FROM attempts WHERE work_id = ?1 ORDER BY dispatch_seq ASC",
        )
        .map_err(|e| format!("load attempts prepare: {e}"))?;
    let rows = stmt
        .query_map(params![work_id, work_key, route_name], map_attempt_row)
        .map_err(|e| format!("load attempts query: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("load attempts collect: {e}"))?;
    Ok(rows)
}

fn map_attempt_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AttemptRecord> {
    let seq: i64 = r.get(5)?;
    let dispatch_seq = u64::try_from(seq).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Integer,
            format!("negative dispatch_seq: {seq}").into(),
        )
    })?;
    let state: String = r.get(6)?;
    let kind = AttemptStateKind::parse(&state).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, e.into())
    })?;
    let rfp: Option<i64> = r.get(12)?;
    let receipt_json: Option<String> = r.get(13)?;
    if let Some(ref raw_rcpt) = receipt_json {
        serde_json::from_str::<Value>(raw_rcpt).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                13,
                rusqlite::types::Type::Text,
                format!("corrupt receipt_json: {e}").into(),
            )
        })?;
    }
    let acceptance_id: Option<String> = r.get(14)?;
    let nonexec_id: Option<String> = r.get(15)?;
    if kind == AttemptStateKind::Accepted
        && acceptance_id.as_deref().is_none_or(|s| s.trim().is_empty())
    {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            14,
            rusqlite::types::Type::Text,
            "accepted attempt missing acceptance_id".into(),
        ));
    }
    if kind == AttemptStateKind::NotExecuted
        && nonexec_id.as_deref().is_none_or(|s| s.trim().is_empty())
    {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            15,
            rusqlite::types::Type::Text,
            "not_executed attempt missing nonexec_id".into(),
        ));
    }
    Ok(AttemptRecord {
        attempt_ref: r.get(0)?,
        work_id: r.get(1)?,
        work_key: r.get(2)?,
        route_name: r.get(3)?,
        intent_revision: r.get(4)?,
        dispatch_seq,
        state,
        route_snapshot_json: r.get(7)?,
        request_canonical_json: r.get(8)?,
        resolved_path: r.get(9)?,
        method: r.get(10)?,
        idempotency_key: r.get(11)?,
        receipt_fp: rfp.map(|v| v as u64),
        receipt_json,
        acceptance_id,
        nonexec_id,
        lookup_count: r.get(16)?,
        created_at_unix: r.get(17)?,
        updated_at_unix: r.get(18)?,
    })
}

fn summarize_work_with_faults(
    exists: bool,
    current_revision: u32,
    revisions_used: u32,
    attempts: &[AttemptRecord],
    limits: &TargetLimits,
    failed_evidence_attempts: &HashSet<String>,
) -> Result<WorkSummary, String> {
    let mut summary = empty_work_summary(
        exists,
        revisions_used,
        limits.max_attempts_per_work,
        limits.max_revisions_per_work,
        limits.max_local_aborts_per_revision,
    );
    for a in attempts {
        let mut kind = AttemptStateKind::parse(&a.state)?;
        if kind == AttemptStateKind::Admitted && failed_evidence_attempts.contains(&a.attempt_ref) {
            kind = AttemptStateKind::Unknown;
        }
        summary = fold_attempt_into_summary(summary, current_revision, a.intent_revision, kind);
    }
    Ok(summary)
}

pub(super) fn summarize_work(
    exists: bool,
    current_revision: u32,
    revisions_used: u32,
    attempts: &[AttemptRecord],
    limits: &TargetLimits,
) -> Result<WorkSummary, String> {
    summarize_work_with_faults(
        exists,
        current_revision,
        revisions_used,
        attempts,
        limits,
        &HashSet::new(),
    )
}
