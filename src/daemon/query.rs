#![forbid(unsafe_code)]

use crate::cursor::{
    CURSOR_VERSION, InspectCursorExpected, InspectCursorPayload, ListCursorExpected, ListCursorKey,
    ListCursorPayload, decode_inspect_cursor, decode_list_cursor, encode_inspect_cursor,
    encode_list_cursor,
};
use crate::daemon::server::ADMIN_MAX_CONNECTIONS;
use crate::daemon::{CustodyReport, DaemonInner, TargetDaemon, inspect_custody_mode};
use crate::ipc::{
    CONTRACT_VERSION, DEFAULT_WAIT_SECS, IpcResponse, MAX_IPC_REPLY_BYTES, MAX_IPC_REQUEST_BYTES,
    MAX_LIST_LIMIT, MAX_WAIT_SECS, MIN_LIST_LIMIT, NextAction,
};
use crate::os::{available_bytes, now_unix_secs};
use crate::policy_core::{allowance_remaining_core, detect_backward_clock_step_core};
use crate::route::RouteKind;
use crate::storage::{
    HealthContinuitySnapshot, LifecycleState, MAX_APPROVAL_FROZEN_BYTES, MAX_PENDING_APPROVALS,
    MAX_RETAINED_APPROVALS, NeedsActionQuery, WorkListQuery,
};
use crate::traffic::BreakerState;
use serde_json::{Value, json};
use std::sync::atomic::Ordering;

const DEFAULT_INSPECT_EVIDENCE_PAGE_LIMIT: usize = 100;

impl TargetDaemon {
    pub(super) fn op_capabilities(&self) -> IpcResponse {
        let (lifecycle, ready, binding_verified_this_boot) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match inner.store.load_authority() {
                Ok(auth) => (
                    auth.lifecycle.as_str(),
                    inner.is_ready(&auth),
                    inner.binding_verified_this_boot,
                ),
                Err(e) => return IpcResponse::refused("storage_error", e, None),
            }
        };
        let routes: Vec<Value> = self
            .config
            .routes
            .iter()
            .map(|(name, r)| {
                json!({
                    "route": name,
                    "kind": r.kind,
                    "method": r.method,
                    "path": r.path,
                    "path_params": r.path_params,
                    "body_encoding": r.effective_body_encoding(),
                    "query_params": r.query_params,
                    "query_required": r.query_required,
                    "static_query": r.static_query,
                    "body_required": r.body_required(),
                    "body_allowed": r.body_allowed(),
                    "body_bounds": r.body_bounds,
                    "success_statuses": r.success_statuses,
                    "refusal": r.refusal,
                    "response": r.response,
                    "receipt_pointer": r.receipt_pointer,
                    "lookup_enabled": r.lookup.is_some(),
                    "sends_idempotency_key": r.idempotency_key_header.is_some(),
                    "requires_work_key": r.kind == RouteKind::Mutation,
                    "work_key_template": r.work_key_template,
                    "work_key_guidance": r.work_key_guidance,
                    "approval": r.approval,
                    "guarantee": r.guarantee_sentence(),
                    "example": r.parsed_example(),
                })
            })
            .collect();
        let max_frame = self
            .config
            .target
            .limits
            .max_frame_bytes
            .min(MAX_IPC_REQUEST_BYTES);
        let allowance_caps = json!({
            "admissions": self
                .config
                .allowance
                .as_ref()
                .and_then(|a| a.admissions.as_ref())
                .map(|a| json!({ "limit": a.limit })),
            "sum": self
                .config
                .allowance
                .as_ref()
                .and_then(|a| a.sum.as_ref())
                .map(|s| json!({
                    "field": s.field,
                    "unit_mode": s.unit_mode_str(),
                    "unit_field": s.unit_field,
                    "unit_value": s.effective_unit_value(),
                    "limit": s.limit,
                })),
        });
        IpcResponse::ok(json!({
            "version": crate::VERSION,
            "contract_version": CONTRACT_VERSION,
            "origin": self.config.target.origin,
            "lifecycle": lifecycle,
            "ready": ready,
            "binding_verified_this_boot": binding_verified_this_boot,
            "allowance": allowance_caps,
            "cli": {
                "default_wait_secs": DEFAULT_WAIT_SECS,
                "max_wait_secs": MAX_WAIT_SECS,
                "max_frame_bytes": max_frame,
                "max_reply_bytes": MAX_IPC_REPLY_BYTES,
                "list_limit_min": MIN_LIST_LIMIT,
                "list_limit_max": MAX_LIST_LIMIT,
                "list_unresolved": true,
                "list_needs_action": true,
                "cursor_pagination": true,
                "withdraw": true,
                "closeout": true,
                "input_modes": ["--json <object>", "--stdin"],
            },
            "work_key_rules": {
                "min_bytes": 1,
                "max_bytes": 256,
                "non_blank_utf8": true,
                "reuse_on_retry": true,
            },
            "exit_codes": {
                "0": "done_or_replayed",
                "1": "local_or_input_error",
                "2": "pending_or_deferred",
                "3": "refused",
                "4": "uncertain_do_not_retry",
            },
            "next_actions": [
                "done",
                "inspect",
                "retry_same_request",
                "fix_input",
                "operator_required",
            ],
            "routes": routes,
        }))
    }

    fn compute_authority_blockers(
        &self,
        inner: &DaemonInner,
        snap: &HealthContinuitySnapshot,
        unknowns: u32,
        now_unix: i64,
        custody: &CustodyReport,
        disk_reserve_ok: bool,
    ) -> (Vec<&'static str>, Option<String>) {
        let limits = &self.config.target.limits;
        let auth = &snap.auth;
        let approval_stats = snap.approval_stats;
        let reserved_work_keys = approval_stats.disjoint_pending_count as u64;
        let work_keys = snap
            .committed_works
            .saturating_add(snap.committed_disjoint_tombstones);
        let occupied_work_keys = work_keys.saturating_add(reserved_work_keys);
        let adm_used = i64::try_from(auth.admission_seq).unwrap_or(i64::MAX);
        let adm_limit = self.config.admissions_limit();
        let sum_cfg = self.config.allowance.as_ref().and_then(|a| a.sum.as_ref());
        let admissions_exhausted = adm_limit.is_some_and(|lim| adm_used >= lim);
        let min_sum_debit = self.config.min_possible_sum_debit();
        let sum_exhausted = sum_cfg.is_some_and(|s| {
            snap.allowance.sum_used > s.limit
                || (min_sum_debit > 0
                    && allowance_remaining_core(snap.allowance.sum_used, s.limit) < min_sum_debit)
        });
        let approvals_saturated = approval_stats.pending_count >= MAX_PENDING_APPROVALS
            || approval_stats.non_evictable_count >= MAX_RETAINED_APPROVALS
            || approval_stats.non_evictable_bytes >= MAX_APPROVAL_FROZEN_BYTES;
        let max_work_keys_reached = occupied_work_keys >= limits.max_work_keys;
        let max_unresolved_reached = unknowns >= limits.max_unresolved_attempts;
        let runtime_clock_disc = if now_unix <= 0 {
            Some("non_positive_wall_clock".to_owned())
        } else if detect_backward_clock_step_core(auth.clock_high_water_unix, now_unix) {
            Some(format!(
                "wall_clock_backward_{}s",
                auth.clock_high_water_unix.saturating_sub(now_unix)
            ))
        } else {
            None
        };
        let active_clock_disc = auth
            .clock_discontinuity
            .clone()
            .or_else(|| inner.traffic.clock_discontinuity.clone())
            .or(runtime_clock_disc);
        let mut authority_blockers: Vec<&'static str> = Vec::new();
        if !snap.continuity_verified {
            authority_blockers.push("continuity_failed");
        }
        if inner.storage_fault.is_some() {
            authority_blockers.push("storage_fault");
        }
        if !custody.duplicate_fence {
            authority_blockers.push("custody_violation");
        }
        if !disk_reserve_ok {
            authority_blockers.push("insufficient_free_disk_reserve");
        }
        match auth.lifecycle {
            LifecycleState::Unbound => authority_blockers.push("unbound"),
            LifecycleState::Paused => authority_blockers.push("paused"),
            LifecycleState::Running => {}
        }
        if active_clock_disc.is_some() {
            authority_blockers.push("clock_discontinuity");
        }
        if max_work_keys_reached {
            authority_blockers.push("max_work_keys_reached");
        }
        if max_unresolved_reached {
            authority_blockers.push("max_unresolved_attempts_reached");
        }
        if admissions_exhausted {
            authority_blockers.push("admission_limit_exceeded");
        }
        if sum_exhausted {
            authority_blockers.push("sum_limit_exceeded");
        }
        if approvals_saturated {
            authority_blockers.push("approval_capacity_exceeded");
        }
        if inner.traffic.breaker.state == BreakerState::Open && !self.config.has_safe_probe_route()
        {
            authority_blockers.push("circuit_breaker_open");
        }
        if !inner.binding_verified_this_boot
            && inner.binding_probe.is_none()
            && self.config.has_approval_routes()
        {
            authority_blockers.push("binding_unverified");
        }
        (authority_blockers, active_clock_disc)
    }

    pub(super) fn op_health(&self) -> IpcResponse {
        let limits = &self.config.target.limits;
        let free_disk_bytes = available_bytes(&self.canonical.path).ok();
        let disk_reserve_ok = free_disk_bytes.is_some_and(|b| b >= limits.min_free_disk_bytes);
        let custody = inspect_custody_mode(
            &self.canonical.path,
            self.config.target.operator_uid,
            self.config.target.auth.credential_file.as_deref(),
        );
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if inner.work_action_counts_dirty
            && let Err(e) = self.recompute_work_action_counts(&mut inner)
        {
            return IpcResponse::uncertain("storage_error", e, None);
        }
        let now_unix = now_unix_secs();
        let now_mono = self.mono_ms();
        let snap = match inner.store.verify_continuity_for_health(|hw| {
            self.current_effective_now_at(&inner, hw, now_unix, now_mono)
        }) {
            Ok(s) => s,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let persisted_unknowns = snap.committed_unresolved;
        let failed_admitted = match inner
            .store
            .count_failed_evidence_admitted(&inner.failed_evidence_attempts)
        {
            Ok(n) => n,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let unknowns = persisted_unknowns.saturating_add(failed_admitted);
        let (authority_blockers, active_clock_disc) = self.compute_authority_blockers(
            &inner,
            &snap,
            unknowns,
            now_unix,
            &custody,
            disk_reserve_ok,
        );
        let auth = snap.auth;
        let continuity_verified = snap.continuity_verified;
        let continuity_error = snap.continuity_error;
        let allowance_row = snap.allowance;
        let approval_stats = snap.approval_stats;
        let action_counts = inner.work_action_counts;
        let pending_approvals = approval_stats.pending_count as u64;
        let reserved_work_keys = approval_stats.disjoint_pending_count as u64;
        let work_keys = snap
            .committed_works
            .saturating_add(snap.committed_disjoint_tombstones);
        let occupied_work_keys = work_keys.saturating_add(reserved_work_keys);
        let work_keys_remaining = limits.max_work_keys.saturating_sub(occupied_work_keys);
        let in_flight_reservations = action_counts.in_flight;
        let adm_used = i64::try_from(auth.admission_seq).unwrap_or(i64::MAX);
        let adm_limit = self.config.admissions_limit();
        let adm_remaining = adm_limit.map(|lim| allowance_remaining_core(adm_used, lim));
        let sum_cfg = self.config.allowance.as_ref().and_then(|a| a.sum.as_ref());
        let sum_health = sum_cfg.map(|s| {
            json!({
                "field": s.field,
                "unit_mode": s.unit_mode_str(),
                "unit_field": s.unit_field,
                "unit_value": s.effective_unit_value(),
                "limit": s.limit,
                "used": allowance_row.sum_used,
                "remaining": allowance_remaining_core(allowance_row.sum_used, s.limit),
            })
        });
        let admissions_exhausted = authority_blockers.contains(&"admission_limit_exceeded");
        let sum_exhausted = authority_blockers.contains(&"sum_limit_exceeded");
        let approvals_saturated = authority_blockers.contains(&"approval_capacity_exceeded");
        let max_work_keys_reached = authority_blockers.contains(&"max_work_keys_reached");
        let max_unresolved_reached =
            authority_blockers.contains(&"max_unresolved_attempts_reached");
        let activity = inner.activity.summary(now_unix, &inner.traffic);
        let restriction_remaining_secs = crate::traffic::effective_restriction_remaining_secs(
            inner.traffic.server_not_before_unix,
            now_unix,
            inner.traffic.restriction_until_mono_ms.div_ceil(1_000),
            now_mono / 1_000,
        );
        let (status, next, directive, retry_after) = if !continuity_verified {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Authority continuity check failed; inspect continuity_error and do not bypass the external witness."
                        .to_owned(),
                ),
                None,
            )
        } else if inner.storage_fault.is_some() {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Storage fault latched; inspect storage_fault and restart the daemon for durable recovery."
                        .to_owned(),
                ),
                None,
            )
        } else if !custody.duplicate_fence {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Target root fails custody checks; tighten root ownership/permissions to 0700 or 0710."
                        .to_owned(),
                ),
                None,
            )
        } else if !disk_reserve_ok {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Free disk reserve is below min_free_disk_bytes or unmeasurable; free disk space before admitting new work."
                        .to_owned(),
                ),
                None,
            )
        } else if unknowns > 0
            || action_counts.unresolved_works > 0
            || !inner.failed_evidence_attempts.is_empty()
        {
            let msg = if unknowns == 1 {
                "1 unresolved attempt; run `spent list --admin --unresolved`.".to_owned()
            } else if unknowns > 1 {
                format!("{unknowns} unresolved attempts; run `spent list --admin --unresolved`.")
            } else {
                "Failed evidence persistence detected; run `spent list --admin --unresolved`."
                    .to_owned()
            };
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(msg),
                None,
            )
        } else if auth.lifecycle == LifecycleState::Unbound {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some("Target is unbound; run `spent resume`.".to_owned()),
                None,
            )
        } else if auth.lifecycle == LifecycleState::Paused {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Target is paused; review pause_reason before running `spent resume`."
                        .to_owned(),
                ),
                None,
            )
        } else if active_clock_disc.is_some() {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Clock discontinuity latched; verify host clock and run `spent resume`."
                        .to_owned(),
                ),
                None,
            )
        } else if max_work_keys_reached {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some("Work key capacity limit reached; operator action required.".to_owned()),
                None,
            )
        } else if max_unresolved_reached {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Unresolved attempt capacity reached; run `spent list --admin --needs-action`."
                        .to_owned(),
                ),
                None,
            )
        } else if admissions_exhausted {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Admission allowance exhausted; reads and settled replays remain available. Adjust [allowance.admissions] in target.toml and restart."
                        .to_owned(),
                ),
                None,
            )
        } else if sum_exhausted {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Sum allowance ceiling reached; reads and settled replays remain available. Adjust [allowance.sum] in target.toml and restart."
                        .to_owned(),
                ),
                None,
            )
        } else if approvals_saturated {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Pending approval capacity saturated; review `spent list --pending-approvals` and approve or deny requests."
                        .to_owned(),
                ),
                None,
            )
        } else if action_counts.replacement_required > 0
            || action_counts.blocked_works > 0
            || pending_approvals > 0
        {
            (
                "needs_operator",
                NextAction::OperatorRequired,
                Some(
                    "Operator action required on pending approvals or blocked/replacement works; run `spent list --admin --needs-action`."
                        .to_owned(),
                ),
                None,
            )
        } else if restriction_remaining_secs > 0 {
            (
                "waiting",
                NextAction::RetrySameRequest,
                Some("Upstream traffic restriction is active.".to_owned()),
                Some(restriction_remaining_secs),
            )
        } else if inner.traffic.breaker.state != BreakerState::Closed {
            match inner.traffic.breaker.state {
                BreakerState::Open => {
                    if !self.config.has_safe_probe_route() {
                        (
                            "needs_operator",
                            NextAction::OperatorRequired,
                            Some(
                                "Upstream circuit breaker is open on a mutation-only target; run `spent resume` to reset it."
                                    .to_owned(),
                            ),
                            None,
                        )
                    } else if now_mono < inner.traffic.breaker.until_ms {
                        let rem = inner
                            .traffic
                            .breaker
                            .until_ms
                            .saturating_sub(now_mono)
                            .div_ceil(1_000)
                            .max(1);
                        (
                            "waiting",
                            NextAction::RetrySameRequest,
                            Some(
                                "Upstream circuit breaker is open; admission deferred until cooldown expires."
                                    .to_owned(),
                            ),
                            Some(rem),
                        )
                    } else {
                        (
                            "waiting",
                            NextAction::RetrySameRequest,
                            Some(
                                "Upstream circuit breaker cooldown elapsed; send a safe read or run `spent resume` to probe recovery."
                                    .to_owned(),
                            ),
                            None,
                        )
                    }
                }
                BreakerState::HalfOpen => (
                    "waiting",
                    NextAction::RetrySameRequest,
                    Some("Upstream circuit breaker recovery probe is in flight.".to_owned()),
                    Some(1),
                ),
                BreakerState::Suspect => (
                    "waiting",
                    NextAction::RetrySameRequest,
                    Some(
                        "Upstream circuit breaker is degraded (suspect); recent transport failures observed."
                            .to_owned(),
                    ),
                    None,
                ),
                BreakerState::Closed => unreachable!(),
            }
        } else if !inner.binding_verified_this_boot {
            if inner.binding_probe.is_some() {
                (
                    "waiting",
                    NextAction::RetrySameRequest,
                    Some("Binding verification for this boot is in progress.".to_owned()),
                    Some(1),
                )
            } else if self.config.has_approval_routes() {
                (
                    "needs_operator",
                    NextAction::OperatorRequired,
                    Some(
                        "Binding verification for this boot is pending; run `spent resume` to verify binding before approval creation."
                            .to_owned(),
                    ),
                    None,
                )
            } else {
                (
                    "waiting",
                    NextAction::RetrySameRequest,
                    Some(
                        "Binding verification for this boot is pending; run `spent resume` or send a request to verify."
                            .to_owned(),
                    ),
                    None,
                )
            }
        } else if action_counts.in_flight > 0 {
            (
                "waiting",
                NextAction::Inspect,
                Some("Mutation attempt is in flight.".to_owned()),
                None,
            )
        } else {
            ("ok", NextAction::Done, None, None)
        };
        let active_agent_connections = self.active_agent_connections.load(Ordering::Acquire);
        let active_admin_connections = self.active_admin_connections.load(Ordering::Acquire);
        let max_admin_connections = ADMIN_MAX_CONNECTIONS;
        let proj = self
            .config
            .credential_transport_projection(inner.credential.as_deref().map(|c| c.source_kind()));
        let mut data = json!({
            "health": status,
            "authority_uuid": auth.authority_uuid,
            "lifecycle": auth.lifecycle.as_str(),
            "binding_verified_this_boot": inner.binding_verified_this_boot,
            "last_binding_verified_unix": inner.last_binding_verified_unix,
            "credential_rotations_since_start": inner.credential_rotations_since_start,
            "continuity_verified": continuity_verified,
            "pause_reason": auth.pause_reason,
            "storage_fault": inner.storage_fault,
            "clock_discontinuity": active_clock_disc,
            "admission_seq": auth.admission_seq,
            "actions": {
                "pending_approvals": pending_approvals,
                "unresolved_works": action_counts.unresolved_works,
                "replacement_required": action_counts.replacement_required,
                "blocked_works": action_counts.blocked_works,
                "in_flight": action_counts.in_flight,
                "retryable_works": action_counts.retryable_works,
                "authority": authority_blockers,
            },
            "allowance": {
                "admissions": {
                    "limit": adm_limit,
                    "used": adm_used,
                    "remaining": adm_remaining,
                },
                "sum": sum_health,
            },
            "approvals": {
                "configured": self.config.has_approval_routes(),
                "pending": {
                    "count": approval_stats.pending_count,
                    "limit": MAX_PENDING_APPROVALS,
                    "oldest_age_secs": approval_stats.oldest_pending_age_secs,
                },
                "retained": {
                    "count": approval_stats.retained_count,
                    "limit": MAX_RETAINED_APPROVALS,
                },
                "frozen_bytes": {
                    "used": approval_stats.frozen_bytes_used,
                    "limit": MAX_APPROVAL_FROZEN_BYTES,
                },
            },
            "unresolved_attempts": unknowns,
            "active_senders": inner.active_senders.len(),
            "active_agent_connections": active_agent_connections,
            "active_admin_connections": active_admin_connections,
            "capacity": {
                "max_connections": limits.max_connections,
                "max_admin_connections": max_admin_connections,
                "max_unresolved_attempts": limits.max_unresolved_attempts,
                "unresolved_attempts": unknowns,
                "in_flight_reservations": in_flight_reservations,
                "unresolved_headroom": u64::from(limits.max_unresolved_attempts)
                    .saturating_sub(u64::from(unknowns).saturating_add(in_flight_reservations)),
                "work_keys": work_keys,
                "reserved_work_keys": reserved_work_keys,
                "max_work_keys": limits.max_work_keys,
                "work_keys_remaining": work_keys_remaining,
                "free_disk_bytes": free_disk_bytes,
                "min_free_disk_bytes": limits.min_free_disk_bytes,
                "disk_reserve_ok": disk_reserve_ok,
            },
            "credential_source": proj.credential_source,
            "credential_transport": proj.credential_transport,
            "rotation_mode": proj.rotation_mode,
            "custody": custody,
            "request_activity": activity,
        });
        if let Some(err) = continuity_error {
            data["continuity_error"] = json!(err);
        }
        if let Some(note) = proj.credential_transport_note {
            data["credential_transport_note"] = json!(note);
        }
        if let Some(note) = directive {
            data["note"] = json!(note);
        }
        let mut resp = IpcResponse::ok_with_next(next, data);
        resp.retry_after = retry_after;
        resp
    }

    fn inspect_work_composite(
        &self,
        work_key: &str,
        viewer_uid: u32,
        admin_socket: bool,
        cursor: Option<&str>,
    ) -> IpcResponse {
        let now_unix = now_unix_secs();
        let (activity, work_val, work_next, work_disp, approval_opt) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let activity = inner.activity.summary(now_unix, &inner.traffic);
            let auth = match inner.store.load_authority() {
                Ok(a) => a,
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            let effective_now = self.current_effective_now(&inner, auth.clock_high_water_unix);
            let can_view_any = admin_socket || self.peer_is_authorized_admin(viewer_uid);
            let (work_val, work_next, work_disp) = if admin_socket {
                let work_id_opt = match inner.store.lookup_work_id_by_key(work_key) {
                    Ok(v) => v,
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                };
                let after_evidence_id = match (cursor, work_id_opt.as_deref()) {
                    (Some(raw_cur), Some(wid)) => match decode_inspect_cursor(
                        raw_cur,
                        &InspectCursorExpected {
                            authority_uuid: &self.runtime_cache.authority_uuid,
                            viewer_uid,
                            work_key,
                            work_id: wid,
                        },
                    ) {
                        Ok(id) => id,
                        Err(e) => return IpcResponse::local_error("invalid_cursor", e),
                    },
                    (Some(_), None) => {
                        return IpcResponse::local_error(
                            "invalid_cursor",
                            "cursor does not match any existing work",
                        );
                    }
                    (None, _) => 0,
                };
                match inner.store.inspect_work_admin_paged(
                    work_key,
                    after_evidence_id,
                    Some(DEFAULT_INSPECT_EVIDENCE_PAGE_LIMIT),
                    &self.config.target.limits,
                    &inner.failed_evidence_attempts,
                ) {
                    Ok(Some(mut w)) => {
                        let page_budget = MAX_IPC_REPLY_BYTES.saturating_sub(24 * 1024);
                        loop {
                            w.next_cursor = None;
                            if w.has_more_evidence == Some(true)
                                && let (Some(wid), Some(last_ev)) =
                                    (work_id_opt.as_deref(), w.evidence.last())
                            {
                                match encode_inspect_cursor(&InspectCursorPayload {
                                    v: CURSOR_VERSION,
                                    authority_uuid: self.runtime_cache.authority_uuid.clone(),
                                    viewer_uid,
                                    work_key: work_key.to_owned(),
                                    work_id: wid.to_owned(),
                                    last_evidence_id: last_ev.id,
                                }) {
                                    Ok(tok) => w.next_cursor = Some(tok),
                                    Err(e) => {
                                        return IpcResponse::uncertain(
                                            "storage_error",
                                            format!("inspect cursor encode: {e}"),
                                            None,
                                        );
                                    }
                                }
                            }
                            let approx_len = serde_json::to_vec(&w)
                                .map(|b| b.len())
                                .unwrap_or(usize::MAX);
                            if approx_len <= page_budget {
                                break;
                            }
                            if w.evidence.len() <= 1 {
                                return IpcResponse::refused(
                                    "response_too_large",
                                    "inspect work page exceeded IPC reply limit",
                                    Some(json!({ "work_key": work_key })),
                                );
                            }
                            let next_len = (w.evidence.len() / 2).max(1);
                            w.evidence.truncate(next_len);
                            w.has_more_evidence = Some(true);
                        }
                        let n = w.next;
                        let d = w.disposition.clone();
                        let val = match serde_json::to_value(w) {
                            Ok(v) => v,
                            Err(e) => {
                                return IpcResponse::uncertain(
                                    "storage_error",
                                    format!("work serialize: {e}"),
                                    None,
                                );
                            }
                        };
                        (val, Some(n), Some(d))
                    }
                    Ok(None) => (Value::Null, None, None),
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                }
            } else {
                match inner.store.inspect_work_agent(
                    work_key,
                    viewer_uid,
                    can_view_any,
                    &self.config.target.limits,
                    &inner.failed_evidence_attempts,
                ) {
                    Ok(Some(w)) => {
                        let n = w.next;
                        let d = w.disposition.clone();
                        let val = match serde_json::to_value(w) {
                            Ok(v) => v,
                            Err(e) => {
                                return IpcResponse::uncertain(
                                    "storage_error",
                                    format!("work serialize: {e}"),
                                    None,
                                );
                            }
                        };
                        (val, Some(n), Some(d))
                    }
                    Ok(None) => (Value::Null, None, None),
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                }
            };
            let approval_opt = match inner.store.load_active_approval_summary(
                work_key,
                viewer_uid,
                can_view_any,
                admin_socket,
                effective_now,
            ) {
                Ok(a) => a,
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            (activity, work_val, work_next, work_disp, approval_opt)
        };
        if work_next.is_none() && approval_opt.is_none() {
            return IpcResponse::refused(
                "not_found",
                format!("unknown work_key '{work_key}'"),
                None,
            );
        }
        let next = match (work_next, work_disp, approval_opt.as_ref()) {
            (Some(wn), _, Some(app))
                if app.state == "pending" && wn == NextAction::RetrySameRequest =>
            {
                NextAction::Inspect
            }
            (Some(wn), Some(ref disp), Some(app))
                if matches!(app.state.as_str(), "denied" | "withdrawn") =>
            {
                match crate::work::WorkDisposition::from_str_opt(disp) {
                    Some(
                        crate::work::WorkDisposition::ExecutionConfirmed
                        | crate::work::WorkDisposition::HttpSuccessValidated
                        | crate::work::WorkDisposition::HttpRefusalValidated
                        | crate::work::WorkDisposition::NotExecutedClosed
                        | crate::work::WorkDisposition::BlockedCapacity
                        | crate::work::WorkDisposition::ReplacementRequired
                        | crate::work::WorkDisposition::LocalAbortLimit
                        | crate::work::WorkDisposition::Unseen
                        | crate::work::WorkDisposition::Eligible,
                    ) => NextAction::Done,
                    Some(
                        crate::work::WorkDisposition::Disputed
                        | crate::work::WorkDisposition::InFlight
                        | crate::work::WorkDisposition::OutcomeUnknown,
                    )
                    | None => wn,
                }
            }
            (Some(wn), _, _) => wn,
            (None, _, Some(app)) => app.next_action(),
            (None, _, None) => unreachable!(),
        };
        let mut data = serde_json::Map::with_capacity(4);
        data.insert("work_key".into(), Value::String(work_key.to_owned()));
        data.insert("work".into(), work_val);
        data.insert(
            "approval".into(),
            serde_json::to_value(approval_opt).unwrap_or(Value::Null),
        );
        data.insert(
            "request_activity".into(),
            serde_json::to_value(activity).unwrap_or(Value::Null),
        );
        IpcResponse::ok_with_next(next, Value::Object(data))
    }

    pub(super) fn op_inspect(&self, peer_uid: u32, work_key: &str) -> IpcResponse {
        self.inspect_work_composite(work_key, peer_uid, false, None)
    }

    pub(super) fn op_admin_inspect(
        &self,
        peer_uid: u32,
        work_key: &str,
        cursor: Option<&str>,
    ) -> IpcResponse {
        self.inspect_work_composite(work_key, peer_uid, true, cursor)
    }

    pub(super) fn op_admin_inspect_approval(&self, approval_ref: &str) -> IpcResponse {
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let effective_now = self.current_effective_now(&inner, auth.clock_high_water_unix);
        let sum_unit_value = self
            .config
            .allowance
            .as_ref()
            .and_then(|a| a.sum.as_ref())
            .map(|s| s.effective_unit_value());
        match inner.store.inspect_approval_admin(
            approval_ref,
            effective_now,
            sum_unit_value,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        ) {
            Ok(Some(val)) => IpcResponse::ok(val),
            Ok(None) => IpcResponse::refused(
                "approval_not_found",
                format!("unknown approval_ref '{approval_ref}'"),
                None,
            ),
            Err(e) => IpcResponse::uncertain("storage_error", e, None),
        }
    }

    pub(super) fn op_admin_list_pending_approvals(
        &self,
        viewer_uid: u32,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        cursor: Option<&str>,
    ) -> IpcResponse {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return IpcResponse::refused(
                "invalid_request",
                format!("limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}, got {limit}"),
                None,
            );
        }
        let expected_cur = ListCursorExpected {
            authority_uuid: &self.runtime_cache.authority_uuid,
            mode: "pending_approvals",
            viewer_is_admin: true,
            viewer_uid,
            route_filter,
            since_unix,
        };
        let after_key = match cursor {
            Some(raw) => match decode_list_cursor(raw, &expected_cur) {
                Ok(k) if k.kind_rank == 1 => Some(k),
                Ok(_) => {
                    return IpcResponse::local_error(
                        "invalid_cursor",
                        "cursor kind does not match pending_approvals",
                    );
                }
                Err(e) => return IpcResponse::local_error("invalid_cursor", e),
            },
            None => None,
        };
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let effective_now = self.current_effective_now(&inner, auth.clock_high_water_unix);
        let after_tuple = after_key
            .as_ref()
            .map(|k| (k.updated_at_unix, k.item_id.as_str()));
        match inner.store.list_pending_approvals_admin_paged(
            route_filter,
            since_unix,
            limit,
            after_tuple,
            effective_now,
        ) {
            Ok((rows, has_more)) => {
                let keys: Vec<ListCursorKey> = rows
                    .iter()
                    .map(|a| ListCursorKey {
                        kind_rank: 1,
                        updated_at_unix: a.created_at_unix,
                        item_id: a.approval_ref.clone(),
                    })
                    .collect();
                let items: Vec<Value> = rows
                    .into_iter()
                    .map(|a| {
                        json!({
                            "kind": "approval",
                            "approval_ref": a.approval_ref,
                            "work_key": a.work_key,
                            "route": a.route,
                            "caller_uid": a.caller_uid,
                            "created_at_unix": a.created_at_unix,
                            "expires_at_unix": a.expires_at_unix,
                            "sum_debit": a.sum_debit,
                            "next": NextAction::Inspect,
                        })
                    })
                    .collect();
                self.build_bounded_list_response(
                    items,
                    keys,
                    has_more,
                    None,
                    "pending_approvals",
                    true,
                    viewer_uid,
                    route_filter,
                    since_unix,
                )
            }
            Err(e) => IpcResponse::uncertain("storage_error", e, None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_bounded_list_response(
        &self,
        mut items: Vec<Value>,
        mut keys: Vec<ListCursorKey>,
        mut has_more: bool,
        authority: Option<Vec<&'static str>>,
        mode: &str,
        viewer_is_admin: bool,
        viewer_uid: u32,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
    ) -> IpcResponse {
        let budget = MAX_IPC_REPLY_BYTES.saturating_sub(4 * 1024);
        loop {
            let next_cursor = if has_more {
                match keys.last() {
                    Some(lk) => match encode_list_cursor(&ListCursorPayload {
                        v: CURSOR_VERSION,
                        authority_uuid: self.runtime_cache.authority_uuid.clone(),
                        mode: mode.to_owned(),
                        viewer_is_admin,
                        viewer_uid,
                        route_filter: route_filter.map(str::to_owned),
                        since_unix,
                        last_key: lk.clone(),
                    }) {
                        Ok(tok) => Some(tok),
                        Err(e) => {
                            return IpcResponse::uncertain(
                                "storage_error",
                                format!("list cursor encode: {e}"),
                                None,
                            );
                        }
                    },
                    None => None,
                }
            } else {
                None
            };
            let mut data = json!({
                "items": items,
                "next_cursor": next_cursor,
                "has_more": has_more,
            });
            if let Some(ref auth) = authority {
                data["authority"] = json!(auth);
            }
            let resp = IpcResponse::ok(data);
            if serde_json::to_vec(&resp).is_ok_and(|b| b.len() <= budget) {
                return resp;
            }
            if items.len() <= 1 {
                return IpcResponse::refused(
                    "response_too_large",
                    "list page exceeded IPC reply limit; retry with a smaller --limit",
                    authority.map(|a| json!({ "authority": a })),
                );
            }
            let keep = (items.len() / 2).max(1);
            items.truncate(keep);
            keys.truncate(keep);
            has_more = true;
        }
    }

    pub(super) fn op_admin_list_needs_action(
        &self,
        viewer_uid: u32,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        cursor: Option<&str>,
    ) -> IpcResponse {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return IpcResponse::refused(
                "invalid_request",
                format!("limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}, got {limit}"),
                None,
            );
        }
        let expected_cur = ListCursorExpected {
            authority_uuid: &self.runtime_cache.authority_uuid,
            mode: "needs_action",
            viewer_is_admin: true,
            viewer_uid,
            route_filter,
            since_unix,
        };
        let after_key = match cursor {
            Some(raw) => match decode_list_cursor(raw, &expected_cur) {
                Ok(k) => Some(k),
                Err(e) => return IpcResponse::local_error("invalid_cursor", e),
            },
            None => None,
        };
        let limits = &self.config.target.limits;
        let free_disk_bytes = available_bytes(&self.canonical.path).ok();
        let disk_reserve_ok = free_disk_bytes.is_some_and(|b| b >= limits.min_free_disk_bytes);
        let custody = inspect_custody_mode(
            &self.canonical.path,
            self.config.target.operator_uid,
            self.config.target.auth.credential_file.as_deref(),
        );
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if inner.work_action_counts_dirty
            && let Err(e) = self.recompute_work_action_counts(&mut inner)
        {
            return IpcResponse::uncertain("storage_error", e, None);
        }
        let now_unix = now_unix_secs();
        let now_mono = self.mono_ms();
        let snap = match inner.store.verify_continuity_for_health(|hw| {
            self.current_effective_now_at(&inner, hw, now_unix, now_mono)
        }) {
            Ok(s) => s,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let failed_admitted = match inner
            .store
            .count_failed_evidence_admitted(&inner.failed_evidence_attempts)
        {
            Ok(n) => n,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let unknowns = snap.committed_unresolved.saturating_add(failed_admitted);
        let (authority_blockers, _) = self.compute_authority_blockers(
            &inner,
            &snap,
            unknowns,
            now_unix,
            &custody,
            disk_reserve_ok,
        );
        let effective_now = self.current_effective_now_at(
            &inner,
            snap.auth.clock_high_water_unix,
            now_unix,
            now_mono,
        );
        match inner.store.list_needs_action_admin_paged(NeedsActionQuery {
            route_filter,
            since_unix,
            limit,
            after: after_key.as_ref(),
            effective_now,
            limits,
            failed_evidence_attempts: &inner.failed_evidence_attempts,
        }) {
            Ok(page) => self.build_bounded_list_response(
                page.items,
                page.keys,
                page.has_more,
                Some(authority_blockers),
                "needs_action",
                true,
                viewer_uid,
                route_filter,
                since_unix,
            ),
            Err(e) => IpcResponse::uncertain("storage_error", e, None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn op_list(
        &self,
        caller_uid: u32,
        admin_socket: bool,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        cursor: Option<&str>,
        unresolved_only: bool,
    ) -> IpcResponse {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return IpcResponse::refused(
                "invalid_request",
                format!("limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}, got {limit}"),
                None,
            );
        }
        let is_admin = admin_socket || self.peer_is_authorized_admin(caller_uid);
        let mode = if unresolved_only {
            "unresolved_works"
        } else {
            "works"
        };
        let expected_cur = ListCursorExpected {
            authority_uuid: &self.runtime_cache.authority_uuid,
            mode,
            viewer_is_admin: is_admin,
            viewer_uid: caller_uid,
            route_filter,
            since_unix,
        };
        let after_key = match cursor {
            Some(raw) => match decode_list_cursor(raw, &expected_cur) {
                Ok(k) if k.kind_rank == 0 => Some(k),
                Ok(_) => {
                    return IpcResponse::local_error(
                        "invalid_cursor",
                        "cursor kind does not match work list",
                    );
                }
                Err(e) => return IpcResponse::local_error("invalid_cursor", e),
            },
            None => None,
        };
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match inner.store.list_works_for_caller_paged(WorkListQuery {
            caller_uid,
            viewer_is_admin: is_admin,
            route_filter,
            since_unix,
            limit,
            unresolved_only,
            after: after_key.as_ref(),
            limits: &self.config.target.limits,
            failed_evidence_attempts: &inner.failed_evidence_attempts,
        }) {
            Ok((rows, has_more)) => {
                let keys: Vec<ListCursorKey> = rows
                    .iter()
                    .map(|w| ListCursorKey {
                        kind_rank: 0,
                        updated_at_unix: w.updated_at_unix,
                        item_id: w.work_id.clone(),
                    })
                    .collect();
                let mut items = Vec::with_capacity(rows.len());
                for row in rows {
                    match serde_json::to_value(row) {
                        Ok(v) => items.push(v),
                        Err(e) => {
                            return IpcResponse::uncertain(
                                "storage_error",
                                format!("work list serialize: {e}"),
                                None,
                            );
                        }
                    }
                }
                self.build_bounded_list_response(
                    items,
                    keys,
                    has_more,
                    None,
                    mode,
                    is_admin,
                    caller_uid,
                    route_filter,
                    since_unix,
                )
            }
            Err(e) => IpcResponse::uncertain("storage_error", e, None),
        }
    }
}
