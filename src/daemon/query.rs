#![forbid(unsafe_code)]

use crate::daemon::{TargetDaemon, inspect_custody_mode};
use crate::ipc::{
    DEFAULT_WAIT_SECS, IpcResponse, MAX_IPC_REPLY_BYTES, MAX_IPC_REQUEST_BYTES, MAX_LIST_LIMIT,
    MAX_WAIT_SECS, MIN_LIST_LIMIT, NextAction, PROTOCOL_SCHEMA_VERSION,
};
use crate::os::{available_bytes, now_unix_secs};
use crate::route::RouteKind;
use crate::storage::LifecycleState;
use crate::traffic::BreakerState;
use serde_json::{Value, json};
use std::sync::atomic::Ordering;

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
                    "success_statuses": r.success_statuses,
                    "response": r.response,
                    "receipt_pointer": r.receipt_pointer,
                    "lookup_enabled": r.lookup.is_some(),
                    "sends_idempotency_key": r.idempotency_key_header.is_some(),
                    "requires_work_key": r.kind == RouteKind::Mutation,
                    "work_key_guidance": r.work_key_guidance,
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
        IpcResponse::ok(
            "ok",
            json!({
                "protocol_schema": PROTOCOL_SCHEMA_VERSION,
                "version": crate::VERSION,
                "origin": self.config.target.origin,
                "lifecycle": lifecycle,
                "ready": ready,
                "binding_verified_this_boot": binding_verified_this_boot,
                "cli": {
                    "default_wait_secs": DEFAULT_WAIT_SECS,
                    "max_wait_secs": MAX_WAIT_SECS,
                    "max_frame_bytes": max_frame,
                    "max_reply_bytes": MAX_IPC_REPLY_BYTES,
                    "list_limit_min": MIN_LIST_LIMIT,
                    "list_limit_max": MAX_LIST_LIMIT,
                    "list_unresolved": true,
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
            }),
        )
    }

    pub(super) fn op_health(&self) -> IpcResponse {
        let now_unix = now_unix_secs();
        let now_mono = self.mono_ms();
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (auth, continuity_verified, continuity_error) = match inner.store.verify_continuity() {
            Ok(a) => (a, true, None),
            Err(cont_err) => match inner.store.load_authority() {
                Ok(a) => (a, false, Some(cont_err)),
                Err(load_err) => {
                    return IpcResponse::uncertain(
                        "storage_error",
                        format!("{cont_err}; authority load failed: {load_err}"),
                        None,
                    );
                }
            },
        };
        let persisted_unknowns = match inner.store.count_unresolved_unknowns() {
            Ok(n) => n,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let failed_admitted = match inner
            .store
            .count_failed_evidence_admitted(&inner.failed_evidence_attempts)
        {
            Ok(n) => n,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let unknowns = persisted_unknowns.saturating_add(failed_admitted);
        let work_keys = match inner.store.count_works() {
            Ok(n) => n,
            Err(e) => return IpcResponse::uncertain("storage_error", e, None),
        };
        let limits = &self.config.target.limits;
        let free_disk_bytes = available_bytes(inner.store.root_path()).ok();
        let disk_reserve_ok = free_disk_bytes.is_some_and(|b| b >= limits.min_free_disk_bytes);
        let activity = inner.activity.summary(now_unix, &inner.traffic);
        let custody = inspect_custody_mode(
            &self.canonical.path,
            self.config.target.operator_uid,
            self.config.target.auth.credential_file.as_deref(),
        );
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
        } else if unknowns > 0 || !inner.failed_evidence_attempts.is_empty() {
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
        } else {
            ("ok", NextAction::Done, None, None)
        };
        let active_agent_connections = self.active_agent_connections.load(Ordering::Acquire);
        let active_admin_connections = self.active_admin_connections.load(Ordering::Acquire);
        let max_admin_connections = limits.max_connections.max(8);
        let proj = self
            .config
            .credential_transport_projection(inner.credential.as_deref().map(|c| c.source_kind()));
        let mut data = json!({
            "health": status,
            "authority_uuid": auth.authority_uuid,
            "lifecycle": auth.lifecycle.as_str(),
            "binding_verified_this_boot": inner.binding_verified_this_boot,
            "continuity_verified": continuity_verified,
            "pause_reason": auth.pause_reason,
            "storage_fault": inner.storage_fault,
            "dispatch_seq": auth.dispatch_seq,
            "unresolved_attempts": unknowns,
            "active_senders": inner.active_senders.len(),
            "active_agent_connections": active_agent_connections,
            "active_admin_connections": active_admin_connections,
            "capacity": {
                "max_connections": limits.max_connections,
                "max_admin_connections": max_admin_connections,
                "max_unresolved_attempts": limits.max_unresolved_attempts,
                "unresolved_headroom": limits.max_unresolved_attempts.saturating_sub(unknowns),
                "work_keys": work_keys,
                "max_work_keys": limits.max_work_keys,
                "work_keys_remaining": limits.max_work_keys.saturating_sub(work_keys),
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
        let mut resp = IpcResponse::ok_with_next(status, next, data);
        resp.directive = directive;
        resp.retry_after = retry_after;
        resp
    }

    pub(super) fn op_inspect(&self, peer_uid: u32, work_key: &str) -> IpcResponse {
        let now_unix = now_unix_secs();
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let activity = inner.activity.summary(now_unix, &inner.traffic);
        let is_admin = self.peer_is_authorized_admin(peer_uid);
        match inner.store.inspect_work_agent(
            work_key,
            peer_uid,
            is_admin,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        ) {
            Ok(Some(insp)) => IpcResponse::ok_with_next(
                "ok",
                insp.next,
                json!({
                    "work": insp,
                    "request_activity": activity,
                }),
            ),
            Ok(None) => {
                IpcResponse::refused("not_found", format!("unknown work_key '{work_key}'"), None)
            }
            Err(e) => IpcResponse::uncertain("storage_error", e, None),
        }
    }

    pub(super) fn op_admin_inspect(&self, work_key: &str) -> IpcResponse {
        let now_unix = now_unix_secs();
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let activity = inner.activity.summary(now_unix, &inner.traffic);
        match inner.store.inspect_work_admin(
            work_key,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        ) {
            Ok(Some(insp)) => IpcResponse::ok_with_next(
                "ok",
                insp.next,
                json!({
                    "work": insp,
                    "request_activity": activity,
                }),
            ),
            Ok(None) => {
                IpcResponse::refused("not_found", format!("unknown work_key '{work_key}'"), None)
            }
            Err(e) => IpcResponse::uncertain("storage_error", e, None),
        }
    }

    pub(super) fn op_list(
        &self,
        caller_uid: u32,
        route_filter: Option<&str>,
        since_unix: Option<i64>,
        limit: usize,
        unresolved_only: bool,
    ) -> IpcResponse {
        if !(MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&limit) {
            return IpcResponse::refused(
                "invalid_request",
                format!("limit must be in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}, got {limit}"),
                None,
            );
        }
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let is_admin = self.peer_is_authorized_admin(caller_uid);
        match inner.store.list_works_for_caller(
            caller_uid,
            is_admin,
            route_filter,
            since_unix,
            limit,
            unresolved_only,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        ) {
            Ok(items) => IpcResponse::ok("ok", json!({ "works": items })),
            Err(e) => IpcResponse::uncertain("storage_error", e, None),
        }
    }
}
