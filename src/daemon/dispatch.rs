#![forbid(unsafe_code)]

use crate::binding::{LoadedCredential, credential_generation, load_credential};
use crate::daemon::outbound::{ContinuationSlotGuard, OutboundGate, TrafficOutcomeContext};
use crate::daemon::reconcile::{BindingError, BindingReady};
use crate::daemon::{CompiledRoute, DaemonInner, TargetDaemon};
use crate::ipc::{
    DEFAULT_IPC_TIMEOUT_SECS, IpcResponse, MAX_WAIT_SECS, NextAction, exit_code_for_disposition,
};
use crate::os::{now_unix_secs, random_uuid_v4, write_stderr_event_nonblocking};
use crate::policy_core::{
    VerificationPurposeCore, agent_mutation_allowed_on_approval_authority_core,
    authorize_approval_decision_core, drain_allows_new_admission, plan_mutation_entity,
};
use crate::route::{
    FieldThreshold, IdempotencyKeyInput, MAX_WORK_KEY_BYTES, MutationResponseOutcome, ResolveError,
    ResolvedRequest, RouteConfig, RouteKind, canonicalize_params_and_digest,
    derive_idempotency_key,
};
use crate::storage::{
    AdmissionDecision, AdmissionError, ApprovalConsumeOutcome, ApprovalCreateOutcome,
    ApprovalDenyOutcome, ApprovalStoreError, ApprovalWithdrawOutcome, ApprovedAdmissionRequest,
    AttemptRecord, AuthorityRow, DispatchPermit, EvidenceInput, FrozenRequest, LifecycleState,
    MAX_APPROVAL_REASON_BYTES, MAX_APPROVAL_ROW_BYTES, OrdinaryAdmissionRequest,
    PendingApprovalRequest, PhaseALookup, PhaseAWork, PhaseBApproval,
};
use crate::traffic::{ActivityCategory, BreakerState, claim_probe};
use crate::transport::{HttpRequestSpec, PreWireGateFn, TransportFault, TransportResult};
use crate::work::WorkDisposition;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use ureq::http::header::{CONTENT_TYPE, HeaderValue};

impl TargetDaemon {
    pub(super) fn mutation_continuation_deadline_ms(&self, start_mono: u64, wait_secs: u64) -> u64 {
        let req_ms = self.config.target.limits.request_timeout_ms;
        let budget = if wait_secs > 0 {
            wait_secs.saturating_mul(1_000).min(req_ms)
        } else {
            req_ms.min(DEFAULT_IPC_TIMEOUT_SECS.saturating_mul(1_000))
        };
        start_mono.saturating_add(budget)
    }

    pub(super) fn response_for_continuation_err(
        secs: u64,
        reason: String,
        work_key: Option<&str>,
    ) -> IpcResponse {
        let data = work_key.map(|wk| json!({ "work_key": wk }));
        match reason.as_str() {
            "shutting_down" => IpcResponse::deferred(
                "shutting_down",
                NextAction::RetrySameRequest,
                Some(1),
                "Daemon is shutting down; retry after restart.",
                data,
            ),
            "storage_fault" => {
                IpcResponse::uncertain("storage_fault", "storage fault latched", data)
            }
            _ => IpcResponse::pending(
                reason,
                secs,
                format!("Temporarily restricted; retry after {secs}s."),
                data,
            ),
        }
    }

    pub(super) fn response_for_resolve_error(err: ResolveError) -> IpcResponse {
        match err {
            ResolveError::InvalidRequest(msg) => IpcResponse::refused("invalid_request", msg, None),
            ResolveError::BodyBoundViolation(msg) => {
                IpcResponse::local_error("body_bound_violation", msg)
            }
            ResolveError::WorkKeyInvalidValue(msg) => {
                IpcResponse::local_error("work_key_invalid_value", msg)
            }
            ResolveError::WorkKeyMismatch { route } => IpcResponse::local_error_with_data(
                "work_key_mismatch",
                format!("work_key does not match work_key_template for route '{route}'"),
                Some(json!({ "route": route })),
            ),
        }
    }

    pub(super) fn prepare_mutation_admission_context(
        &self,
    ) -> Result<BindingReady, Box<IpcResponse>> {
        match self.ensure_binding_current(VerificationPurposeCore::Boot) {
            Ok(ready) => Ok(ready),
            Err(BindingError::Deferred(OutboundGate::ShuttingDown)) => {
                Err(Box::new(IpcResponse::deferred(
                    "shutting_down",
                    NextAction::RetrySameRequest,
                    Some(1),
                    "Daemon is shutting down; retry after restart reusing the same work_key.",
                    None,
                )))
            }
            Err(BindingError::Deferred(OutboundGate::Unbound)) => {
                Err(Box::new(IpcResponse::deferred(
                    "unbound",
                    NextAction::OperatorRequired,
                    None,
                    "Target is unbound; run `spent resume` to verify binding and activate.",
                    None,
                )))
            }
            Err(BindingError::Deferred(OutboundGate::Paused))
            | Err(BindingError::PausedDuringVerification) => Err(Box::new(IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                "Target is paused; review `spent health` and run `spent resume` when ready.",
                None,
            ))),
            Err(BindingError::Deferred(OutboundGate::BindingUnverified { retry_after })) => {
                Err(Box::new(IpcResponse::pending(
                    "binding_unverified",
                    retry_after,
                    "Binding verification in progress; retry with the same work_key.",
                    None,
                )))
            }
            Err(BindingError::CandidateSuperseded) => Err(Box::new(IpcResponse::pending(
                "binding_unverified",
                1,
                "Credential changed during verification; retry with the same work_key.",
                None,
            ))),
            Err(BindingError::TrafficRestricted { retry_after, .. }) => {
                Err(Box::new(IpcResponse::pending(
                    "traffic_restricted",
                    retry_after,
                    "Binding verification deferred by traffic policy; retry with the same work_key.",
                    None,
                )))
            }
            Err(BindingError::OriginMismatch)
            | Err(BindingError::Deferred(OutboundGate::OriginMismatch)) => {
                Err(Box::new(IpcResponse::deferred(
                    "paused",
                    NextAction::OperatorRequired,
                    None,
                    "Configured target.origin does not match pinned authority origin; target paused.",
                    None,
                )))
            }
            Err(BindingError::CredentialDrift) => Err(Box::new(IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                "Credential drift detected; target paused. Review `spent health` and run `spent resume`.",
                None,
            ))),
            Err(BindingError::CredentialUnreadable(e)) => Err(Box::new(IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                format!("Credential unreadable ({e}); target paused."),
                None,
            ))),
            Err(BindingError::PrincipalDrift) => Err(Box::new(IpcResponse::refused(
                "binding_verification_failed",
                "binding verification failed; target paused: remote_principal_changed",
                None,
            ))),
            Err(BindingError::VerificationFailed(e)) => Err(Box::new(IpcResponse::refused(
                "binding_verification_failed",
                format!("binding verification failed; target paused: {e}"),
                None,
            ))),
            Err(BindingError::Deferred(OutboundGate::StorageFault(f)))
            | Err(BindingError::StorageFault(f)) => {
                Err(Box::new(IpcResponse::uncertain("storage_fault", f, None)))
            }
            Err(BindingError::StorageError(e)) => {
                Err(Box::new(IpcResponse::uncertain("storage_error", e, None)))
            }
        }
    }

    pub(super) fn response_for_target_gated(
        status: String,
        detail: Option<String>,
        retry_after_secs: u64,
        work_key: Option<&str>,
        has_safe_probe_route: bool,
    ) -> IpcResponse {
        let mut data = serde_json::Map::new();
        if let Some(wk) = work_key {
            data.insert("work_key".into(), json!(wk));
        }
        if let Some(d) = detail {
            data.insert("detail".into(), json!(d));
        }
        let data_opt = (!data.is_empty()).then_some(Value::Object(data));
        match status.as_str() {
            "unbound" => IpcResponse::deferred(
                status,
                NextAction::OperatorRequired,
                None,
                "Target is unbound; run `spent resume` to verify binding and activate.",
                data_opt,
            ),
            "paused" => IpcResponse::deferred(
                status,
                NextAction::OperatorRequired,
                None,
                "Target is paused; review `spent health` and run `spent resume` when ready.",
                data_opt,
            ),
            "circuit_breaker_open" if !has_safe_probe_route => IpcResponse::deferred(
                status,
                NextAction::OperatorRequired,
                None,
                "Upstream circuit breaker is open on a mutation-only target; run `spent resume` to reset it.",
                data_opt,
            ),
            "max_unresolved_attempts_reached" => IpcResponse::deferred(
                status,
                NextAction::OperatorRequired,
                None,
                "Unresolved attempt limit reached; inspect `spent list --admin --unresolved` and reconcile before admitting new work.",
                data_opt,
            ),
            "max_work_keys_reached" => IpcResponse::deferred(
                status,
                NextAction::OperatorRequired,
                None,
                "Work key capacity limit reached; operator action required.",
                data_opt,
            ),
            "insufficient_free_disk_reserve" => IpcResponse::deferred(
                status,
                NextAction::OperatorRequired,
                None,
                "Insufficient free disk reserve; free disk space before admitting new work.",
                data_opt,
            ),
            _ => {
                let directive = match work_key {
                    Some(wk) => format!(
                        "Temporarily restricted; retry after {retry_after_secs}s reusing work_key '{wk}'."
                    ),
                    None => format!(
                        "Replacement deferred ({retry_after_secs}s); target temporarily restricted."
                    ),
                };
                IpcResponse::pending(status, retry_after_secs, directive, data_opt)
            }
        }
    }
}

struct EligibleExisting {
    work_id: String,
    current_revision: u32,
    latest_attempt_ref: Option<String>,
    binding_fp: String,
    intent_digest: String,
}

struct MutationCallContext<'a> {
    compiled: &'a CompiledRoute,
    caller_uid: u32,
    route_name: &'a str,
    work_key: &'a str,
    params_json: &'a str,
    wait_secs: u64,
    resolved: ResolvedRequest,
    sum_debit: i64,
    eligible_existing: Option<EligibleExisting>,
}

impl TargetDaemon {
    pub(super) fn check_admission_preconditions(
        &self,
        inner: &mut DaemonInner,
        shutdown_directive: impl FnOnce() -> String,
    ) -> Result<(i64, AuthorityRow), Box<IpcResponse>> {
        if !drain_allows_new_admission(self.is_draining()) {
            return Err(Box::new(IpcResponse::deferred(
                "shutting_down",
                NextAction::RetrySameRequest,
                Some(1),
                shutdown_directive(),
                None,
            )));
        }
        if let Some(ref fault) = inner.storage_fault {
            return Err(Box::new(IpcResponse::uncertain(
                "storage_fault",
                fault.clone(),
                None,
            )));
        }
        let effective_now = self
            .observe_effective_now(inner)
            .map_err(|e| Box::new(IpcResponse::uncertain("authority_error", e, None)))?;
        let auth = self.ensure_origin_matches_pinned(inner).map_err(|_| {
            Box::new(IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                "Configured target.origin does not match pinned authority origin; target paused.",
                None,
            ))
        })?;
        if let Some(disc) = Self::active_clock_discontinuity(&auth, inner) {
            return Err(Box::new(IpcResponse::refused(
                "clock_discontinuity",
                disc,
                None,
            )));
        }
        if auth.lifecycle == LifecycleState::Unbound {
            return Err(Box::new(IpcResponse::deferred(
                "unbound",
                NextAction::OperatorRequired,
                None,
                "Target is unbound; run `spent resume` to verify binding and activate.",
                None,
            )));
        }
        if auth.lifecycle == LifecycleState::Paused {
            return Err(Box::new(IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                "Target is paused; review `spent health` and run `spent resume` when ready.",
                None,
            )));
        }
        Ok((effective_now, auth))
    }

    fn enforce_agent_mutation_caller_allowed(
        &self,
        caller_uid: u32,
    ) -> Result<(), Box<IpcResponse>> {
        if self.config.has_approval_routes()
            && !agent_mutation_allowed_on_approval_authority_core(
                true,
                self.controller_uid,
                self.config.target.operator_uid,
                caller_uid,
            )
        {
            return Err(Box::new(IpcResponse::refused(
                "unauthorized",
                "controller and operator UIDs cannot submit agent mutations on an approval-bearing authority",
                None,
            )));
        }
        Ok(())
    }

    fn replayed_work_response(
        work_key: &str,
        disposition: WorkDisposition,
        attempt_ref: &str,
        revision: u32,
        receipt: Option<Value>,
        execution_id: Option<String>,
        execution_source: Option<String>,
    ) -> IpcResponse {
        IpcResponse::ok(json!({
            "work_key": work_key,
            "attempt_ref": attempt_ref,
            "revision": revision,
            "disposition": disposition.as_str(),
            "receipt": receipt,
            "execution_id": execution_id,
            "execution_source": execution_source,
            "replayed": true,
        }))
    }

    fn replayed_refusal_response(work_key: &str, attempt_ref: &str, revision: u32) -> IpcResponse {
        IpcResponse::refused(
            "upstream_refused",
            format!("work_key '{work_key}' was permanently refused by upstream"),
            Some(json!({
                "work_key": work_key,
                "attempt_ref": attempt_ref,
                "revision": revision,
                "disposition": "http_refusal_validated",
                "http_status": 402,
                "replayed": true,
            })),
        )
    }

    fn approval_tombstone_response(state: &str, approval_ref: &str, work_key: &str) -> IpcResponse {
        let code = if state == "withdrawn" {
            "approval_withdrawn"
        } else {
            "approval_denied"
        };
        IpcResponse::refused(
            code,
            format!("request for work_key '{work_key}' was permanently {state}"),
            Some(json!({
                "approval_ref": approval_ref,
                "work_key": work_key,
                "state": state,
            })),
        )
    }

    fn approval_pending_response(
        directive: String,
        approval_ref: &str,
        work_key: &str,
        route_name: &str,
        expires_at_unix: i64,
    ) -> IpcResponse {
        IpcResponse::deferred(
            "approval_pending",
            NextAction::Inspect,
            None,
            directive,
            Some(json!({
                "approval_ref": approval_ref,
                "work_key": work_key,
                "route": route_name,
                "expires_at_unix": expires_at_unix,
            })),
        )
    }

    pub(super) fn op_call(
        self: &Arc<Self>,
        caller_uid: u32,
        route_name: &str,
        work_key: Option<&str>,
        params_json: &str,
        wait_secs: u64,
    ) -> IpcResponse {
        if wait_secs > MAX_WAIT_SECS {
            return IpcResponse::refused(
                "invalid_request",
                format!("wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"),
                None,
            );
        }

        let Some(work_key) = work_key else {
            let Some(compiled) = self.runtime_cache.routes.get(route_name) else {
                return IpcResponse::refused(
                    "unknown_route",
                    format!("undeclared route '{route_name}'; run `spent capabilities`"),
                    None,
                );
            };
            if compiled.config.kind == RouteKind::Mutation {
                if let Err(resp) = self.enforce_agent_mutation_caller_allowed(caller_uid) {
                    return *resp;
                }
                return IpcResponse::refused(
                    "invalid_request",
                    "mutation routes require --work-key",
                    None,
                );
            }
            return self.execute_read_route(compiled, params_json);
        };

        if let Err(resp) = self.enforce_agent_mutation_caller_allowed(caller_uid) {
            return *resp;
        }
        if self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            return IpcResponse::refused(
                "custody_violation",
                "multi-account custody validation failed",
                None,
            );
        }
        if work_key.trim().is_empty() || work_key.len() > MAX_WORK_KEY_BYTES {
            return IpcResponse::refused(
                "invalid_request",
                "work_key must be 1..=256 non-blank UTF-8 bytes",
                None,
            );
        }

        let (parsed_params, canonical_params, params_digest) =
            match canonicalize_params_and_digest(params_json.as_bytes()) {
                Ok(v) => v,
                Err(e) => {
                    let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Err(resp) = Self::reject_if_input_echoes_secret(
                        inner.credential.as_deref(),
                        &[work_key],
                        Some(params_json),
                    ) {
                        return *resp;
                    }
                    return IpcResponse::refused("invalid_request", e, None);
                }
            };

        let (phase_a, phase_b_opt) = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.storage_fault {
                return IpcResponse::uncertain("storage_fault", fault.clone(), None);
            }
            if let Err(resp) = Self::reject_if_input_echoes_secret(
                inner.credential.as_deref(),
                &[work_key],
                Some(params_json),
            ) {
                return *resp;
            }
            let pa = match inner.store.inspect_work_phase_a(PhaseALookup {
                work_key,
                caller_uid,
                route: route_name,
                params_digest: &params_digest,
                limits: &self.config.target.limits,
                failed_evidence_attempts: &inner.failed_evidence_attempts,
            }) {
                Ok(v) => v,
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            let pb = if matches!(pa, PhaseAWork::Unseen | PhaseAWork::Eligible { .. }) {
                let auth = match inner.store.load_authority() {
                    Ok(a) => a,
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                };
                let eff_now = self.current_effective_now(&inner, auth.clock_high_water_unix);
                match inner.store.lookup_approval_phase_b(
                    work_key,
                    caller_uid,
                    route_name,
                    &params_digest,
                    eff_now,
                ) {
                    Ok(v) => Some(v),
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                }
            } else {
                None
            };
            (pa, pb)
        };

        let eligible_existing = match phase_a {
            PhaseAWork::Unseen => None,
            PhaseAWork::Unauthorized => {
                return IpcResponse::refused(
                    "unauthorized",
                    "work_key belongs to a different caller",
                    None,
                );
            }
            PhaseAWork::WorkBindingConflict(msg) => {
                return IpcResponse::refused("work_binding_conflict", msg, None);
            }
            PhaseAWork::Settled {
                disposition,
                attempt_ref,
                revision,
                receipt,
                execution_id,
                execution_source,
            } => {
                return Self::replayed_work_response(
                    work_key,
                    disposition,
                    &attempt_ref,
                    revision,
                    receipt,
                    execution_id,
                    execution_source,
                );
            }
            PhaseAWork::Refused {
                attempt_ref,
                revision,
            } => {
                return Self::replayed_refusal_response(work_key, &attempt_ref, revision);
            }
            PhaseAWork::InFlight {
                attempt_ref,
                revision,
            } => {
                if wait_secs > 0
                    && let Some(ref att) = attempt_ref
                {
                    return self.wait_for_attempt_settlement(work_key, att, wait_secs, true);
                }
                return self.response_for_disposition_summary(
                    work_key,
                    WorkDisposition::InFlight,
                    attempt_ref,
                    revision,
                );
            }
            PhaseAWork::Blocked {
                disposition,
                attempt_ref,
                revision,
            } => {
                return self.response_for_disposition_summary(
                    work_key,
                    disposition,
                    attempt_ref,
                    revision,
                );
            }
            PhaseAWork::Eligible {
                work_id,
                current_revision,
                latest_attempt_ref,
                binding_fp,
                intent_digest,
            } => Some(EligibleExisting {
                work_id,
                current_revision,
                latest_attempt_ref,
                binding_fp,
                intent_digest,
            }),
        };

        if let Some(phase_b) = phase_b_opt {
            match phase_b {
                PhaseBApproval::None | PhaseBApproval::Replaceable => {}
                PhaseBApproval::Unauthorized => {
                    return IpcResponse::refused(
                        "unauthorized",
                        "work_key belongs to a different caller",
                        None,
                    );
                }
                PhaseBApproval::WorkBindingConflict(msg) => {
                    return IpcResponse::refused("work_binding_conflict", msg, None);
                }
                PhaseBApproval::ExistingPending {
                    approval_ref,
                    expires_at_unix,
                } => {
                    return Self::approval_pending_response(
                        format!("Request is awaiting operator approval ({approval_ref})."),
                        &approval_ref,
                        work_key,
                        route_name,
                        expires_at_unix,
                    );
                }
                PhaseBApproval::Tombstoned {
                    state,
                    approval_ref,
                } => {
                    return Self::approval_tombstone_response(&state, &approval_ref, work_key);
                }
            }
        }

        let Some(compiled) = self.runtime_cache.routes.get(route_name) else {
            return IpcResponse::refused(
                "unknown_route",
                format!("undeclared route '{route_name}'; run `spent capabilities`"),
                None,
            );
        };
        let route = &compiled.config;
        if route.kind == RouteKind::Read {
            return IpcResponse::refused(
                "invalid_request",
                "read routes do not accept work_key",
                None,
            );
        }

        let precompiled = compiled.precompiled_selectors();
        let resolved = match route.resolve_parsed_request(
            parsed_params,
            canonical_params,
            params_digest,
            &precompiled,
        ) {
            Ok(r) => r,
            Err(e) => return Self::response_for_resolve_error(e),
        };
        if let Err(e) = route.validate_work_key_compiled(
            route_name,
            work_key,
            &resolved,
            compiled.work_key_parts.as_deref(),
        ) {
            return Self::response_for_resolve_error(e);
        }
        let sum_debit = match self.config.extract_sum_debit(route, &resolved) {
            Ok(d) => d,
            Err(e) => return Self::response_for_resolve_error(e),
        };
        let approval_req = match route.evaluate_approval(&resolved) {
            Ok(v) => v,
            Err(e) => return Self::response_for_resolve_error(e),
        };

        let ctx = MutationCallContext {
            compiled,
            caller_uid,
            route_name,
            work_key,
            params_json,
            wait_secs,
            resolved,
            sum_debit,
            eligible_existing,
        };
        if let Some((ttl_secs, threshold)) = approval_req {
            return self.op_call_create_approval(ctx, ttl_secs, threshold);
        }

        self.op_call_admit_ordinary(ctx)
    }

    fn op_call_create_approval(
        self: &Arc<Self>,
        ctx: MutationCallContext<'_>,
        ttl_secs: u64,
        threshold: Option<FieldThreshold>,
    ) -> IpcResponse {
        let MutationCallContext {
            compiled,
            caller_uid,
            route_name,
            work_key,
            params_json,
            wait_secs,
            resolved,
            sum_debit,
            eligible_existing,
        } = ctx;
        let route = &compiled.config;
        if self.verify_live_multi_account_custody().is_err() {
            return IpcResponse::refused(
                "unauthorized",
                "approval enqueue requires verified multi-account custody",
                None,
            );
        }
        let outcome = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (effective_now, auth) = match self.check_admission_preconditions(&mut inner, || {
                format!(
                    "Daemon is shutting down; retry after restart reusing work_key '{work_key}'."
                )
            }) {
                Ok(v) => v,
                Err(resp) => return *resp,
            };
            let Some(binding_fp) = auth.binding_fp.clone() else {
                return IpcResponse::deferred(
                    "binding_unverified",
                    NextAction::OperatorRequired,
                    None,
                    "Target binding is not verified for this boot; run `spent resume` to verify binding.",
                    None,
                );
            };
            if inner.binding_probe.is_some() {
                return IpcResponse::pending(
                    "binding_unverified",
                    1,
                    "Target binding verification is in progress; retry reusing the same work_key.",
                    None,
                );
            }
            if !inner.binding_verified_this_boot
                || credential_generation(&inner.credential) != auth.credential_fp
            {
                return IpcResponse::deferred(
                    "binding_unverified",
                    NextAction::OperatorRequired,
                    None,
                    "Target binding is not verified for this boot; run `spent resume` to verify binding.",
                    None,
                );
            }
            if let Err(resp) = Self::reject_if_input_echoes_secret(
                inner.credential.as_deref(),
                &[work_key],
                Some(params_json),
            ) {
                return *resp;
            }
            let (work_id, revision_u32, prior_attempt_ref) = match &eligible_existing {
                Some(ex) => (
                    ex.work_id.clone(),
                    ex.current_revision,
                    ex.latest_attempt_ref.clone(),
                ),
                None => {
                    let wid = match random_uuid_v4() {
                        Ok(u) => format!("wrk-{u}"),
                        Err(e) => {
                            return IpcResponse::uncertain(
                                "authority_error",
                                format!("entropy: {e}"),
                                None,
                            );
                        }
                    };
                    (wid, 0, None)
                }
            };
            let canonical_params = resolved.canonical_params.clone();
            let idem_key = route.idempotency_key_header.as_ref().map(|_| {
                derive_idempotency_key(IdempotencyKeyInput {
                    authority_uuid: &auth.authority_uuid,
                    work_id: &work_id,
                    revision: revision_u32,
                })
            });
            let projection = self.config.project_request(route, &resolved, idem_key);
            let prepared = match route.prepare_from_resolved(
                route_name,
                &binding_fp,
                &self.config.target.headers,
                resolved,
                Some(&compiled.snapshot_json),
            ) {
                Ok(p) => p,
                Err(e) => return IpcResponse::refused("invalid_request", e, None),
            };
            if let Some(ref ex) = eligible_existing
                && (ex.binding_fp != binding_fp || ex.intent_digest != prepared.intent_digest)
            {
                return IpcResponse::refused(
                    "work_intent_mismatch",
                    format!(
                        "current route projection for work_key '{work_key}' no longer matches the prior revision's intent"
                    ),
                    None,
                );
            }
            let frozen = FrozenRequest {
                work_id,
                revision: i64::from(revision_u32),
                prior_attempt_ref,
                binding_fp: binding_fp.clone(),
                credential_fp: auth.credential_fp.clone(),
                intent_digest: prepared.intent_digest.clone(),
                sum_debit,
                threshold,
                canonical_params,
                projection,
            };
            let failed_set = inner.failed_evidence_attempts.clone();
            let reconciling = inner.active_reconciliations.clone();
            match inner
                .store
                .create_or_reuse_pending_approval(PendingApprovalRequest {
                    work_key,
                    route: route_name,
                    caller_uid,
                    params_digest: &prepared.params_digest,
                    policy_digest: &self.runtime_cache.policy_digest,
                    binding_fp: &binding_fp,
                    credential_fp: &auth.credential_fp,
                    allowance: self.allowance_limits(),
                    ttl_secs,
                    effective_now,
                    frozen: &frozen,
                    limits: &self.config.target.limits,
                    failed_evidence_attempts: &failed_set,
                    reconciling_works: &reconciling,
                }) {
                Ok(out) => out,
                Err(ApprovalStoreError::StorageFault(e)) => {
                    self.latch_fault(&mut inner, format!("approval_create_storage_fault:{e}"));
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
                Err(ApprovalStoreError::PostCommitUncertain(e)) => {
                    self.latch_fault(&mut inner, format!("approval_create_post_commit:{e}"));
                    return IpcResponse::uncertain("authority_error", e, None);
                }
            }
        };

        match outcome {
            ApprovalCreateOutcome::Created {
                approval_ref,
                expires_at_unix,
            } => {
                write_stderr_event_nonblocking(&format!(
                    "spent event=approval_pending approval_ref={approval_ref} route={route_name} expires_at_unix={expires_at_unix}\n"
                ));
                Self::approval_pending_response(
                    format!("Operator approval required ({approval_ref})."),
                    &approval_ref,
                    work_key,
                    route_name,
                    expires_at_unix,
                )
            }
            ApprovalCreateOutcome::Reused {
                approval_ref,
                expires_at_unix,
            } => Self::approval_pending_response(
                format!("Request is awaiting operator approval ({approval_ref})."),
                &approval_ref,
                work_key,
                route_name,
                expires_at_unix,
            ),
            ApprovalCreateOutcome::Unauthorized => IpcResponse::refused(
                "unauthorized",
                "work_key belongs to a different caller",
                None,
            ),
            ApprovalCreateOutcome::WorkBindingConflict(msg) => {
                IpcResponse::refused("work_binding_conflict", msg, None)
            }
            ApprovalCreateOutcome::WorkIntentMismatch(msg) => {
                IpcResponse::refused("work_intent_mismatch", msg, None)
            }
            ApprovalCreateOutcome::Tombstoned {
                state,
                approval_ref,
            } => Self::approval_tombstone_response(&state, &approval_ref, work_key),
            ApprovalCreateOutcome::ReplayedWork {
                disposition,
                attempt_ref,
                revision,
                receipt,
                execution_id,
                execution_source,
            } => Self::replayed_work_response(
                work_key,
                disposition,
                &attempt_ref,
                revision,
                receipt,
                execution_id,
                execution_source,
            ),
            ApprovalCreateOutcome::ReplayedRefusal {
                attempt_ref,
                revision,
            } => Self::replayed_refusal_response(work_key, &attempt_ref, revision),
            ApprovalCreateOutcome::BlockedWork {
                disposition,
                attempt_ref,
                revision,
            } => {
                if disposition == WorkDisposition::InFlight
                    && wait_secs > 0
                    && let Some(ref att) = attempt_ref
                {
                    return self.wait_for_attempt_settlement(work_key, att, wait_secs, true);
                }
                self.response_for_disposition_summary(work_key, disposition, attempt_ref, revision)
            }
            ApprovalCreateOutcome::AllowanceExceeded { status, detail } => {
                IpcResponse::refused(status, detail, Some(json!({ "work_key": work_key })))
            }
            ApprovalCreateOutcome::TargetGated {
                status,
                detail,
                retry_after_secs,
            } => Self::response_for_target_gated(
                status,
                detail,
                retry_after_secs,
                Some(work_key),
                self.config.has_safe_probe_route(),
            ),
            ApprovalCreateOutcome::ClockDiscontinuity(disc) => {
                IpcResponse::refused("clock_discontinuity", disc, None)
            }
            ApprovalCreateOutcome::CapacityExceeded => IpcResponse::refused(
                "approval_capacity_exceeded",
                "pending or retained approval capacity exceeded; operator review required",
                Some(json!({ "work_key": work_key })),
            ),
            ApprovalCreateOutcome::RequestTooLarge => IpcResponse::local_error(
                "approval_request_too_large",
                format!("frozen approval payload exceeds maximum {MAX_APPROVAL_ROW_BYTES} bytes"),
            ),
        }
    }

    fn op_call_admit_ordinary(self: &Arc<Self>, ctx: MutationCallContext<'_>) -> IpcResponse {
        let call_start_mono = self.mono_ms();
        let MutationCallContext {
            compiled,
            caller_uid,
            route_name,
            work_key,
            params_json,
            wait_secs,
            resolved,
            sum_debit,
            eligible_existing,
        } = ctx;
        let call_deadline = Instant::now() + Duration::from_secs(wait_secs.min(MAX_WAIT_SECS));
        let route = &compiled.config;
        if self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            return IpcResponse::refused(
                "custody_violation",
                "multi-account custody validation failed",
                None,
            );
        }
        let ready = match self.prepare_mutation_admission_context() {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let binding_fp = ready.binding_fp;
        let cred_opt = ready.credential;
        let expected_epoch = ready.epoch;
        let mut continuation_slot = if ready.probed && self.config.target.limits.min_spacing_ms > 0
        {
            match self.wait_for_continuation_slot(
                false,
                self.mutation_continuation_deadline_ms(call_start_mono, wait_secs),
            ) {
                Ok(slot) => slot,
                Err((secs, reason)) => {
                    return Self::response_for_continuation_err(secs, reason, Some(work_key));
                }
            }
        } else {
            None
        };
        if let Err(resp) =
            Self::reject_if_input_echoes_secret(cred_opt.as_deref(), &[work_key], Some(params_json))
        {
            return *resp;
        }

        let prepared = match route.prepare_from_resolved(
            route_name,
            &binding_fp,
            &self.config.target.headers,
            resolved,
            Some(&compiled.snapshot_json),
        ) {
            Ok(p) => p,
            Err(e) => return IpcResponse::refused("invalid_request", e, None),
        };

        if let Some(ref ex) = eligible_existing
            && (ex.binding_fp != binding_fp || ex.intent_digest != prepared.intent_digest)
        {
            return IpcResponse::refused(
                "work_intent_mismatch",
                format!(
                    "current route projection for work_key '{work_key}' no longer matches the prior revision's intent"
                ),
                None,
            );
        }

        let (admission, admitted_cred, admitted_slot_ms) = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (effective_now, auth) = match self.check_admission_preconditions(&mut inner, || {
                format!(
                    "Daemon is shutting down; retry after restart reusing work_key '{work_key}'."
                )
            }) {
                Ok(v) => v,
                Err(resp) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    return *resp;
                }
            };
            if inner.binding_epoch != expected_epoch
                || !inner.binding_verified_this_boot
                || inner.binding_probe.is_some()
                || auth.binding_fp.as_deref() != Some(binding_fp.as_str())
                || credential_generation(&inner.credential) != auth.credential_fp
            {
                if let Some(slot) = continuation_slot.take() {
                    slot.consume_under_lock(&mut inner);
                }
                return IpcResponse::pending(
                    "binding_unverified",
                    1,
                    format!(
                        "Binding or credential state changed before admission; retry reusing work_key '{work_key}'."
                    ),
                    None,
                );
            }
            inner.activity.record_logical(ActivityCategory::Mutation);
            let now_mono = self.mono_ms();
            let ticket = continuation_slot
                .as_ref()
                .map(ContinuationSlotGuard::ticket);
            let traffic_deferral = inner
                .traffic
                .check_dispatch_deferral_with_ticket(false, now_unix_secs(), now_mono, ticket)
                .or_else(|| {
                    (!inner.binding_verified_this_boot).then(|| (1, "binding_unverified".into()))
                });
            let active_senders_at_limit =
                inner.active_senders.len() >= self.config.target.limits.max_connections;
            let reconciling = inner.active_reconciliations.clone();
            let prev_bucket = inner.store.work_action_bucket_by_key(
                work_key,
                &self.config.target.limits,
                &inner.failed_evidence_attempts,
            );
            match inner
                .store
                .admit_ordinary_mutation(OrdinaryAdmissionRequest {
                    work_key,
                    caller_uid,
                    effective_now,
                    binding_fp: &binding_fp,
                    policy_digest: &self.runtime_cache.policy_digest,
                    allowance: self.allowance_limits(),
                    sum_debit,
                    prepared: &prepared,
                    route,
                    limits: &self.config.target.limits,
                    traffic_deferral,
                    active_senders_at_limit,
                    reconciling_works: &reconciling,
                }) {
                Ok(dec) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    let (captured_cred, slot_ms) = if let AdmissionDecision::Admitted {
                        ref permit,
                        ref work_id,
                    } = dec
                    {
                        let slot_ms = self.mono_ms();
                        inner.traffic.last_dispatch_mono_ms = Some(
                            inner
                                .traffic
                                .last_dispatch_mono_ms
                                .map_or(slot_ms, |prev| prev.max(slot_ms)),
                        );
                        self.sync_work_action_bucket_by_id(&mut inner, work_id, prev_bucket);
                        inner
                            .active_senders
                            .insert(permit.attempt().attempt_ref.clone(), work_id.clone());
                        (inner.credential.clone(), slot_ms)
                    } else {
                        if matches!(dec, AdmissionDecision::TargetGated { .. }) {
                            inner.activity.record_deferred(ActivityCategory::Mutation);
                        }
                        (None, 0)
                    };
                    (dec, captured_cred, slot_ms)
                }
                Err(AdmissionError::PostCommitWitnessFailed {
                    attempt_ref,
                    message,
                }) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    inner.failed_evidence_attempts.insert(attempt_ref);
                    self.latch_fault(&mut inner, format!("admission_authority_error:{message}"));
                    let _ = self.recompute_work_action_counts(&mut inner);
                    return IpcResponse::uncertain("authority_error", message, None);
                }
                Err(AdmissionError::PreCommit(e)) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    self.latch_fault(&mut inner, format!("admission_authority_error:{e}"));
                    return IpcResponse::uncertain("authority_error", e, None);
                }
            }
        };

        match admission {
            AdmissionDecision::Unauthorized => IpcResponse::refused(
                "unauthorized",
                "work_key belongs to a different caller",
                None,
            ),
            AdmissionDecision::WorkBindingConflict(msg) => {
                IpcResponse::refused("work_binding_conflict", msg, None)
            }
            AdmissionDecision::WorkIntentMismatch(msg) => {
                IpcResponse::refused("work_intent_mismatch", msg, None)
            }
            AdmissionDecision::Tombstoned {
                state,
                approval_ref,
            } => Self::approval_tombstone_response(&state, &approval_ref, work_key),
            AdmissionDecision::ClockDiscontinuity(disc) => {
                IpcResponse::refused("clock_discontinuity", disc, None)
            }
            AdmissionDecision::AllowanceExceeded { status, detail } => {
                IpcResponse::refused(status, detail, Some(json!({ "work_key": work_key })))
            }
            AdmissionDecision::ReplayedSuccess {
                disposition,
                attempt,
            } => {
                let receipt = match attempt.receipt_json.as_deref() {
                    Some(s) => match serde_json::from_str::<Value>(s) {
                        Ok(v) => Some(v),
                        Err(e) => {
                            return IpcResponse::uncertain(
                                "storage_error",
                                format!("corrupt stored receipt JSON: {e}"),
                                Some(
                                    json!({ "work_key": work_key, "attempt_ref": attempt.attempt_ref }),
                                ),
                            );
                        }
                    },
                    None => None,
                };
                Self::replayed_work_response(
                    work_key,
                    disposition,
                    &attempt.attempt_ref,
                    attempt.revision,
                    receipt,
                    attempt.execution_id,
                    attempt.execution_source,
                )
            }
            AdmissionDecision::ReplayedRefusal { attempt } => {
                Self::replayed_refusal_response(work_key, &attempt.attempt_ref, attempt.revision)
            }
            AdmissionDecision::BlockedDisposition {
                disposition,
                latest_attempt,
            } => {
                if disposition == WorkDisposition::InFlight
                    && wait_secs > 0
                    && let Some(att) = &latest_attempt
                {
                    return self.wait_for_attempt_settlement_until(
                        work_key,
                        &att.attempt_ref,
                        call_deadline,
                        true,
                    );
                }
                self.response_for_disposition(work_key, disposition, latest_attempt)
            }
            AdmissionDecision::TargetGated {
                status,
                detail,
                retry_after_secs,
            } => Self::response_for_target_gated(
                status,
                detail,
                retry_after_secs,
                Some(work_key),
                self.config.has_safe_probe_route(),
            ),
            AdmissionDecision::Admitted { permit, .. } => {
                let att_ref = permit.attempt().attempt_ref.clone();
                let revision = permit.attempt().revision;
                let expected_cred_gen = credential_generation(&admitted_cred);
                self.spawn_mutation_sender(
                    permit,
                    Arc::clone(route),
                    admitted_cred,
                    prepared.wire_body,
                    expected_epoch,
                    expected_cred_gen,
                    false,
                    admitted_slot_ms,
                );
                if wait_secs > 0 {
                    self.wait_for_attempt_settlement_until(work_key, &att_ref, call_deadline, false)
                } else {
                    IpcResponse::pending(
                        "in_flight",
                        1,
                        "Mutation admitted; use `spent inspect` to check settlement.",
                        Some(json!({
                            "work_key": work_key,
                            "attempt_ref": att_ref,
                            "revision": revision,
                            "disposition": "in_flight",
                            "replayed": false,
                        })),
                    )
                }
            }
        }
    }

    pub(super) fn op_withdraw(
        self: &Arc<Self>,
        caller_uid: u32,
        work_key: &str,
        approval_ref: &str,
    ) -> IpcResponse {
        if let Err(resp) = self.enforce_agent_mutation_caller_allowed(caller_uid) {
            return *resp;
        }
        if self.custody.is_isolated_multi_account()
            && self.verify_live_multi_account_custody().is_err()
        {
            return IpcResponse::refused(
                "custody_violation",
                "multi-account custody validation failed",
                None,
            );
        }
        if work_key.trim().is_empty() || work_key.len() > MAX_WORK_KEY_BYTES {
            return IpcResponse::refused(
                "invalid_request",
                "work_key must be 1..=256 non-blank UTF-8 bytes",
                None,
            );
        }
        if approval_ref.trim().is_empty() || approval_ref.len() > 128 {
            return IpcResponse::refused(
                "approval_not_found",
                format!("unknown approval_ref '{approval_ref}'"),
                None,
            );
        }
        let outcome = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.storage_fault {
                return IpcResponse::uncertain("storage_fault", fault.clone(), None);
            }
            let echo_cred = match self.resolve_echo_credential(&inner) {
                Ok(c) => c,
                Err(e) => {
                    return IpcResponse::refused(
                        "credential_unreadable",
                        format!("cannot verify credential echo policy for withdraw: {e}"),
                        None,
                    );
                }
            };
            if let Err(resp) = Self::reject_if_input_echoes_secret(
                echo_cred.as_deref(),
                &[work_key, approval_ref],
                None,
            ) {
                return *resp;
            }
            let effective_now = match self.observe_effective_now(&mut inner) {
                Ok(t) => t,
                Err(e) => return IpcResponse::uncertain("authority_error", e, None),
            };
            let auth = match inner.store.load_authority() {
                Ok(a) => a,
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            if let Some(disc) = Self::active_clock_discontinuity(&auth, &inner) {
                return IpcResponse::refused("clock_discontinuity", disc, None);
            }
            match inner
                .store
                .withdraw_approval(work_key, approval_ref, caller_uid, effective_now)
            {
                Ok(o) => o,
                Err(ApprovalStoreError::StorageFault(e)) => {
                    self.latch_fault(&mut inner, format!("approval_withdraw_storage_fault:{e}"));
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
                Err(ApprovalStoreError::PostCommitUncertain(e)) => {
                    self.latch_fault(&mut inner, format!("approval_withdraw_post_commit:{e}"));
                    return IpcResponse::uncertain("authority_error", e, None);
                }
            }
        };

        match outcome {
            ApprovalWithdrawOutcome::Withdrawn {
                approval_ref,
                work_key,
                seal_seq,
            } => IpcResponse::ok(json!({
                "approval_ref": approval_ref,
                "work_key": work_key,
                "state": "withdrawn",
                "seal_seq": seal_seq,
            })),
            ApprovalWithdrawOutcome::AlreadyWithdrawn {
                approval_ref,
                work_key,
            } => IpcResponse::ok(json!({
                "approval_ref": approval_ref,
                "work_key": work_key,
                "state": "withdrawn",
            })),
            ApprovalWithdrawOutcome::WorkAlreadyAdmitted { work_key } => IpcResponse::refused(
                "withdraw_refused",
                format!("work_key '{work_key}' was already admitted and cannot be withdrawn"),
                Some(json!({ "work_key": work_key })),
            ),
            ApprovalWithdrawOutcome::AlreadyDenied { work_key } => IpcResponse::refused(
                "approval_denied",
                format!("work_key '{work_key}' was permanently denied"),
                Some(json!({ "work_key": work_key })),
            ),
            ApprovalWithdrawOutcome::AlreadyConsumed {
                approval_ref,
                work_key,
                attempt_ref,
            } => IpcResponse::refused(
                "approval_consumed",
                format!("approval '{approval_ref}' was already consumed"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                    "attempt_ref": attempt_ref,
                })),
            ),
            ApprovalWithdrawOutcome::Expired { work_key } => IpcResponse::refused(
                "approval_expired",
                format!("approval '{approval_ref}' expired"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalWithdrawOutcome::Invalidated { work_key } => IpcResponse::refused(
                "approval_invalidated",
                format!("approval '{approval_ref}' was invalidated"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalWithdrawOutcome::NotFound => IpcResponse::refused(
                "approval_not_found",
                format!("unknown approval_ref '{approval_ref}' for work_key '{work_key}'"),
                None,
            ),
            ApprovalWithdrawOutcome::Unauthorized => IpcResponse::refused(
                "unauthorized",
                "work_key belongs to a different caller",
                None,
            ),
            ApprovalWithdrawOutcome::ClockDiscontinuity(disc) => {
                IpcResponse::refused("clock_discontinuity", disc, None)
            }
        }
    }

    pub(super) fn op_approve(
        self: &Arc<Self>,
        peer_uid: u32,
        approval_ref: &str,
        confirm: bool,
        wait_secs: u64,
    ) -> IpcResponse {
        let call_start_mono = self.mono_ms();
        if !confirm {
            return IpcResponse::local_error("invalid_arguments", "approve requires --confirm");
        }
        if wait_secs > MAX_WAIT_SECS {
            return IpcResponse::refused(
                "invalid_request",
                format!("wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"),
                None,
            );
        }
        if approval_ref.trim().is_empty() || approval_ref.len() > 128 {
            return IpcResponse::refused(
                "approval_not_found",
                format!("unknown approval_ref '{approval_ref}'"),
                None,
            );
        }
        let multi_custody = self.verify_live_multi_account_custody().is_ok();
        if !multi_custody
            || !self
                .config
                .target
                .operator_uid
                .is_some_and(|op| op != 0 && op == peer_uid)
        {
            return IpcResponse::refused(
                "unauthorized",
                "approve requires configured non-zero target.operator_uid under multi-account custody",
                None,
            );
        }

        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.storage_fault {
                return IpcResponse::uncertain("storage_fault", fault.clone(), None);
            }
            if let Err(e) = self.observe_effective_now(&mut inner) {
                return IpcResponse::uncertain("authority_error", e, None);
            }
            let auth = match inner.store.load_authority() {
                Ok(a) => a,
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            if let Some(disc) = Self::active_clock_discontinuity(&auth, &inner) {
                return IpcResponse::refused("clock_discontinuity", disc, None);
            }
        }

        let call_deadline = Instant::now() + Duration::from_secs(wait_secs.min(MAX_WAIT_SECS));
        let ready = match self.prepare_mutation_admission_context() {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let binding_fp = ready.binding_fp;
        let expected_epoch = ready.epoch;
        let mut continuation_slot = if ready.probed && self.config.target.limits.min_spacing_ms > 0
        {
            match self.wait_for_continuation_slot(
                false,
                self.mutation_continuation_deadline_ms(call_start_mono, wait_secs),
            ) {
                Ok(slot) => slot,
                Err((secs, reason)) => {
                    return Self::response_for_continuation_err(secs, reason, None);
                }
            }
        } else {
            None
        };

        let (outcome, admitted_cred, expected_cred_gen, admitted_slot_ms) = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (effective_now, auth) = match self.check_admission_preconditions(&mut inner, || {
                "Daemon is shutting down; approval not consumed.".to_owned()
            }) {
                Ok(v) => v,
                Err(resp) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    return *resp;
                }
            };
            let live_cred_gen = credential_generation(&inner.credential);
            if inner.binding_epoch != expected_epoch
                || !inner.binding_verified_this_boot
                || inner.binding_probe.is_some()
                || auth.binding_fp.as_deref() != Some(binding_fp.as_str())
                || live_cred_gen != auth.credential_fp
            {
                if let Some(slot) = continuation_slot.take() {
                    slot.consume_under_lock(&mut inner);
                }
                return IpcResponse::pending(
                    "binding_unverified",
                    1,
                    "Binding or credential state changed before approval admission; retry.",
                    None,
                );
            }
            inner.activity.record_logical(ActivityCategory::Mutation);
            let now_mono = self.mono_ms();
            let ticket = continuation_slot
                .as_ref()
                .map(ContinuationSlotGuard::ticket);
            let traffic_deferral = inner
                .traffic
                .check_dispatch_deferral_with_ticket(false, now_unix_secs(), now_mono, ticket)
                .or_else(|| {
                    (!inner.binding_verified_this_boot).then(|| (1, "binding_unverified".into()))
                });
            let active_senders_at_limit =
                inner.active_senders.len() >= self.config.target.limits.max_connections;
            let reconciling = inner.active_reconciliations.clone();
            let failed_set = inner.failed_evidence_attempts.clone();
            let prev_bucket = inner.store.work_action_bucket_by_approval_ref(
                approval_ref,
                &self.config.target.limits,
                &failed_set,
            );

            let authority_uuid = self.runtime_cache.authority_uuid.clone();
            let live_bfp_clone = binding_fp.clone();
            let res = inner.store.admit_approved_mutation(
                ApprovedAdmissionRequest {
                    approval_ref,
                    operator_uid: peer_uid,
                    configured_operator_uid: self.config.target.operator_uid,
                    effective_now,
                    live_binding_fp: &binding_fp,
                    live_credential_fp: &live_cred_gen,
                    loaded_policy_digest: &self.runtime_cache.policy_digest,
                    allowance: self.allowance_limits(),
                    limits: &self.config.target.limits,
                    traffic_deferral,
                    active_senders_at_limit,
                    reconciling_works: &reconciling,
                    failed_evidence_attempts: &failed_set,
                },
                |row, frozen| {
                    if !authorize_approval_decision_core(
                        self.config.target.operator_uid,
                        peer_uid,
                        row.caller_uid,
                        multi_custody,
                        multi_custody,
                    ) {
                        return Ok(None);
                    }
                    let Some(compiled) = self.runtime_cache.routes.get(&row.route) else {
                        return Ok(None);
                    };
                    if compiled.config.kind != RouteKind::Mutation {
                        return Ok(None);
                    }
                    let Ok((parsed, canon, pdig)) =
                        canonicalize_params_and_digest(frozen.canonical_params.as_bytes())
                    else {
                        return Ok(None);
                    };
                    let precompiled = compiled.precompiled_selectors();
                    let Ok(resolved) =
                        compiled
                            .config
                            .resolve_parsed_request(parsed, canon, pdig, &precompiled)
                    else {
                        return Ok(None);
                    };
                    if compiled
                        .config
                        .validate_work_key_compiled(
                            &row.route,
                            &row.work_key,
                            &resolved,
                            compiled.work_key_parts.as_deref(),
                        )
                        .is_err()
                    {
                        return Ok(None);
                    }
                    let Ok(sum_debit) = self.config.extract_sum_debit(&compiled.config, &resolved)
                    else {
                        return Ok(None);
                    };
                    if sum_debit != frozen.sum_debit {
                        return Ok(None);
                    }
                    match compiled.config.evaluate_approval(&resolved) {
                        Ok(Some((_, thresh))) if thresh == frozen.threshold => {}
                        _ => return Ok(None),
                    }
                    let Ok(rev_u32) = u32::try_from(frozen.revision) else {
                        return Ok(None);
                    };
                    let idem_key = compiled.config.idempotency_key_header.as_ref().map(|_| {
                        derive_idempotency_key(IdempotencyKeyInput {
                            authority_uuid: &authority_uuid,
                            work_id: &frozen.work_id,
                            revision: rev_u32,
                        })
                    });
                    let proj = self
                        .config
                        .project_request(&compiled.config, &resolved, idem_key);
                    if proj != frozen.projection {
                        return Ok(None);
                    }
                    let Ok(prepared) = compiled.config.prepare_from_resolved(
                        &row.route,
                        &live_bfp_clone,
                        &self.config.target.headers,
                        resolved,
                        Some(&compiled.snapshot_json),
                    ) else {
                        return Ok(None);
                    };
                    if prepared.params_digest != row.params_digest
                        || prepared.intent_digest != frozen.intent_digest
                    {
                        return Ok(None);
                    }
                    Ok(Some((prepared, Arc::clone(&compiled.config))))
                },
            );
            match res {
                Ok(out) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    let (captured_cred, slot_ms) = if let ApprovalConsumeOutcome::Admitted {
                        ref permit,
                        ref work_id,
                        ..
                    } = out
                    {
                        let slot_ms = self.mono_ms();
                        inner.traffic.last_dispatch_mono_ms = Some(
                            inner
                                .traffic
                                .last_dispatch_mono_ms
                                .map_or(slot_ms, |prev| prev.max(slot_ms)),
                        );
                        self.sync_work_action_bucket_by_id(&mut inner, work_id, prev_bucket);
                        inner
                            .active_senders
                            .insert(permit.attempt().attempt_ref.clone(), work_id.clone());
                        (inner.credential.clone(), slot_ms)
                    } else {
                        if matches!(out, ApprovalConsumeOutcome::TargetGated { .. }) {
                            inner.activity.record_deferred(ActivityCategory::Mutation);
                        }
                        (None, 0)
                    };
                    (out, captured_cred, live_cred_gen, slot_ms)
                }
                Err(AdmissionError::PostCommitWitnessFailed {
                    attempt_ref,
                    message,
                }) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    if !attempt_ref.is_empty() {
                        inner.failed_evidence_attempts.insert(attempt_ref);
                    }
                    self.latch_fault(
                        &mut inner,
                        format!("approval_consume_authority_error:{message}"),
                    );
                    let _ = self.recompute_work_action_counts(&mut inner);
                    return IpcResponse::uncertain("authority_error", message, None);
                }
                Err(AdmissionError::PreCommit(e)) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    self.latch_fault(&mut inner, format!("approval_consume_authority_error:{e}"));
                    return IpcResponse::uncertain("authority_error", e, None);
                }
            }
        };

        match outcome {
            ApprovalConsumeOutcome::Admitted {
                permit,
                route,
                wire_body,
                ..
            } => {
                let att_ref = permit.attempt().attempt_ref.clone();
                let work_key = permit.attempt().work_key.clone();
                let revision = permit.attempt().revision;
                self.spawn_mutation_sender(
                    *permit,
                    route,
                    admitted_cred,
                    wire_body,
                    expected_epoch,
                    expected_cred_gen,
                    true,
                    admitted_slot_ms,
                );
                if wait_secs > 0 {
                    let mut settled = self.wait_for_attempt_settlement_until(
                        &work_key,
                        &att_ref,
                        call_deadline,
                        false,
                    );
                    if let Some(Value::Object(ref mut map)) = settled.data {
                        map.insert("approval_ref".into(), json!(approval_ref));
                    }
                    settled
                } else {
                    IpcResponse::pending(
                        "in_flight",
                        1,
                        "Approved mutation admitted; inspect approval for settlement.",
                        Some(json!({
                            "approval_ref": approval_ref,
                            "work_key": work_key,
                            "attempt_ref": att_ref,
                            "revision": revision,
                            "disposition": "in_flight",
                            "replayed": false,
                        })),
                    )
                }
            }
            ApprovalConsumeOutcome::NotFound => IpcResponse::refused(
                "approval_not_found",
                format!("unknown approval_ref '{approval_ref}'"),
                None,
            ),
            ApprovalConsumeOutcome::AlreadyConsumed {
                approval_ref,
                work_key,
                attempt_ref,
            } => IpcResponse::refused(
                "approval_consumed",
                format!("approval '{approval_ref}' was already consumed"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                    "attempt_ref": attempt_ref,
                })),
            ),
            ApprovalConsumeOutcome::Denied { work_key } => IpcResponse::refused(
                "approval_denied",
                format!("approval '{approval_ref}' was denied"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalConsumeOutcome::Withdrawn { work_key } => IpcResponse::refused(
                "approval_withdrawn",
                format!("approval '{approval_ref}' was withdrawn"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalConsumeOutcome::Invalidated { work_key } => IpcResponse::refused(
                "approval_invalidated",
                format!("approval '{approval_ref}' was invalidated due to state or policy drift"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalConsumeOutcome::Expired { work_key } => IpcResponse::refused(
                "approval_expired",
                format!("approval '{approval_ref}' expired"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalConsumeOutcome::Unauthorized => IpcResponse::refused(
                "unauthorized",
                "operator cannot approve their own request",
                None,
            ),
            ApprovalConsumeOutcome::ClockDiscontinuity(disc) => {
                IpcResponse::refused("clock_discontinuity", disc, None)
            }
            ApprovalConsumeOutcome::AllowanceExceeded {
                status,
                detail,
                work_key,
            } => IpcResponse::refused(
                status,
                detail,
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalConsumeOutcome::TargetGated {
                status,
                detail,
                retry_after_secs,
                work_key,
            } => Self::response_for_target_gated(
                status,
                detail,
                retry_after_secs,
                Some(&work_key),
                self.config.has_safe_probe_route(),
            ),
        }
    }

    pub(super) fn op_deny(
        self: &Arc<Self>,
        peer_uid: u32,
        approval_ref: &str,
        reason: &str,
    ) -> IpcResponse {
        if reason.trim().is_empty()
            || reason.len() > MAX_APPROVAL_REASON_BYTES
            || reason.bytes().any(|b| b <= 0x1F || b == 0x7F)
        {
            return IpcResponse::local_error(
                "invalid_arguments",
                format!(
                    "deny --reason must be 1..={MAX_APPROVAL_REASON_BYTES} non-blank UTF-8 bytes without ASCII control characters"
                ),
            );
        }
        if approval_ref.trim().is_empty() || approval_ref.len() > 128 {
            return IpcResponse::refused(
                "approval_not_found",
                format!("unknown approval_ref '{approval_ref}'"),
                None,
            );
        }
        if self.verify_live_multi_account_custody().is_err()
            || !self
                .config
                .target
                .operator_uid
                .is_some_and(|op| op != 0 && op == peer_uid)
        {
            return IpcResponse::refused(
                "unauthorized",
                "deny requires configured non-zero target.operator_uid under multi-account custody",
                None,
            );
        }

        let outcome = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref fault) = inner.storage_fault {
                return IpcResponse::uncertain("storage_fault", fault.clone(), None);
            }
            let echo_cred = match self.resolve_echo_credential(&inner) {
                Ok(c) => c,
                Err(e) => {
                    return IpcResponse::refused(
                        "credential_unreadable",
                        format!("cannot verify credential echo policy for deny reason: {e}"),
                        None,
                    );
                }
            };
            if let Err(resp) =
                Self::reject_if_input_echoes_secret(echo_cred.as_deref(), &[reason], None)
            {
                return *resp;
            }
            let effective_now = match self.observe_effective_now(&mut inner) {
                Ok(t) => t,
                Err(e) => return IpcResponse::uncertain("authority_error", e, None),
            };
            let auth = match inner.store.load_authority() {
                Ok(a) => a,
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            if let Some(disc) = Self::active_clock_discontinuity(&auth, &inner) {
                return IpcResponse::refused("clock_discontinuity", disc, None);
            }
            let prev_bucket = inner.store.work_action_bucket_by_approval_ref(
                approval_ref,
                &self.config.target.limits,
                &inner.failed_evidence_attempts,
            );
            match inner.store.deny_approval(
                approval_ref,
                self.config.target.operator_uid,
                peer_uid,
                reason,
                effective_now,
            ) {
                Ok(o) => {
                    if let ApprovalDenyOutcome::Denied { ref work_key, .. } = o {
                        self.sync_work_action_bucket_by_key(&mut inner, work_key, prev_bucket);
                    }
                    o
                }
                Err(ApprovalStoreError::StorageFault(e)) => {
                    self.latch_fault(&mut inner, format!("approval_deny_storage_fault:{e}"));
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
                Err(ApprovalStoreError::PostCommitUncertain(e)) => {
                    self.latch_fault(&mut inner, format!("approval_deny_post_commit:{e}"));
                    let _ = self.recompute_work_action_counts(&mut inner);
                    return IpcResponse::uncertain("authority_error", e, None);
                }
            }
        };

        match outcome {
            ApprovalDenyOutcome::Denied {
                approval_ref,
                work_key,
                seal_seq,
            } => IpcResponse::ok(json!({
                "approval_ref": approval_ref,
                "work_key": work_key,
                "state": "denied",
                "seal_seq": seal_seq,
            })),
            ApprovalDenyOutcome::NotFound => IpcResponse::refused(
                "approval_not_found",
                format!("unknown approval_ref '{approval_ref}'"),
                None,
            ),
            ApprovalDenyOutcome::AlreadyConsumed {
                approval_ref,
                work_key,
                attempt_ref,
            } => IpcResponse::refused(
                "approval_consumed",
                format!("approval '{approval_ref}' was already consumed"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                    "attempt_ref": attempt_ref,
                })),
            ),
            ApprovalDenyOutcome::AlreadyDenied { work_key } => IpcResponse::refused(
                "approval_denied",
                format!("approval '{approval_ref}' was already denied"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalDenyOutcome::AlreadyWithdrawn { work_key } => IpcResponse::refused(
                "approval_withdrawn",
                format!("approval '{approval_ref}' was already withdrawn"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalDenyOutcome::Invalidated { work_key } => IpcResponse::refused(
                "approval_invalidated",
                format!("approval '{approval_ref}' was invalidated"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalDenyOutcome::Expired { work_key } => IpcResponse::refused(
                "approval_expired",
                format!("approval '{approval_ref}' expired"),
                Some(json!({
                    "approval_ref": approval_ref,
                    "work_key": work_key,
                })),
            ),
            ApprovalDenyOutcome::Unauthorized => IpcResponse::refused(
                "unauthorized",
                "operator cannot deny their own request",
                None,
            ),
            ApprovalDenyOutcome::ClockDiscontinuity(disc) => {
                IpcResponse::refused("clock_discontinuity", disc, None)
            }
        }
    }

    fn response_for_read_gate(gate: OutboundGate) -> IpcResponse {
        match gate {
            OutboundGate::Unbound => IpcResponse::deferred(
                "unbound",
                NextAction::OperatorRequired,
                None,
                "Target is unbound; run `spent resume` to verify binding and activate.",
                None,
            ),
            OutboundGate::Paused => IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                "Target is paused; operator action required via `spent health` or `spent resume`.",
                None,
            ),
            OutboundGate::BindingUnverified { retry_after } => IpcResponse::deferred(
                "binding_unverified",
                NextAction::RetrySameRequest,
                Some(retry_after),
                "Binding verification required in current boot; retry shortly.",
                None,
            ),
            OutboundGate::ShuttingDown => IpcResponse::deferred(
                "shutting_down",
                NextAction::RetrySameRequest,
                Some(1),
                "Daemon is shutting down; retry after restart.",
                None,
            ),
            OutboundGate::OriginMismatch => IpcResponse::refused(
                "origin_mismatch",
                "configured origin does not match pinned authority origin",
                None,
            ),
            OutboundGate::StorageFault(fault) => {
                IpcResponse::uncertain("storage_fault", fault, None)
            }
        }
    }

    pub(super) fn read_transport_failure(
        fault: TransportFault,
        http_status: Option<u16>,
    ) -> IpcResponse {
        let data = http_status.map(|s| json!({ "http_status": s }));
        match fault {
            TransportFault::ConnectionLost
            | TransportFault::ResponseInterrupted
            | TransportFault::ConnectTimeout
            | TransportFault::PreDispatchIo
            | TransportFault::DnsFailure => IpcResponse::deferred(
                fault.as_str(),
                NextAction::RetrySameRequest,
                Some(1),
                format!(
                    "Read failed transiently ({}); retry request.",
                    fault.as_str()
                ),
                data,
            ),
            TransportFault::ResponseTooLarge => IpcResponse::refused(
                "response_too_large",
                "upstream read response exceeded maximum body or header size limit",
                data,
            ),
            TransportFault::UnsupportedContentEncoding => IpcResponse::refused(
                "unsupported_content_encoding",
                "upstream response used unsupported content-encoding",
                data,
            ),
            TransportFault::DestinationBlocked
            | TransportFault::TlsFailure
            | TransportFault::InvalidHeader
            | TransportFault::UnsupportedMethod => {
                IpcResponse::refused(fault.as_str(), fault.as_str(), data)
            }
        }
    }

    fn execute_read_route(&self, compiled: &CompiledRoute, params_json: &str) -> IpcResponse {
        if self.is_draining() {
            return Self::response_for_read_gate(OutboundGate::ShuttingDown);
        }
        let route = &compiled.config;
        let resolved_res = route.resolve_request(params_json.as_bytes());
        let has_cred_source = self.config.target.auth.has_credential_source();
        let preloaded_cred = if has_cred_source {
            load_credential(&self.runtime_cache.root_dir, &self.config).ok()
        } else {
            None
        };
        let preloaded_gen = preloaded_cred.as_ref().map(credential_generation);
        let preloaded_echo_rejected = preloaded_cred
            .as_ref()
            .and_then(|c| c.as_deref())
            .is_some_and(|c| {
                Self::reject_if_input_echoes_secret(Some(c), &[], Some(params_json)).is_err()
            });

        enum FastReadPrep {
            Send {
                cred: Option<Arc<LoadedCredential>>,
                resolved: ResolvedRequest,
                seq: u64,
                binding_epoch: u64,
                probe_owner: Option<u64>,
            },
            Fallback,
            Respond(IpcResponse),
        }

        let prep = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if self.is_draining() {
                FastReadPrep::Respond(Self::response_for_read_gate(OutboundGate::ShuttingDown))
            } else if let Some(ref fault) = inner.storage_fault {
                FastReadPrep::Respond(IpcResponse::uncertain("storage_fault", fault.clone(), None))
            } else if !inner.binding_verified_this_boot || inner.binding_probe.is_some() {
                FastReadPrep::Fallback
            } else {
                match self.ensure_origin_matches_pinned_gate(&mut inner) {
                    Err(_) => FastReadPrep::Respond(Self::response_for_read_gate(
                        OutboundGate::OriginMismatch,
                    )),
                    Ok(gate) if gate.lifecycle != LifecycleState::Running => {
                        FastReadPrep::Respond(Self::response_for_read_gate(
                            if gate.lifecycle == LifecycleState::Unbound {
                                OutboundGate::Unbound
                            } else {
                                OutboundGate::Paused
                            },
                        ))
                    }
                    Ok(gate) => {
                        let cred_ok = if has_cred_source {
                            preloaded_gen.as_deref() == Some(gate.credential_fp.as_str())
                                && credential_generation(&inner.credential) == gate.credential_fp
                        } else {
                            credential_generation(&inner.credential) == gate.credential_fp
                        };
                        if !cred_ok {
                            FastReadPrep::Fallback
                        } else if preloaded_echo_rejected
                            || (!has_cred_source
                                && Self::reject_if_input_echoes_secret(
                                    inner.credential.as_deref(),
                                    &[],
                                    Some(params_json),
                                )
                                .is_err())
                        {
                            FastReadPrep::Respond(IpcResponse::refused(
                                "invalid_request",
                                "request input rejected by credential redaction policy",
                                None,
                            ))
                        } else {
                            match resolved_res {
                                Err(e) => FastReadPrep::Respond(IpcResponse::refused(
                                    "invalid_request",
                                    e,
                                    None,
                                )),
                                Ok(resolved) => {
                                    let now_unix = now_unix_secs();
                                    let now_mono = self.mono_ms();
                                    inner.activity.record_logical(ActivityCategory::Read);
                                    if let Some((retry_after, reason)) =
                                        inner.traffic.check_dispatch_deferral(
                                            route.safe_read,
                                            now_unix,
                                            now_mono,
                                        )
                                    {
                                        inner.activity.record_deferred(ActivityCategory::Read);
                                        FastReadPrep::Respond(IpcResponse::pending(
                                            reason,
                                            retry_after,
                                            format!(
                                                "Read deferred by traffic policy; retry after {retry_after}s."
                                            ),
                                            None,
                                        ))
                                    } else {
                                        let seq =
                                            self.next_traffic_seq.fetch_add(1, Ordering::AcqRel);
                                        let probe_owner = if route.safe_read
                                            && inner.traffic.breaker.state == BreakerState::Open
                                        {
                                            let claimed = claim_probe(
                                                inner.traffic.breaker,
                                                now_mono,
                                                seq,
                                                true,
                                            );
                                            if claimed.won {
                                                inner.traffic.breaker = claimed.breaker;
                                                Some(seq)
                                            } else {
                                                inner
                                                    .activity
                                                    .record_deferred(ActivityCategory::Read);
                                                return IpcResponse::pending(
                                                    "circuit_breaker_probe_busy",
                                                    1,
                                                    "Read deferred by traffic policy; retry after 1s.",
                                                    None,
                                                );
                                            }
                                        } else {
                                            None
                                        };
                                        inner.traffic.last_dispatch_mono_ms = Some(now_mono);
                                        let binding_epoch = inner.binding_epoch;
                                        inner.activity.record_wire_attempt(ActivityCategory::Read);
                                        FastReadPrep::Send {
                                            cred: inner.credential.clone(),
                                            resolved,
                                            seq,
                                            binding_epoch,
                                            probe_owner,
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        match prep {
            FastReadPrep::Respond(resp) => resp,
            FastReadPrep::Send {
                cred,
                resolved,
                seq,
                binding_epoch,
                probe_owner,
            } => {
                let req = HttpRequestSpec {
                    method: &resolved.method,
                    base_url: self.config.effective_base_url(),
                    resolved_path: &resolved.resolved_path,
                    headers: self.runtime_cache.static_headers.clone(),
                    body: None,
                    credential: cred.as_deref(),
                    is_mutation: false,
                    timeout_ms: self.config.target.limits.request_timeout_ms,
                };
                let transport_res = self.runtime_cache.http.execute_single_send(&req);
                let end_unix = now_unix_secs();
                let end_mono = self.mono_ms();

                let validated = match &transport_res {
                    TransportResult::Response(resp) => {
                        if !route.success_statuses.contains(&resp.status) {
                            Some(Err((resp.status, None)))
                        } else {
                            let guard = cred.as_deref().map(LoadedCredential::echo_guard);
                            match route.validate_read_response_with_assertions(
                                resp.status,
                                &resp.body,
                                guard,
                                &compiled.assertions,
                            ) {
                                Ok(body_opt) => Some(Ok((resp.status, body_opt))),
                                Err(e) => Some(Err((resp.status, Some(e)))),
                            }
                        }
                    }
                    _ => None,
                };

                {
                    let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    self.record_traffic_outcome(
                        &mut inner,
                        TrafficOutcomeContext {
                            category: ActivityCategory::Read,
                            seq,
                            binding_epoch,
                            probe_owner,
                            end_unix,
                            end_mono,
                        },
                        &transport_res,
                    );
                    if matches!(validated, Some(Ok(_))) {
                        inner.activity.record_usable(ActivityCategory::Read);
                    }
                }

                match transport_res {
                    TransportResult::LocalAbort(fault) | TransportResult::Uncertain(fault) => {
                        Self::read_transport_failure(fault, None)
                    }
                    TransportResult::PartialResponse { status, fault, .. } => {
                        Self::read_transport_failure(fault, Some(status))
                    }
                    TransportResult::Response(_) => match validated.expect("validated response") {
                        Ok((status, None)) => IpcResponse::ok(json!({ "http_status": status })),
                        Ok((status, Some(val))) => {
                            IpcResponse::ok(json!({ "http_status": status, "body": val }))
                        }
                        Err((status, None)) => IpcResponse::refused(
                            "upstream_rejected",
                            format!("upstream read returned HTTP {status}"),
                            Some(json!({ "http_status": status })),
                        ),
                        Err((status, Some(e))) => IpcResponse::refused(
                            "read_contract_violation",
                            e,
                            Some(json!({ "http_status": status })),
                        ),
                    },
                }
            }
            FastReadPrep::Fallback => self.execute_read_route_fallback(compiled, params_json),
        }
    }

    pub(super) fn execute_read_route_fallback(
        &self,
        compiled: &CompiledRoute,
        params_json: &str,
    ) -> IpcResponse {
        let call_start_mono = self.mono_ms();
        let route = &compiled.config;
        let ready = match self.ensure_binding_current(VerificationPurposeCore::Boot) {
            Ok(r) => r,
            Err(BindingError::Deferred(gate)) => return Self::response_for_read_gate(gate),
            Err(BindingError::OriginMismatch) => {
                return Self::response_for_read_gate(OutboundGate::OriginMismatch);
            }
            Err(BindingError::StorageFault(f)) => {
                return IpcResponse::uncertain("storage_fault", f, None);
            }
            Err(BindingError::StorageError(e)) => {
                return IpcResponse::uncertain("storage_error", e, None);
            }
            Err(BindingError::TrafficRestricted { retry_after, .. }) => {
                return IpcResponse::pending(
                    "traffic_restricted",
                    retry_after,
                    "Binding verification deferred by traffic policy; retry request shortly.",
                    None,
                );
            }
            Err(BindingError::CandidateSuperseded) => {
                return Self::response_for_read_gate(OutboundGate::BindingUnverified {
                    retry_after: 1,
                });
            }
            Err(BindingError::CredentialDrift)
            | Err(BindingError::CredentialUnreadable(_))
            | Err(BindingError::PausedDuringVerification) => {
                return Self::response_for_read_gate(OutboundGate::Paused);
            }
            Err(BindingError::PrincipalDrift) => {
                return IpcResponse::refused(
                    "binding_verification_failed",
                    "binding verification failed; target paused: remote_principal_changed",
                    None,
                );
            }
            Err(BindingError::VerificationFailed(e)) => {
                return IpcResponse::refused(
                    "binding_verification_failed",
                    format!("binding verification failed; target paused: {e}"),
                    None,
                );
            }
        };
        let cred = ready.credential;
        let expected_epoch = ready.epoch;
        let continuation_slot = if ready.probed && self.config.target.limits.min_spacing_ms > 0 {
            let budget_ms = self
                .config
                .target
                .limits
                .request_timeout_ms
                .min(DEFAULT_IPC_TIMEOUT_SECS.saturating_mul(1_000));
            match self.wait_for_continuation_slot(
                route.safe_read,
                call_start_mono.saturating_add(budget_ms),
            ) {
                Ok(slot) => slot,
                Err((secs, reason)) => {
                    return Self::response_for_continuation_err(secs, reason, None);
                }
            }
        } else {
            None
        };
        if let Err(resp) =
            Self::reject_if_input_echoes_secret(cred.as_deref(), &[], Some(params_json))
        {
            return *resp;
        }
        let resolved = match route.resolve_request(params_json.as_bytes()) {
            Ok(p) => p,
            Err(e) => return IpcResponse::refused("invalid_request", e, None),
        };
        let headers = match self.build_base_headers(None, None) {
            Ok(h) => h,
            Err(e) => return IpcResponse::refused("invalid_request", e, None),
        };
        let req = HttpRequestSpec {
            method: &resolved.method,
            base_url: self.config.effective_base_url(),
            resolved_path: &resolved.resolved_path,
            headers,
            body: None,
            credential: cred.as_deref(),
            is_mutation: false,
            timeout_ms: self.config.target.limits.request_timeout_ms,
        };
        match self.execute_traffic_managed_request_inner(
            ActivityCategory::Read,
            route.safe_read,
            &req,
            None,
            Some(expected_epoch),
            continuation_slot,
        ) {
            Err(msg) if msg.starts_with("origin_mismatch:") => IpcResponse::refused(
                "origin_mismatch",
                "configured origin does not match pinned authority origin",
                None,
            ),
            Err(msg) if msg == "outbound_gate:unbound" => {
                Self::response_for_read_gate(OutboundGate::Unbound)
            }
            Err(msg) if msg == "outbound_gate:paused" => {
                Self::response_for_read_gate(OutboundGate::Paused)
            }
            Err(msg) if msg == "outbound_gate:shutting_down" => {
                Self::response_for_read_gate(OutboundGate::ShuttingDown)
            }
            Err(msg) if msg.starts_with("outbound_gate:binding_unverified:") => {
                let secs = msg
                    .rsplit(':')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1);
                Self::response_for_read_gate(OutboundGate::BindingUnverified { retry_after: secs })
            }
            Err(msg) if msg.starts_with("storage_fault:") => {
                IpcResponse::uncertain("storage_fault", msg, None)
            }
            Err(msg) if msg.starts_with("traffic_restricted:") => {
                let parts: Vec<&str> = msg.splitn(3, ':').collect();
                let secs = parts
                    .get(1)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(5);
                let reason = parts.get(2).copied().unwrap_or("traffic_restricted");
                IpcResponse::pending(
                    reason,
                    secs,
                    format!("Read deferred by traffic policy; retry after {secs}s."),
                    None,
                )
            }
            Err(e) => IpcResponse::refused("traffic_error", e, None),
            Ok(TransportResult::LocalAbort(fault)) => Self::read_transport_failure(fault, None),
            Ok(TransportResult::Uncertain(fault)) => Self::read_transport_failure(fault, None),
            Ok(TransportResult::PartialResponse { status, fault, .. }) => {
                Self::read_transport_failure(fault, Some(status))
            }
            Ok(TransportResult::Response(resp)) => {
                let guard = cred.as_deref().map(LoadedCredential::echo_guard);
                if !route.success_statuses.contains(&resp.status) {
                    return IpcResponse::refused(
                        "upstream_rejected",
                        format!("upstream read returned HTTP {}", resp.status),
                        Some(json!({ "http_status": resp.status })),
                    );
                }
                match route.validate_read_response_with_assertions(
                    resp.status,
                    &resp.body,
                    guard,
                    &compiled.assertions,
                ) {
                    Ok(body_opt) => {
                        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        inner.activity.record_usable(ActivityCategory::Read);
                        match body_opt {
                            None => IpcResponse::ok(json!({ "http_status": resp.status })),
                            Some(val) => {
                                IpcResponse::ok(json!({ "http_status": resp.status, "body": val }))
                            }
                        }
                    }
                    Err(e) => IpcResponse::refused(
                        "read_contract_violation",
                        e,
                        Some(json!({ "http_status": resp.status })),
                    ),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_mutation_sender(
        self: &Arc<Self>,
        permit: DispatchPermit,
        route: Arc<RouteConfig>,
        cred: Option<Arc<LoadedCredential>>,
        wire_body: Option<Vec<u8>>,
        expected_binding_epoch: u64,
        expected_cred_gen: String,
        is_approved: bool,
        admitted_slot_ms: u64,
    ) {
        struct SenderExitGuard {
            gate: Arc<(
                std::sync::Mutex<std::collections::HashSet<String>>,
                std::sync::Condvar,
            )>,
            attempt_ref: String,
        }

        impl Drop for SenderExitGuard {
            fn drop(&mut self) {
                let mut set = self.gate.0.lock().unwrap_or_else(|e| e.into_inner());
                set.remove(&self.attempt_ref);
                self.gate.1.notify_all();
            }
        }

        let att_ref_for_err = permit.attempt().attempt_ref.clone();
        {
            let mut set = self
                .sender_threads
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            set.insert(att_ref_for_err.clone());
        }
        let exit_guard = SenderExitGuard {
            gate: Arc::clone(&self.sender_threads),
            attempt_ref: att_ref_for_err.clone(),
        };
        let daemon = Arc::clone(self);
        let res = thread::Builder::new()
            .name("spent-sender".into())
            .spawn(move || {
                let _exit_guard = exit_guard;
                let daemon = daemon;
                daemon.run_mutation_sender(
                    permit,
                    route,
                    cred,
                    wire_body,
                    expected_binding_epoch,
                    &expected_cred_gen,
                    is_approved,
                    admitted_slot_ms,
                );
                drop(daemon);
            });
        if let Err(e) = res {
            {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let prev_bucket = inner.store.work_action_bucket_by_attempt_ref(
                    &att_ref_for_err,
                    &self.config.target.limits,
                    &inner.failed_evidence_attempts,
                );
                if let Err(pe) = inner.store.record_evidence(
                    &att_ref_for_err,
                    EvidenceInput::LocalAbort,
                    "sender_spawn",
                    "local_runtime",
                    None,
                    Some(&format!("thread spawn failed before dispatch: {e}")),
                    "{}",
                ) {
                    let msg = format!("spawn_evidence_persist_failed:{pe}");
                    self.latch_fault(&mut inner, msg);
                    inner
                        .failed_evidence_attempts
                        .insert(att_ref_for_err.clone());
                }
                self.sync_work_action_bucket_by_attempt(&mut inner, &att_ref_for_err, prev_bucket);
                inner.active_senders.remove(&att_ref_for_err);
                self.attempt_condvar.notify_all();
            }
            self.flush_lifecycle_event();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn evaluate_pre_wire_mutation_restriction(
        &self,
        inner: &mut DaemonInner,
        now_u: i64,
        now_m: u64,
        is_approved: bool,
        expected_binding_epoch: u64,
        expected_cred_gen: &str,
        admitted_slot_ms: u64,
    ) -> Option<String> {
        inner
            .storage_fault
            .clone()
            .or_else(|| {
                self.is_draining()
                    .then(|| "pre_send_shutting_down".to_owned())
            })
            .or_else(|| {
                (self.custody.is_isolated_multi_account()
                    && self.verify_live_multi_account_custody().is_err())
                .then(|| "pre_send_custody_violation".to_owned())
            })
            .or_else(|| {
                if is_approved
                    || inner.persisted_clock_discontinuity.is_some()
                    || inner.traffic.clock_discontinuity.is_some()
                {
                    if let Err(e) = self.observe_effective_now(inner) {
                        return Some(format!("pre_send_clock_error:{e}"));
                    }
                    if inner.persisted_clock_discontinuity.is_some()
                        || inner.traffic.clock_discontinuity.is_some()
                    {
                        return Some("pre_send_clock_discontinuity".to_owned());
                    }
                }
                None
            })
            .or_else(|| match self.ensure_origin_matches_pinned_gate(inner) {
                Err(e) => Some(e),
                Ok(gate) if gate.lifecycle != LifecycleState::Running => {
                    Some(format!("pre_send_lifecycle_{}", gate.lifecycle.as_str()))
                }
                Ok(_)
                    if inner.binding_epoch != expected_binding_epoch
                        || !inner.binding_verified_this_boot
                        || inner.binding_probe.is_some() =>
                {
                    Some("pre_send_binding_changed".to_owned())
                }
                Ok(gate)
                    if gate.credential_fp != expected_cred_gen
                        || credential_generation(&inner.credential) != expected_cred_gen =>
                {
                    Some("pre_send_credential_changed".to_owned())
                }
                Ok(_) => None,
            })
            .or_else(|| {
                inner
                    .traffic
                    .check_pre_wire_mutation_gate(now_u, now_m, admitted_slot_ms)
                    .map(|(secs, reason)| format!("pre_send_{reason}_{secs}s"))
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn run_mutation_sender(
        self: &Arc<Self>,
        permit: DispatchPermit,
        route: Arc<RouteConfig>,
        cred: Option<Arc<LoadedCredential>>,
        wire_body: Option<Vec<u8>>,
        expected_binding_epoch: u64,
        expected_cred_gen: &str,
        is_approved: bool,
        admitted_slot_ms: u64,
    ) {
        let attempt = permit.consume();
        let idem = route
            .idempotency_key_header
            .as_deref()
            .zip(attempt.idempotency_key.as_deref());
        let corr = route
            .lookup
            .as_ref()
            .map(|lk| (lk.correlation_header.as_str(), attempt.attempt_ref.as_str()));
        let entity_plan = plan_mutation_entity(route.effective_body_encoding().to_core());
        let (built_headers, owned_body) = match entity_plan.content_type() {
            None => (self.build_base_headers(idem, corr), None),
            Some(content_type) => (
                self.build_base_headers(idem, corr).map(|mut h| {
                    h.push((CONTENT_TYPE, HeaderValue::from_static(content_type)));
                    h
                }),
                Some(wire_body.unwrap_or_else(|| attempt.request_canonical_json.into_bytes())),
            ),
        };
        let req_opt = built_headers.ok().map(|headers| HttpRequestSpec {
            method: &attempt.method,
            base_url: self.config.effective_base_url(),
            resolved_path: &attempt.resolved_path,
            headers,
            body: owned_body.as_deref(),
            credential: cred.as_deref(),
            is_mutation: true,
            timeout_ms: self.config.target.limits.request_timeout_ms,
        });

        let seq = self.next_traffic_seq.fetch_add(1, Ordering::AcqRel);
        let pre_connect_restriction = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now_u = now_unix_secs();
            let now_m = self.mono_ms();
            let restricted = self.evaluate_pre_wire_mutation_restriction(
                &mut inner,
                now_u,
                now_m,
                is_approved,
                expected_binding_epoch,
                expected_cred_gen,
                admitted_slot_ms,
            );
            if restricted.is_some() || req_opt.is_none() {
                inner.activity.record_deferred(ActivityCategory::Mutation);
            }
            restricted
        };

        let gate_recorded = Arc::new(AtomicBool::new(false));
        let (result, local_abort_reason) = if let Some(reason) = pre_connect_restriction {
            gate_recorded.store(true, Ordering::Release);
            (
                TransportResult::LocalAbort(TransportFault::PreDispatchIo),
                Some(reason),
            )
        } else if let Some(req) = req_opt {
            let gate_daemon = Arc::clone(self);
            let gate_cred_gen = expected_cred_gen.to_owned();
            let gate_recorded_cb = Arc::clone(&gate_recorded);
            let post_tls_gate: PreWireGateFn = Box::new(move || {
                let mut inner = gate_daemon.state.lock().unwrap_or_else(|e| e.into_inner());
                let now_u = now_unix_secs();
                let now_m = gate_daemon.mono_ms();
                gate_recorded_cb.store(true, Ordering::Release);
                if let Some(reason) = gate_daemon.evaluate_pre_wire_mutation_restriction(
                    &mut inner,
                    now_u,
                    now_m,
                    is_approved,
                    expected_binding_epoch,
                    &gate_cred_gen,
                    admitted_slot_ms,
                ) {
                    inner.activity.record_deferred(ActivityCategory::Mutation);
                    return Err(reason);
                }
                inner.traffic.last_dispatch_mono_ms = Some(
                    inner
                        .traffic
                        .last_dispatch_mono_ms
                        .map_or(now_m, |prev| prev.max(now_m)),
                );
                inner
                    .activity
                    .record_wire_attempt(ActivityCategory::Mutation);
                Ok(())
            });
            self.runtime_cache
                .http
                .execute_single_send_gated(&req, Some(post_tls_gate))
        } else {
            gate_recorded.store(true, Ordering::Release);
            (
                TransportResult::LocalAbort(TransportFault::InvalidHeader),
                Some("invalid_header".into()),
            )
        };
        let end_unix = now_unix_secs();
        let end_mono = self.mono_ms();
        let guard = cred.as_deref().map(LoadedCredential::echo_guard);
        let precompiled_refusal = self
            .runtime_cache
            .routes
            .get(&attempt.route)
            .and_then(|c| c.refusal_contract.as_ref());
        let validated_response = match &result {
            TransportResult::Response(resp) => Some((
                resp.status,
                route.validate_mutation_response_compiled(
                    resp.status,
                    &resp.body,
                    guard,
                    precompiled_refusal,
                ),
            )),
            _ => None,
        };

        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !gate_recorded.load(Ordering::Acquire) {
            inner.activity.record_deferred(ActivityCategory::Mutation);
        }
        self.record_traffic_outcome(
            &mut inner,
            TrafficOutcomeContext {
                category: ActivityCategory::Mutation,
                seq,
                binding_epoch: expected_binding_epoch,
                probe_owner: None,
                end_unix,
                end_mono,
            },
            &result,
        );

        let prev_bucket = inner.store.work_action_bucket_by_id(
            &attempt.work_id,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        );

        let ev_result = match result {
            TransportResult::LocalAbort(fault) => {
                let reason = local_abort_reason.unwrap_or_else(|| fault.as_str().to_owned());
                inner.store.record_evidence(
                    &attempt.attempt_ref,
                    EvidenceInput::LocalAbort,
                    "transport_pre_dispatch",
                    "local_runtime",
                    None,
                    Some(&reason),
                    "{}",
                )
            }
            TransportResult::PartialResponse { status, fault, .. } => {
                let meta = json!({ "http_status": status }).to_string();
                inner.store.record_evidence(
                    &attempt.attempt_ref,
                    EvidenceInput::Uncertain,
                    "transport_partial_response",
                    "upstream_uncertain",
                    None,
                    Some(fault.as_str()),
                    &meta,
                )
            }
            TransportResult::Uncertain(fault) => inner.store.record_evidence(
                &attempt.attempt_ref,
                EvidenceInput::Uncertain,
                "transport_post_dispatch",
                "upstream_uncertain",
                None,
                Some(fault.as_str()),
                "{}",
            ),
            TransportResult::Response(_) => {
                let (status, outcome) =
                    validated_response.expect("response validated before locking");
                let meta = json!({ "http_status": status }).to_string();
                match outcome {
                    MutationResponseOutcome::Success(Some((fp, receipt_json))) => {
                        inner.activity.record_usable(ActivityCategory::Mutation);
                        inner.store.record_evidence(
                            &attempt.attempt_ref,
                            EvidenceInput::HttpSuccessValidated {
                                receipt_fp: Some(fp),
                                receipt_json: Some(&receipt_json),
                            },
                            "upstream_http",
                            "upstream_response",
                            None,
                            None,
                            &meta,
                        )
                    }
                    MutationResponseOutcome::Success(None) => {
                        inner.activity.record_usable(ActivityCategory::Mutation);
                        inner.store.record_evidence(
                            &attempt.attempt_ref,
                            EvidenceInput::HttpSuccessValidated {
                                receipt_fp: None,
                                receipt_json: None,
                            },
                            "upstream_http",
                            "upstream_response",
                            None,
                            None,
                            &meta,
                        )
                    }
                    MutationResponseOutcome::Refused => {
                        inner.activity.record_usable(ActivityCategory::Mutation);
                        inner.store.record_evidence(
                            &attempt.attempt_ref,
                            EvidenceInput::HttpRefusalValidated,
                            "upstream_http",
                            "upstream_refusal",
                            None,
                            None,
                            &meta,
                        )
                    }
                    MutationResponseOutcome::Uncertain(validation_err) => {
                        inner.store.record_evidence(
                            &attempt.attempt_ref,
                            EvidenceInput::Uncertain,
                            "upstream_http",
                            "upstream_uncertain",
                            None,
                            Some(&validation_err),
                            &meta,
                        )
                    }
                }
            }
        };

        let need_lifecycle_flush = if let Err(e) = ev_result {
            let msg = format!("evidence_persist_failed:{e}");
            self.latch_fault(&mut inner, msg);
            inner
                .failed_evidence_attempts
                .insert(attempt.attempt_ref.clone());
            self.sync_work_action_bucket_by_id(&mut inner, &attempt.work_id, prev_bucket);
            true
        } else {
            self.sync_work_action_bucket_by_id(&mut inner, &attempt.work_id, prev_bucket);
            false
        };

        if need_lifecycle_flush {
            drop(inner);
            self.flush_lifecycle_event();
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            inner.active_senders.remove(&attempt.attempt_ref);
            self.attempt_condvar.notify_all();
        } else {
            inner.active_senders.remove(&attempt.attempt_ref);
            self.attempt_condvar.notify_all();
        }
    }

    fn wait_sender_thread_exit(&self, attempt_ref: &str) {
        let mut set = self
            .sender_threads
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while set.contains(attempt_ref) {
            set = self
                .sender_threads
                .1
                .wait(set)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    pub(super) fn wait_for_attempt_settlement(
        &self,
        work_key: &str,
        attempt_ref: &str,
        wait_secs: u64,
        replayed: bool,
    ) -> IpcResponse {
        let deadline = Instant::now() + Duration::from_secs(wait_secs.min(MAX_WAIT_SECS));
        self.wait_for_attempt_settlement_until(work_key, attempt_ref, deadline, replayed)
    }

    pub(super) fn wait_for_attempt_settlement_until(
        &self,
        work_key: &str,
        attempt_ref: &str,
        deadline: Instant,
        replayed: bool,
    ) -> IpcResponse {
        let (resp, settled) = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let active = inner.active_senders.contains_key(attempt_ref);
                if !active && inner.failed_evidence_attempts.contains(attempt_ref) {
                    break (
                        IpcResponse::uncertain(
                            "evidence_persist_failed",
                            inner.storage_fault.clone().unwrap_or_else(|| {
                                "evidence persistence failed after dispatch".into()
                            }),
                            Some(json!({
                                "work_key": work_key,
                                "attempt_ref": attempt_ref,
                                "replayed": replayed,
                            })),
                        ),
                        true,
                    );
                }
                let att = match inner.store.load_attempt_by_ref(attempt_ref) {
                    Ok(a) => a,
                    Err(e) => {
                        break (
                            IpcResponse::uncertain(
                                "storage_error",
                                format!("failed reading attempt {attempt_ref}: {e}"),
                                Some(json!({ "work_key": work_key, "attempt_ref": attempt_ref })),
                            ),
                            !active,
                        );
                    }
                };
                if !active
                    && let Some(ref a) = att
                    && a.state != "admitted"
                {
                    let resp = match a.state.as_str() {
                        "aborted_local" => {
                            let disp_str = match inner
                                .store
                                .inspect_work_disposition(work_key, &self.config.target.limits)
                            {
                                Ok(opt) => opt,
                                Err(e) => {
                                    break (
                                        IpcResponse::uncertain(
                                            "storage_error",
                                            format!("failed inspecting work '{work_key}': {e}"),
                                            Some(
                                                json!({ "work_key": work_key, "attempt_ref": a.attempt_ref, "revision": a.revision }),
                                            ),
                                        ),
                                        true,
                                    );
                                }
                            };
                            match disp_str.as_deref() {
                                Some("not_executed_closed") => IpcResponse::refused(
                                    "work_closed",
                                    format!("work_key '{work_key}' is permanently closed"),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "not_executed_closed",
                                        "replayed": replayed,
                                    })),
                                ),
                                Some("disputed") => IpcResponse::uncertain(
                                    "disputed",
                                    format!("work_key '{work_key}' settled as disputed"),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "disputed",
                                        "replayed": replayed,
                                    })),
                                ),
                                Some("local_abort_limit") => IpcResponse::refused(
                                    "local_abort_limit",
                                    format!(
                                        "attempt {} aborted locally and hit local_abort_limit",
                                        a.attempt_ref
                                    ),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "local_abort_limit",
                                        "replayed": replayed,
                                    })),
                                ),
                                Some("blocked_capacity") => IpcResponse::refused(
                                    "blocked_capacity",
                                    format!(
                                        "attempt {} aborted locally and hit blocked_capacity",
                                        a.attempt_ref
                                    ),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "blocked_capacity",
                                        "replayed": replayed,
                                    })),
                                ),
                                _ => IpcResponse::deferred(
                                    "aborted_local",
                                    NextAction::Inspect,
                                    None,
                                    format!(
                                        "Attempt aborted locally before dispatch; inspect or retry with same work_key '{work_key}'."
                                    ),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "aborted_local",
                                        "replayed": replayed,
                                    })),
                                ),
                            }
                        }
                        "execution_confirmed" | "http_success_validated" => {
                            let receipt = match a.receipt_json.as_deref() {
                                Some(s) => match serde_json::from_str::<Value>(s) {
                                    Ok(v) => Some(v),
                                    Err(e) => {
                                        break (
                                            IpcResponse::uncertain(
                                                "storage_error",
                                                format!("corrupt stored receipt JSON: {e}"),
                                                Some(
                                                    json!({ "work_key": work_key, "attempt_ref": a.attempt_ref }),
                                                ),
                                            ),
                                            true,
                                        );
                                    }
                                },
                                None => None,
                            };
                            IpcResponse::ok(json!({
                                "work_key": work_key,
                                "attempt_ref": a.attempt_ref,
                                "revision": a.revision,
                                "disposition": a.state,
                                "receipt": receipt,
                                "execution_id": a.execution_id,
                                "execution_source": a.execution_source,
                                "replayed": replayed,
                            }))
                        }
                        "http_refusal_validated" => IpcResponse::refused(
                            "upstream_refused",
                            format!("attempt {attempt_ref} refused by upstream"),
                            Some(json!({
                                "work_key": work_key,
                                "attempt_ref": a.attempt_ref,
                                "revision": a.revision,
                                "disposition": "http_refusal_validated",
                                "http_status": 402,
                                "replayed": replayed,
                            })),
                        ),
                        "not_executed" => {
                            let disp_str = match inner
                                .store
                                .inspect_work_disposition(work_key, &self.config.target.limits)
                            {
                                Ok(opt) => opt,
                                Err(e) => {
                                    break (
                                        IpcResponse::uncertain(
                                            "storage_error",
                                            format!("failed inspecting work '{work_key}': {e}"),
                                            Some(
                                                json!({ "work_key": work_key, "attempt_ref": a.attempt_ref, "revision": a.revision }),
                                            ),
                                        ),
                                        true,
                                    );
                                }
                            };
                            match disp_str.as_deref() {
                                Some("not_executed_closed") => IpcResponse::refused(
                                    "work_closed",
                                    format!("work_key '{work_key}' is permanently closed"),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "not_executed_closed",
                                        "replayed": replayed,
                                    })),
                                ),
                                Some("disputed") => IpcResponse::uncertain(
                                    "disputed",
                                    format!("work_key '{work_key}' settled as disputed"),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "disputed",
                                        "replayed": replayed,
                                    })),
                                ),
                                Some("local_abort_limit") => IpcResponse::refused(
                                    "local_abort_limit",
                                    format!(
                                        "attempt {attempt_ref} confirmed not_executed and work hit local_abort_limit"
                                    ),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "local_abort_limit",
                                        "replayed": replayed,
                                    })),
                                ),
                                Some("blocked_capacity") => IpcResponse::refused(
                                    "blocked_capacity",
                                    format!(
                                        "attempt {attempt_ref} confirmed not_executed and reached capacity"
                                    ),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "blocked_capacity",
                                        "replayed": replayed,
                                    })),
                                ),
                                _ => IpcResponse::refused(
                                    "replacement_required",
                                    format!("attempt {attempt_ref} confirmed not_executed"),
                                    Some(json!({
                                        "work_key": work_key,
                                        "attempt_ref": a.attempt_ref,
                                        "revision": a.revision,
                                        "disposition": "replacement_required",
                                        "replayed": replayed,
                                    })),
                                ),
                            }
                        }
                        _ => {
                            let msg = if a.state == "outcome_unknown" {
                                format!(
                                    "attempt {attempt_ref} settled as outcome_unknown; inspect the original work for evidence"
                                )
                            } else {
                                format!("attempt {attempt_ref} settled as {}", a.state)
                            };
                            IpcResponse::uncertain(
                                a.state.clone(),
                                msg,
                                Some(json!({
                                    "work_key": work_key,
                                    "attempt_ref": a.attempt_ref,
                                    "revision": a.revision,
                                    "disposition": a.state,
                                    "replayed": replayed,
                                })),
                            )
                        }
                    };
                    break (resp, true);
                }
                let now = Instant::now();
                if now >= deadline {
                    break (
                        IpcResponse::pending(
                            "in_flight",
                            1,
                            "Mutation still in flight; check settlement with `spent inspect` as the originating caller or `spent inspect --admin`.",
                            Some(json!({
                                "work_key": work_key,
                                "attempt_ref": attempt_ref,
                                "disposition": "in_flight",
                                "replayed": replayed,
                            })),
                        ),
                        false,
                    );
                }
                let rem = deadline.saturating_duration_since(now);
                let (guard, _) = self
                    .attempt_condvar
                    .wait_timeout(inner, rem)
                    .unwrap_or_else(|e| e.into_inner());
                inner = guard;
            }
        };
        if settled {
            self.wait_sender_thread_exit(attempt_ref);
        }
        resp
    }

    fn response_for_disposition_summary(
        &self,
        work_key: &str,
        disposition: WorkDisposition,
        attempt_ref: Option<String>,
        revision: Option<u32>,
    ) -> IpcResponse {
        let mut data = json!({
            "work_key": work_key,
            "disposition": disposition.as_str(),
            "attempt_ref": attempt_ref,
            "revision": revision,
        });
        if matches!(
            disposition,
            WorkDisposition::HttpSuccessValidated
                | WorkDisposition::ExecutionConfirmed
                | WorkDisposition::HttpRefusalValidated
                | WorkDisposition::OutcomeUnknown
                | WorkDisposition::Disputed
                | WorkDisposition::InFlight
        ) {
            data["replayed"] = json!(true);
        }
        if disposition == WorkDisposition::HttpRefusalValidated {
            data["http_status"] = json!(402);
        }
        match exit_code_for_disposition(disposition) {
            2 => IpcResponse::pending(
                disposition.as_str(),
                1,
                "Mutation is in flight; check settlement with `spent inspect` as the originating caller or `spent inspect --admin`.",
                Some(data),
            ),
            3 => {
                let code = match disposition {
                    WorkDisposition::NotExecutedClosed => "work_closed",
                    WorkDisposition::HttpRefusalValidated => "upstream_refused",
                    _ => disposition.as_str(),
                };
                let msg = match disposition {
                    WorkDisposition::ReplacementRequired => {
                        "A new revision requires operator authorization via `spent resolve --replace`."
                            .to_owned()
                    }
                    WorkDisposition::NotExecutedClosed => {
                        format!("work_key '{work_key}' is permanently closed")
                    }
                    _ => format!("Operation refused (disposition: {})", disposition.as_str()),
                };
                IpcResponse::refused(code, msg, Some(data))
            }
            4 => {
                let msg = if disposition == WorkDisposition::OutcomeUnknown {
                    "Outcome unknown; inspect the original work for evidence.".to_owned()
                } else {
                    format!("Operation disposition is {}", disposition.as_str())
                };
                IpcResponse::uncertain(disposition.as_str(), msg, Some(data))
            }
            _ => IpcResponse::ok(data),
        }
    }

    fn response_for_disposition(
        &self,
        work_key: &str,
        disposition: WorkDisposition,
        latest: Option<AttemptRecord>,
    ) -> IpcResponse {
        self.response_for_disposition_summary(
            work_key,
            disposition,
            latest.as_ref().map(|a| a.attempt_ref.clone()),
            latest.as_ref().map(|a| a.revision),
        )
    }
}
