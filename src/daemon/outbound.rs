#![forbid(unsafe_code)]

use crate::binding::LoadedCredential;
use crate::daemon::{DaemonInner, TargetDaemon};
use crate::os::now_unix_secs;
use crate::storage::{AuthorityGateRow, AuthorityRow, LifecycleState};
use crate::traffic::{
    ActivityCategory, BreakerEvent, BreakerState, HttpObservationKindCore,
    apply_observation_to_breaker, can_wait_for_continuation_slot, claim_probe,
    classify_http_response, deterministic_stagger, effective_restriction_remaining_secs,
};
use crate::transport::{HttpRequestSpec, TransportFault, TransportResult};
use std::sync::atomic::Ordering;
use std::time::Duration;
use ureq::http::header::{HeaderName, HeaderValue};

pub(super) struct ContinuationSlotGuard<'a> {
    daemon: &'a TargetDaemon,
    ticket: u64,
    armed: bool,
}

impl ContinuationSlotGuard<'_> {
    pub(super) fn ticket(&self) -> u64 {
        self.ticket
    }

    pub(super) fn consume_under_lock(mut self, inner: &mut DaemonInner) {
        if self.armed
            && inner
                .traffic
                .continuation_reservation
                .is_some_and(|(t, _)| t == self.ticket)
        {
            inner.traffic.continuation_reservation = None;
        }
        self.armed = false;
    }
}

impl Drop for ContinuationSlotGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut inner = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
            if inner
                .traffic
                .continuation_reservation
                .is_some_and(|(t, _)| t == self.ticket)
            {
                inner.traffic.continuation_reservation = None;
                self.daemon.attempt_condvar.notify_all();
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OutboundGate {
    Unbound,
    Paused,
    BindingUnverified { retry_after: u64 },
    ShuttingDown,
    OriginMismatch,
    StorageFault(String),
}

pub(super) struct TrafficOutcomeContext {
    pub(super) category: ActivityCategory,
    pub(super) seq: u64,
    pub(super) binding_epoch: u64,
    pub(super) probe_owner: Option<u64>,
    pub(super) end_unix: i64,
    pub(super) end_mono: u64,
}

impl TargetDaemon {
    pub(super) fn build_base_headers(
        &self,
        idempotency_key: Option<(&str, &str)>,
        correlation: Option<(&str, &str)>,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
        let extra = usize::from(idempotency_key.is_some()) + usize::from(correlation.is_some());
        let mut out = Vec::with_capacity(self.runtime_cache.static_headers.len() + extra);
        out.extend(self.runtime_cache.static_headers.iter().cloned());
        if let Some((hk, hv)) = idempotency_key {
            let name = HeaderName::from_bytes(hk.as_bytes())
                .map_err(|_| "invalid idempotency header name".to_owned())?;
            let val = HeaderValue::from_str(hv)
                .map_err(|_| "invalid idempotency header value".to_owned())?;
            out.push((name, val));
        }
        if let Some((ck, cv)) = correlation {
            let name = HeaderName::from_bytes(ck.as_bytes())
                .map_err(|_| "invalid correlation header name".to_owned())?;
            let val = HeaderValue::from_str(cv)
                .map_err(|_| "invalid correlation header value".to_owned())?;
            out.push((name, val));
        }
        Ok(out)
    }

    pub(super) fn reject_if_input_echoes_secret(
        cred: Option<&LoadedCredential>,
        plain_inputs: &[&str],
        json_input: Option<&str>,
    ) -> Result<(), Box<crate::ipc::IpcResponse>> {
        let Some(c) = cred else {
            return Ok(());
        };
        let guard = c.echo_guard();
        for s in plain_inputs {
            if guard.matches_str(s) {
                return Err(Box::new(crate::ipc::IpcResponse::refused(
                    "invalid_request",
                    "request input rejected by credential redaction policy",
                    None,
                )));
            }
        }
        if let Some(raw_json) = json_input
            && (guard.matches(raw_json.as_bytes())
                || matches!(
                    crate::json_strict::decode_strict(raw_json.as_bytes(), Some(guard)),
                    Err(crate::json_strict::StrictJsonError::SecretEchoRedacted)
                ))
        {
            return Err(Box::new(crate::ipc::IpcResponse::refused(
                "invalid_request",
                "request input rejected by credential redaction policy",
                None,
            )));
        }
        Ok(())
    }

    pub(super) fn check_ordinary_outbound_gate(
        &self,
        inner: &DaemonInner,
        auth: &AuthorityRow,
    ) -> Result<(), OutboundGate> {
        if let Some(ref fault) = inner.storage_fault {
            return Err(OutboundGate::StorageFault(fault.clone()));
        }
        if auth.target_origin != self.config.target.origin {
            return Err(OutboundGate::OriginMismatch);
        }
        if self.is_draining() {
            return Err(OutboundGate::ShuttingDown);
        }
        match auth.lifecycle {
            LifecycleState::Unbound => return Err(OutboundGate::Unbound),
            LifecycleState::Paused => return Err(OutboundGate::Paused),
            LifecycleState::Running => {}
        }
        if !inner.binding_verified_this_boot || inner.binding_probe.is_some() {
            return Err(OutboundGate::BindingUnverified { retry_after: 1 });
        }
        Ok(())
    }

    pub(super) fn ensure_origin_matches_pinned_gate(
        &self,
        inner: &mut DaemonInner,
    ) -> Result<AuthorityGateRow, String> {
        let gate = inner.store.load_authority_gate()?;
        if gate.target_origin != self.config.target.origin {
            inner.advance_binding_epoch();
            if let Err(pe) = self.set_lifecycle_committed(
                inner,
                LifecycleState::Paused,
                Some("target_origin_drift_detected"),
            ) {
                self.latch_fault(inner, format!("origin_drift_pause_persist_failed:{pe}"));
            }
            return Err("target_origin_drift_detected".into());
        }
        Ok(gate)
    }

    pub(super) fn ensure_origin_matches_pinned(
        &self,
        inner: &mut DaemonInner,
    ) -> Result<AuthorityRow, String> {
        let auth = inner.store.load_authority()?;
        if auth.target_origin != self.config.target.origin {
            inner.advance_binding_epoch();
            if let Err(pe) = self.set_lifecycle_committed(
                inner,
                LifecycleState::Paused,
                Some("target_origin_drift_detected"),
            ) {
                self.latch_fault(inner, format!("origin_drift_pause_persist_failed:{pe}"));
            }
            return Err("target_origin_drift_detected".into());
        }
        Ok(auth)
    }

    pub(super) fn wait_for_continuation_slot(
        &self,
        is_safe_probe_eligible: bool,
        request_deadline_mono_ms: u64,
    ) -> Result<Option<ContinuationSlotGuard<'_>>, (u64, String)> {
        let min_spacing_ms = self.config.target.limits.min_spacing_ms;
        if min_spacing_ms == 0 {
            return Ok(None);
        }
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now_unix = now_unix_secs();
        let now_mono = self.mono_ms();
        if self.is_draining() {
            return Err((1, "shutting_down".into()));
        }
        if inner.storage_fault.is_some() {
            return Err((1, "storage_fault".into()));
        }
        let floor_rem = effective_restriction_remaining_secs(
            inner.traffic.server_not_before_unix,
            now_unix,
            inner.traffic.restriction_until_mono_ms.div_ceil(1_000),
            now_mono / 1_000,
        );
        if floor_rem > 0 {
            let reason = inner
                .traffic
                .restriction_reason
                .clone()
                .unwrap_or_else(|| "server_restriction".into());
            return Err((floor_rem, reason));
        }
        let breaker_blocks = |state: BreakerState, until_ms: u64, cur: u64| -> Option<u64> {
            match state {
                BreakerState::HalfOpen => Some(1),
                BreakerState::Open => {
                    if is_safe_probe_eligible && cur >= until_ms {
                        None
                    } else {
                        Some(until_ms.saturating_sub(cur).div_ceil(1_000).max(1))
                    }
                }
                BreakerState::Closed | BreakerState::Suspect => None,
            }
        };
        if let Some(rem) = breaker_blocks(
            inner.traffic.breaker.state,
            inner.traffic.breaker.until_ms,
            now_mono,
        ) {
            return Err((rem, "circuit_breaker_open".into()));
        }
        let base_slot = inner
            .traffic
            .last_dispatch_mono_ms
            .map_or(now_mono, |last| last.saturating_add(min_spacing_ms))
            .max(now_mono);
        if now_mono > request_deadline_mono_ms {
            let rem = base_slot.saturating_sub(now_mono).div_ceil(1_000).max(1);
            return Err((rem, "min_spacing".into()));
        }
        if base_slot <= now_mono && inner.traffic.continuation_reservation.is_none() {
            return Ok(None);
        }
        let target_slot = match inner.traffic.continuation_reservation {
            Some((_, existing_slot)) => existing_slot.saturating_add(min_spacing_ms).max(base_slot),
            None => base_slot,
        };
        if !can_wait_for_continuation_slot(target_slot, now_mono, request_deadline_mono_ms, false) {
            let rem = target_slot.saturating_sub(now_mono).div_ceil(1_000).max(1);
            return Err((rem, "min_spacing".into()));
        }
        let mut guard = if inner.traffic.continuation_reservation.is_none() {
            inner.next_probe_ticket = inner.next_probe_ticket.wrapping_add(1).max(1);
            let ticket = inner.next_probe_ticket;
            inner.traffic.continuation_reservation = Some((ticket, target_slot));
            Some(ContinuationSlotGuard {
                daemon: self,
                ticket,
                armed: true,
            })
        } else {
            None
        };

        loop {
            let cur_unix = now_unix_secs();
            let cur_mono = self.mono_ms();
            if self.is_draining() {
                drop(inner);
                drop(guard);
                return Err((1, "shutting_down".into()));
            }
            if inner.storage_fault.is_some() {
                drop(inner);
                drop(guard);
                return Err((1, "storage_fault".into()));
            }
            let restr_rem = effective_restriction_remaining_secs(
                inner.traffic.server_not_before_unix,
                cur_unix,
                inner.traffic.restriction_until_mono_ms.div_ceil(1_000),
                cur_mono / 1_000,
            );
            if restr_rem > 0 {
                let reason = inner
                    .traffic
                    .restriction_reason
                    .clone()
                    .unwrap_or_else(|| "server_restriction".into());
                if let Some(g) = guard.take() {
                    g.consume_under_lock(&mut inner);
                }
                return Err((restr_rem, reason));
            }
            if let Some(rem) = breaker_blocks(
                inner.traffic.breaker.state,
                inner.traffic.breaker.until_ms,
                cur_mono,
            ) {
                if let Some(g) = guard.take() {
                    g.consume_under_lock(&mut inner);
                }
                return Err((rem, "circuit_breaker_open".into()));
            }
            if cur_mono > request_deadline_mono_ms {
                let rem = target_slot.saturating_sub(cur_mono).div_ceil(1_000).max(1);
                if let Some(g) = guard.take() {
                    g.consume_under_lock(&mut inner);
                }
                return Err((rem, "min_spacing".into()));
            }
            if cur_mono >= target_slot {
                return Ok(guard);
            }
            let wake_at = target_slot.min(request_deadline_mono_ms);
            let rem_ms = wake_at.saturating_sub(cur_mono).max(1);
            let (next_guard, _) = self
                .attempt_condvar
                .wait_timeout(inner, Duration::from_millis(rem_ms))
                .unwrap_or_else(|e| e.into_inner());
            inner = next_guard;
        }
    }

    pub(super) fn record_traffic_outcome(
        &self,
        inner: &mut DaemonInner,
        ctx: TrafficOutcomeContext,
        transport_res: &TransportResult,
    ) {
        let TrafficOutcomeContext {
            category,
            seq,
            binding_epoch,
            probe_owner,
            end_unix,
            end_mono,
        } = ctx;

        let prev_breaker = inner.traffic.breaker;
        let generation_matches = inner.binding_epoch == binding_epoch;
        let stagger = deterministic_stagger(
            &self.runtime_cache.authority_uuid,
            seq,
            crate::traffic::MAX_STAGGER_SECONDS,
        );

        let (obs_kind, restriction, should_persist) = match transport_res {
            TransportResult::Response(resp) => {
                let obs = classify_http_response(
                    self.config.target.traffic,
                    resp.status,
                    &resp.traffic_headers,
                    &resp.body,
                    end_unix,
                );
                let kind =
                    if obs.restriction.is_some() && obs.breaker_event == BreakerEvent::Neutral {
                        HttpObservationKindCore::RateLimited429Or403
                    } else if resp.status == 402 {
                        HttpObservationKindCore::Complete402
                    } else if category == ActivityCategory::Identity && resp.status == 401 {
                        HttpObservationKindCore::IdentityProbe401
                    } else if resp.status == 401 || resp.status == 403 {
                        HttpObservationKindCore::Ordinary401OrPermission403
                    } else if (200..300).contains(&resp.status) {
                        HttpObservationKindCore::Complete2xx
                    } else if matches!(resp.status, 502..=504) {
                        HttpObservationKindCore::ServiceUnavailable502To504
                    } else {
                        HttpObservationKindCore::OtherCompleteStatus
                    };
                (kind, obs.restriction, true)
            }
            TransportResult::PartialResponse {
                status,
                traffic_headers,
                fault,
            } => {
                let obs = classify_http_response(
                    self.config.target.traffic,
                    *status,
                    traffic_headers,
                    &[],
                    end_unix,
                );
                let kind = if matches!(
                    *fault,
                    TransportFault::ResponseTooLarge | TransportFault::UnsupportedContentEncoding
                ) {
                    HttpObservationKindCore::OversizedOrUnsupportedEncoding
                } else if obs.restriction.is_some() {
                    HttpObservationKindCore::InterruptedWithRateLimitHeaders
                } else {
                    HttpObservationKindCore::PostDispatchTransportInterruption
                };
                (kind, obs.restriction, true)
            }
            TransportResult::LocalAbort(_) => {
                (HttpObservationKindCore::LocalPreDispatchAbort, None, false)
            }
            TransportResult::Uncertain(fault) => {
                let kind = if matches!(
                    *fault,
                    TransportFault::ResponseTooLarge | TransportFault::UnsupportedContentEncoding
                ) {
                    HttpObservationKindCore::OversizedOrUnsupportedEncoding
                } else {
                    HttpObservationKindCore::PostDispatchTransportInterruption
                };
                (kind, None, true)
            }
        };

        if let Some(ref restr) = restriction {
            inner.activity.record_restricted(category);
            inner.traffic.record_restriction(restr, end_unix, end_mono);
            self.attempt_condvar.notify_all();
        }
        inner.traffic.breaker = apply_observation_to_breaker(
            inner.traffic.breaker,
            obs_kind,
            end_mono,
            seq,
            probe_owner,
            generation_matches,
            false,
            stagger,
        );

        if should_persist {
            let next_breaker = inner.traffic.breaker;
            let breaker_semantic_changed = next_breaker.state != prev_breaker.state
                || next_breaker.strikes != prev_breaker.strikes
                || next_breaker.last_failure_ms != prev_breaker.last_failure_ms
                || next_breaker.until_ms != prev_breaker.until_ms
                || next_breaker.owner != prev_breaker.owner;
            let clock_disc_changed = inner.traffic.clock_discontinuity.is_some()
                && inner.traffic.clock_discontinuity != inner.persisted_clock_discontinuity;
            if (breaker_semantic_changed || restriction.is_some())
                && let Err(e) = inner
                    .store
                    .persist_traffic_state(&next_breaker, restriction.as_ref())
            {
                self.latch_fault(inner, format!("traffic_persist_failed:{e}"));
            }
            if clock_disc_changed && let Some(ref disc) = inner.traffic.clock_discontinuity.clone()
            {
                if let Err(e) = inner.store.latch_clock_discontinuity(disc) {
                    self.latch_fault(inner, format!("clock_discontinuity_persist_failed:{e}"));
                } else {
                    inner.persisted_clock_discontinuity = Some(disc.clone());
                }
            }
        }
    }

    pub(super) fn execute_traffic_managed_request(
        &self,
        category: ActivityCategory,
        safe_probe_eligible: bool,
        req: &HttpRequestSpec<'_>,
    ) -> Result<TransportResult, String> {
        self.execute_traffic_managed_request_inner(
            category,
            safe_probe_eligible,
            req,
            None,
            None,
            None,
        )
    }

    pub(super) fn execute_traffic_managed_request_inner(
        &self,
        category: ActivityCategory,
        safe_probe_eligible: bool,
        req: &HttpRequestSpec<'_>,
        lookup_reservation: Option<(&str, u32)>,
        expected_binding_epoch: Option<u64>,
        continuation_slot: Option<ContinuationSlotGuard<'_>>,
    ) -> Result<TransportResult, String> {
        let seq = self.next_traffic_seq.fetch_add(1, Ordering::AcqRel);
        let probe_owner: Option<u64>;
        let start_binding_epoch: u64;

        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now_unix = now_unix_secs();
            let now_mono = self.mono_ms();
            if self.is_draining() {
                return Err("outbound_gate:shutting_down".into());
            }
            if let Some(ref fault) = inner.storage_fault {
                return Err(format!("storage_fault:{fault}"));
            }
            let auth = match self.ensure_origin_matches_pinned(&mut inner) {
                Ok(a) => a,
                Err(e) => return Err(format!("origin_mismatch:{e}")),
            };
            if category == ActivityCategory::Read
                && let Err(gate) = self.check_ordinary_outbound_gate(&inner, &auth)
            {
                return Err(match gate {
                    OutboundGate::Unbound => "outbound_gate:unbound".into(),
                    OutboundGate::Paused => "outbound_gate:paused".into(),
                    OutboundGate::BindingUnverified { retry_after } => {
                        format!("outbound_gate:binding_unverified:{retry_after}")
                    }
                    OutboundGate::ShuttingDown => "outbound_gate:shutting_down".into(),
                    OutboundGate::OriginMismatch => "origin_mismatch:origin_drift".into(),
                    OutboundGate::StorageFault(f) => format!("storage_fault:{f}"),
                });
            }
            if matches!(category, ActivityCategory::Read | ActivityCategory::Lookup)
                && let Some(exp) = expected_binding_epoch
                && inner.binding_epoch != exp
            {
                return Err("outbound_gate:binding_unverified:1".into());
            }
            let ticket = continuation_slot
                .as_ref()
                .map(ContinuationSlotGuard::ticket);
            inner.activity.record_logical(category);
            if let Some((retry_after, reason)) = inner.traffic.check_dispatch_deferral_with_ticket(
                safe_probe_eligible,
                now_unix,
                now_mono,
                ticket,
            ) {
                inner.activity.record_deferred(category);
                return Err(format!("traffic_restricted:{retry_after}:{reason}"));
            }
            let pending_probe =
                if safe_probe_eligible && inner.traffic.breaker.state == BreakerState::Open {
                    let claimed = claim_probe(inner.traffic.breaker, now_mono, seq, true);
                    if claimed.won {
                        Some(claimed.breaker)
                    } else {
                        inner.activity.record_deferred(category);
                        return Err("traffic_restricted:1:circuit_breaker_probe_busy".into());
                    }
                } else {
                    None
                };
            if let Some((att_ref, max_lookups)) = lookup_reservation {
                match inner.store.try_reserve_lookup(att_ref, max_lookups) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(format!("lookup_limit_reached:{max_lookups}"));
                    }
                    Err(e) => {
                        return Err(format!("storage_error:{e}"));
                    }
                }
            }
            if let Some(next_breaker) = pending_probe {
                inner.traffic.breaker = next_breaker;
                probe_owner = Some(seq);
            } else {
                probe_owner = None;
            }
            if let Some(slot) = continuation_slot {
                slot.consume_under_lock(&mut inner);
            }
            inner.traffic.last_dispatch_mono_ms = Some(self.mono_ms());
            start_binding_epoch = inner.binding_epoch;
            inner.activity.record_wire_attempt(category);
        }

        let transport_res = self.runtime_cache.http.execute_single_send(req);

        let end_unix = now_unix_secs();
        let end_mono = self.mono_ms();
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.record_traffic_outcome(
            &mut inner,
            TrafficOutcomeContext {
                category,
                seq,
                binding_epoch: start_binding_epoch,
                probe_owner,
                end_unix,
                end_mono,
            },
            &transport_res,
        );

        Ok(transport_res)
    }
}
