#![forbid(unsafe_code)]

use crate::binding::LoadedCredential;
use crate::daemon::{DaemonInner, TargetDaemon};
use crate::os::now_unix_secs;
use crate::storage::{AuthorityGateRow, AuthorityRow, LifecycleState};
use crate::traffic::{
    ActivityCategory, BreakerEvent, apply_breaker_event, apply_oversized_response_breaker,
    claim_probe, classify_http_response, deterministic_stagger, release_probe,
};
use crate::transport::{HttpRequestSpec, TransportFault, TransportResult};
use std::sync::atomic::Ordering;
use ureq::http::header::{HeaderName, HeaderValue};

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
            inner.binding_verified_this_boot = false;
            inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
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
            inner.binding_verified_this_boot = false;
            inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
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

    pub(super) fn record_traffic_outcome(
        &self,
        inner: &mut DaemonInner,
        ctx: TrafficOutcomeContext,
        transport_res: &TransportResult,
    ) {
        let TrafficOutcomeContext {
            category,
            seq,
            probe_owner,
            end_unix,
            end_mono,
        } = ctx;

        let prev_breaker = inner.traffic.breaker;
        let stagger = deterministic_stagger(
            &self.runtime_cache.authority_uuid,
            seq,
            crate::traffic::MAX_STAGGER_SECONDS,
        );

        let persist_obs = match transport_res {
            TransportResult::Response(resp) => {
                let obs = classify_http_response(
                    self.config.target.traffic,
                    resp.status,
                    &resp.traffic_headers,
                    &resp.body,
                    end_unix,
                );
                if let Some(ref restr) = obs.restriction {
                    inner.activity.record_restricted(category);
                    inner.traffic.record_restriction(restr, end_unix, end_mono);
                }
                if obs.breaker_event == BreakerEvent::Neutral {
                    if let Some(owner) = probe_owner {
                        inner.traffic.breaker =
                            release_probe(inner.traffic.breaker, owner, true, true, end_mono);
                    }
                } else {
                    inner.traffic.breaker = apply_breaker_event(
                        inner.traffic.breaker,
                        obs.breaker_event,
                        end_mono,
                        seq,
                        probe_owner,
                        true,
                        false,
                        stagger,
                    );
                }
                Some(obs.restriction)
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
                if let Some(ref restr) = obs.restriction {
                    inner.activity.record_restricted(category);
                    inner.traffic.record_restriction(restr, end_unix, end_mono);
                }
                if matches!(
                    *fault,
                    TransportFault::ResponseTooLarge | TransportFault::UnsupportedContentEncoding
                ) {
                    inner.traffic.breaker = apply_oversized_response_breaker(
                        inner.traffic.breaker,
                        probe_owner,
                        end_mono,
                    );
                } else {
                    inner.traffic.breaker = apply_breaker_event(
                        inner.traffic.breaker,
                        BreakerEvent::Outage,
                        end_mono,
                        seq,
                        probe_owner,
                        true,
                        false,
                        stagger,
                    );
                }
                Some(obs.restriction)
            }
            TransportResult::LocalAbort(_) => {
                if let Some(owner) = probe_owner {
                    inner.traffic.breaker =
                        release_probe(inner.traffic.breaker, owner, true, false, end_mono);
                }
                None
            }
            TransportResult::Uncertain(fault) => {
                if *fault == TransportFault::ResponseTooLarge {
                    inner.traffic.breaker = apply_oversized_response_breaker(
                        inner.traffic.breaker,
                        probe_owner,
                        end_mono,
                    );
                    Some(None)
                } else {
                    inner.traffic.breaker = apply_breaker_event(
                        inner.traffic.breaker,
                        BreakerEvent::Outage,
                        end_mono,
                        seq,
                        probe_owner,
                        true,
                        false,
                        stagger,
                    );
                    Some(None)
                }
            }
        };

        if let Some(restriction) = persist_obs {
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
        self.execute_traffic_managed_request_inner(category, safe_probe_eligible, req, None, None)
    }

    pub(super) fn execute_traffic_managed_request_inner(
        &self,
        category: ActivityCategory,
        safe_probe_eligible: bool,
        req: &HttpRequestSpec<'_>,
        lookup_reservation: Option<(&str, u32)>,
        expected_binding_epoch: Option<u64>,
    ) -> Result<TransportResult, String> {
        let seq = self.next_traffic_seq.fetch_add(1, Ordering::AcqRel);
        let probe_owner: Option<u64>;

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
            if category == ActivityCategory::Read {
                if let Err(gate) = self.check_ordinary_outbound_gate(&inner, &auth) {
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
                if let Some(exp) = expected_binding_epoch
                    && inner.binding_epoch != exp
                {
                    return Err("outbound_gate:binding_unverified:1".into());
                }
            }
            inner.activity.record_logical(category);
            if let Some((retry_after, reason)) =
                inner
                    .traffic
                    .check_dispatch_deferral(safe_probe_eligible, now_unix, now_mono)
            {
                inner.activity.record_deferred(category);
                return Err(format!("traffic_restricted:{retry_after}:{reason}"));
            }
            let pending_probe = if safe_probe_eligible
                && inner.traffic.breaker.state == crate::traffic::BreakerState::Open
            {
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
            inner.traffic.last_dispatch_mono_ms = Some(self.mono_ms());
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
                probe_owner,
                end_unix,
                end_mono,
            },
            &transport_res,
        );

        Ok(transport_res)
    }
}
