#![forbid(unsafe_code)]

use crate::binding::{
    CredentialFileStamp, LoadedCredential, binding_scope_for_target, compute_authority_binding,
    credential_generation, extract_principal, load_credential,
};
use crate::daemon::outbound::{ContinuationSlotGuard, OutboundGate};
use crate::daemon::{BindingProbe, TargetDaemon};
use crate::ipc::{
    DEFAULT_IPC_TIMEOUT_SECS, IpcResponse, MAX_WAIT_SECS, NextAction, UNCERTAIN_DIRECTIVE,
};
use crate::json_strict::{canonical_json, decode_strict, fingerprint_u64, json_pointer};
use crate::os::{now_unix_secs, write_stderr_event_nonblocking};
use crate::policy_core::{
    ActivationCheckInput, ActivationDecision, VerificationPurposeCore,
    authorize_approval_decision_core, detect_backward_clock_step_core, drain_allows_new_admission,
    evaluate_binding_activation,
};
use crate::route::{AuthScheme, RotationMode, RouteKind, canonicalize_params_and_digest};
use crate::storage::{
    AdmissionDecision, AttemptRecord, AttemptView, CloseWorkError, CloseWorkOutcome, EvidenceInput,
    GuardedBindingUpdate, LifecycleState, MAX_APPROVAL_REASON_BYTES, ReplacementAdmissionRequest,
    ReplacementError, normalize_execution_id_json, normalize_execution_id_str,
};
use crate::traffic::{ActivityCategory, Breaker, BreakerState};
use crate::transport::{HttpRequestSpec, TransportResult};
use serde_json::{Value, json};
use std::sync::Arc;
use ureq::http::header::{ACCEPT, HeaderValue};

pub(super) struct BindingReady {
    pub(super) binding_fp: String,
    pub(super) credential: Option<Arc<LoadedCredential>>,
    pub(super) epoch: u64,
    pub(super) probed: bool,
}

fn validate_operator_reason(reason: &str, flag: &str) -> Result<(), Box<IpcResponse>> {
    if reason.trim().is_empty()
        || reason.len() > MAX_APPROVAL_REASON_BYTES
        || reason.bytes().any(|b| b <= 0x1F || b == 0x7F)
    {
        return Err(Box::new(IpcResponse::local_error(
            "invalid_arguments",
            format!(
                "resolve {flag} --reason must be 1..={MAX_APPROVAL_REASON_BYTES} non-blank UTF-8 bytes without ASCII control characters"
            ),
        )));
    }
    Ok(())
}

#[derive(Clone)]
struct BindingSnapshot {
    authority_uuid: String,
    origin: String,
    principal_id: Option<String>,
    binding_fp: Option<String>,
    credential_fp: String,
    lifecycle: LifecycleState,
    epoch: u64,
    candidate_gen: String,
    candidate_file_stamp: Option<CredentialFileStamp>,
    purpose: VerificationPurposeCore,
}

enum BindingDecision {
    Ready(BindingReady),
    Probe {
        ticket: u64,
        snapshot: BindingSnapshot,
        candidate: Option<Arc<LoadedCredential>>,
    },
    Deferred(OutboundGate),
}

pub(super) enum BindingError {
    Deferred(OutboundGate),
    TrafficRestricted { retry_after: u64, reason: String },
    OriginMismatch,
    CredentialDrift,
    CredentialUnreadable(String),
    PrincipalDrift,
    VerificationFailed(String),
    CandidateSuperseded,
    PausedDuringVerification,
    StorageFault(String),
    StorageError(String),
}

struct BindingProbeGuard<'a> {
    daemon: &'a TargetDaemon,
    ticket: u64,
    armed: bool,
}

impl Drop for BindingProbeGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut inner = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
            if inner
                .binding_probe
                .as_ref()
                .is_some_and(|p| p.ticket == self.ticket)
            {
                inner.binding_probe = None;
                self.daemon.attempt_condvar.notify_all();
            }
        }
    }
}

struct WorkReconcileGuard {
    daemon: Arc<TargetDaemon>,
    work_id: String,
}

impl Drop for WorkReconcileGuard {
    fn drop(&mut self) {
        let mut inner = self.daemon.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.active_reconciliations.remove(&self.work_id);
        self.daemon.attempt_condvar.notify_all();
    }
}

impl TargetDaemon {
    fn acquire_work_reconcile_lock(
        self: &Arc<Self>,
        attempt_ref: &str,
    ) -> Result<(WorkReconcileGuard, AttemptRecord), Box<IpcResponse>> {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !drain_allows_new_admission(self.is_draining()) {
            return Err(Box::new(IpcResponse::deferred(
                "shutting_down",
                NextAction::RetrySameRequest,
                Some(1),
                "Daemon is shutting down; retry reconciliation after restart.",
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
        let att = match inner.store.load_attempt_by_ref(attempt_ref) {
            Ok(Some(a)) => a,
            Ok(None) => {
                return Err(Box::new(IpcResponse::refused(
                    "not_found",
                    format!("attempt '{attempt_ref}' not found"),
                    None,
                )));
            }
            Err(e) => return Err(Box::new(IpcResponse::uncertain("storage_error", e, None))),
        };
        if inner.active_senders.contains_key(attempt_ref)
            || inner.has_active_sender_for_work(&att.work_id)
        {
            return Err(Box::new(IpcResponse::refused(
                "live_sender_active",
                format!(
                    "refusing resolve while work for attempt '{attempt_ref}' has an active sender"
                ),
                None,
            )));
        }
        if inner.active_reconciliations.contains(&att.work_id) {
            return Err(Box::new(IpcResponse::refused(
                "reconciliation_in_progress",
                format!(
                    "another reconciliation operation is already active for work_key '{}'",
                    att.work_key
                ),
                Some(json!({ "work_key": att.work_key, "attempt_ref": att.attempt_ref })),
            )));
        }
        inner.active_reconciliations.insert(att.work_id.clone());
        let guard = WorkReconcileGuard {
            daemon: Arc::clone(self),
            work_id: att.work_id.clone(),
        };
        Ok((guard, att))
    }

    pub fn verify_binding_live(&self, allow_initial_bind: bool) -> Result<String, String> {
        let purpose = if allow_initial_bind {
            VerificationPurposeCore::InitialBind
        } else {
            VerificationPurposeCore::Boot
        };
        match self.ensure_binding_current(purpose) {
            Ok(ready) => Ok(ready.binding_fp),
            Err(BindingError::OriginMismatch) => Err("target_origin_drift_detected".into()),
            Err(BindingError::CredentialDrift) => Err("credential_drift".into()),
            Err(BindingError::CredentialUnreadable(e)) => Err(format!("credential_unreadable:{e}")),
            Err(BindingError::PrincipalDrift) => Err("remote_principal_changed".into()),
            Err(BindingError::TrafficRestricted {
                retry_after,
                reason,
            }) => Err(format!("traffic_restricted:{retry_after}:{reason}")),
            Err(BindingError::Deferred(OutboundGate::ShuttingDown)) => Err("shutting_down".into()),
            Err(BindingError::Deferred(OutboundGate::Unbound)) => Err("unbound".into()),
            Err(BindingError::Deferred(OutboundGate::Paused)) => Err("paused".into()),
            Err(BindingError::Deferred(OutboundGate::BindingUnverified { .. })) => {
                Err("binding_unverified".into())
            }
            Err(BindingError::Deferred(OutboundGate::OriginMismatch)) => {
                Err("target_origin_drift_detected".into())
            }
            Err(BindingError::Deferred(OutboundGate::StorageFault(f)))
            | Err(BindingError::StorageFault(f)) => Err(format!("storage_fault:{f}")),
            Err(BindingError::VerificationFailed(e)) | Err(BindingError::StorageError(e)) => Err(e),
            Err(BindingError::CandidateSuperseded) => {
                Err("credential changed during binding verification".into())
            }
            Err(BindingError::PausedDuringVerification) => {
                Err("paused during binding verification".into())
            }
        }
    }

    pub(super) fn ensure_binding_current(
        &self,
        purpose: VerificationPurposeCore,
    ) -> Result<BindingReady, BindingError> {
        match self.prepare_binding(purpose)? {
            BindingDecision::Ready(ready) => Ok(ready),
            BindingDecision::Deferred(gate) => Err(BindingError::Deferred(gate)),
            BindingDecision::Probe {
                ticket,
                snapshot,
                candidate,
            } => {
                let mut probe_guard = BindingProbeGuard {
                    daemon: self,
                    ticket,
                    armed: true,
                };
                let outcome = self.verify_candidate(&snapshot, candidate.as_deref());
                let res = self.finish_binding_probe(ticket, &snapshot, candidate, outcome);
                probe_guard.armed = false;
                res
            }
        }
    }

    fn prepare_binding(
        &self,
        purpose: VerificationPurposeCore,
    ) -> Result<BindingDecision, BindingError> {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_draining() {
            return Ok(BindingDecision::Deferred(OutboundGate::ShuttingDown));
        }
        if let Some(ref fault) = inner.storage_fault {
            return Ok(BindingDecision::Deferred(OutboundGate::StorageFault(
                fault.clone(),
            )));
        }
        let auth = match self.ensure_origin_matches_pinned(&mut inner) {
            Ok(a) => a,
            Err(_) => return Err(BindingError::OriginMismatch),
        };

        if matches!(
            purpose,
            VerificationPurposeCore::Boot | VerificationPurposeCore::Rotation
        ) {
            match auth.lifecycle {
                LifecycleState::Unbound => {
                    return Ok(BindingDecision::Deferred(OutboundGate::Unbound));
                }
                LifecycleState::Paused => {
                    return Ok(BindingDecision::Deferred(OutboundGate::Paused));
                }
                LifecycleState::Running => {}
            }
        }

        let latest_cred = match load_credential(inner.store.root_dir(), &self.config) {
            Ok(c) => c,
            Err(e) => {
                inner.advance_binding_epoch();
                if let Err(pe) = self.set_lifecycle_committed(
                    &mut inner,
                    LifecycleState::Paused,
                    Some("credential_unreadable"),
                ) {
                    self.latch_fault(&mut inner, format!("pause_persist_failed:{pe}"));
                    return Err(BindingError::StorageFault(format!(
                        "credential unreadable ({e}) and pause persistence failed: {pe}"
                    )));
                }
                return Err(BindingError::CredentialUnreadable(e));
            }
        };
        let latest_gen = credential_generation(&latest_cred);
        let initial_unbound =
            auth.lifecycle == LifecycleState::Unbound && auth.principal_id.is_none();
        let credential_changed = !initial_unbound && latest_gen != auth.credential_fp;

        if matches!(
            purpose,
            VerificationPurposeCore::Boot | VerificationPurposeCore::Rotation
        ) {
            if !credential_changed
                && inner.binding_verified_this_boot
                && inner.binding_probe.is_none()
                && credential_generation(&inner.credential) == auth.credential_fp
            {
                let binding_fp = auth.binding_fp.unwrap_or_else(|| {
                    compute_authority_binding(
                        &self.config.target.origin,
                        "unbound",
                        binding_scope_for_target(&self.config),
                    )
                });
                return Ok(BindingDecision::Ready(BindingReady {
                    binding_fp,
                    credential: inner.credential.clone(),
                    epoch: inner.binding_epoch,
                    probed: false,
                }));
            }
            if credential_changed
                && (self.config.target.auth.rotation_mode == RotationMode::Pause
                    || auth.principal_id.is_none()
                    || auth.binding_fp.is_none())
            {
                inner.advance_binding_epoch();
                if let Err(pe) = self.set_lifecycle_committed(
                    &mut inner,
                    LifecycleState::Paused,
                    Some("credential_drift_detected"),
                ) {
                    self.latch_fault(&mut inner, format!("pause_persist_failed:{pe}"));
                    return Err(BindingError::StorageFault(format!(
                        "credential drift detected and pause persistence failed: {pe}"
                    )));
                }
                return Err(BindingError::CredentialDrift);
            }
        } else if purpose == VerificationPurposeCore::Resume
            && credential_changed
            && self.config.target.identity_path.is_none()
            && auth.principal_id.is_some()
        {
            return Err(BindingError::VerificationFailed(
                "cannot verify rotated credential without target.identity_path".into(),
            ));
        }

        if inner.binding_probe.is_some() {
            return Ok(BindingDecision::Deferred(OutboundGate::BindingUnverified {
                retry_after: 1,
            }));
        }

        let effective_purpose = if credential_changed && purpose == VerificationPurposeCore::Boot {
            VerificationPurposeCore::Rotation
        } else {
            purpose
        };
        inner.next_probe_ticket = inner.next_probe_ticket.wrapping_add(1).max(1);
        let ticket = inner.next_probe_ticket;
        inner.binding_verified_this_boot = false;
        inner.binding_probe = Some(BindingProbe {
            ticket,
            epoch: inner.binding_epoch,
            candidate_generation: latest_gen.clone(),
            purpose: effective_purpose,
        });
        let snapshot = BindingSnapshot {
            authority_uuid: auth.authority_uuid,
            origin: auth.target_origin,
            principal_id: auth.principal_id,
            binding_fp: auth.binding_fp,
            credential_fp: auth.credential_fp,
            lifecycle: auth.lifecycle,
            epoch: inner.binding_epoch,
            candidate_gen: latest_gen,
            candidate_file_stamp: latest_cred.as_deref().map(LoadedCredential::file_stamp),
            purpose: effective_purpose,
        };
        Ok(BindingDecision::Probe {
            ticket,
            snapshot,
            candidate: latest_cred,
        })
    }

    fn verify_candidate(
        &self,
        snapshot: &BindingSnapshot,
        candidate: Option<&LoadedCredential>,
    ) -> Result<String, BindingError> {
        let principal_id = if let Some(id_path) = &self.config.target.identity_path {
            let pointer = self
                .config
                .target
                .identity_pointer
                .as_deref()
                .ok_or_else(|| {
                    BindingError::VerificationFailed("missing target.identity_pointer".into())
                })?;
            let mut headers = self
                .build_base_headers(None, None)
                .map_err(BindingError::VerificationFailed)?;
            headers.push((ACCEPT, HeaderValue::from_static("application/json")));
            let req = HttpRequestSpec {
                method: "GET",
                base_url: self.config.effective_base_url(),
                resolved_path: id_path,
                headers,
                body: None,
                credential: candidate,
                is_mutation: false,
                timeout_ms: self.config.target.limits.request_timeout_ms,
            };
            let resp = match self.execute_traffic_managed_request(
                ActivityCategory::Identity,
                true,
                &req,
            ) {
                Ok(r) => r,
                Err(msg) if msg.starts_with("traffic_restricted:") => {
                    let parts: Vec<&str> = msg.splitn(3, ':').collect();
                    let secs = parts
                        .get(1)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(5);
                    let reason = parts.get(2).copied().unwrap_or("traffic_restricted");
                    return Err(BindingError::TrafficRestricted {
                        retry_after: secs,
                        reason: reason.to_owned(),
                    });
                }
                Err(msg) if msg == "outbound_gate:shutting_down" => {
                    return Err(BindingError::Deferred(OutboundGate::ShuttingDown));
                }
                Err(msg) if msg.starts_with("origin_mismatch:") => {
                    return Err(BindingError::OriginMismatch);
                }
                Err(msg) if msg.starts_with("storage_fault:") => {
                    return Err(BindingError::StorageFault(msg));
                }
                Err(e) => return Err(BindingError::VerificationFailed(e)),
            };
            let obs = match resp {
                TransportResult::Response(r) if (200..300).contains(&r.status) => r,
                TransportResult::Response(r) => {
                    let now_u = now_unix_secs();
                    let traffic_obs = crate::traffic::classify_http_response(
                        self.config.target.traffic,
                        r.status,
                        &r.traffic_headers,
                        &r.body,
                        now_u,
                    );
                    if let Some(restr) = traffic_obs.restriction {
                        let retry_after = restr.not_before_unix.saturating_sub(now_u).max(1) as u64;
                        return Err(BindingError::TrafficRestricted {
                            retry_after,
                            reason: restr.reason,
                        });
                    }
                    return Err(BindingError::VerificationFailed(format!(
                        "identity endpoint returned HTTP {}",
                        r.status
                    )));
                }
                TransportResult::PartialResponse {
                    status,
                    traffic_headers,
                    fault,
                } => {
                    let now_u = now_unix_secs();
                    let traffic_obs = crate::traffic::classify_http_response(
                        self.config.target.traffic,
                        status,
                        &traffic_headers,
                        &[],
                        now_u,
                    );
                    if let Some(restr) = traffic_obs.restriction {
                        let retry_after = restr.not_before_unix.saturating_sub(now_u).max(1) as u64;
                        return Err(BindingError::TrafficRestricted {
                            retry_after,
                            reason: restr.reason,
                        });
                    }
                    return Err(BindingError::VerificationFailed(format!(
                        "identity endpoint failed: {}",
                        fault.as_str()
                    )));
                }
                TransportResult::LocalAbort(fault) | TransportResult::Uncertain(fault) => {
                    return Err(BindingError::VerificationFailed(format!(
                        "identity endpoint failed: {}",
                        fault.as_str()
                    )));
                }
            };
            let guard = candidate.map(LoadedCredential::echo_guard);
            extract_principal(&obs.body, pointer, guard)
                .map_err(BindingError::VerificationFailed)?
        } else {
            "unprobed_origin".to_owned()
        };

        if let Some(ref pinned) = snapshot.principal_id
            && pinned != &principal_id
            && snapshot.purpose != VerificationPurposeCore::InitialBind
        {
            return Err(BindingError::PrincipalDrift);
        }

        let expected_bfp = compute_authority_binding(
            &self.config.target.origin,
            &principal_id,
            binding_scope_for_target(&self.config),
        );
        if let Some(ref pinned_bfp) = snapshot.binding_fp
            && pinned_bfp != &expected_bfp
            && snapshot.purpose != VerificationPurposeCore::InitialBind
        {
            return Err(BindingError::VerificationFailed(
                "binding_scope_changed".into(),
            ));
        }

        Ok(principal_id)
    }

    fn finish_binding_probe(
        &self,
        ticket: u64,
        snapshot: &BindingSnapshot,
        candidate: Option<Arc<LoadedCredential>>,
        outcome: Result<String, BindingError>,
    ) -> Result<BindingReady, BindingError> {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let ticket_matches = inner.binding_probe.as_ref().is_some_and(|p| {
            p.ticket == ticket
                && p.epoch == snapshot.epoch
                && p.candidate_generation == snapshot.candidate_gen
                && p.purpose == snapshot.purpose
        });
        if inner
            .binding_probe
            .as_ref()
            .is_some_and(|p| p.ticket == ticket)
        {
            inner.binding_probe = None;
        }
        let still_current = ticket_matches
            && inner.binding_epoch == snapshot.epoch
            && !self.is_draining()
            && inner.storage_fault.is_none();

        let principal_id = match outcome {
            Ok(pid) => pid,
            Err(err) => {
                let pause_reason = match &err {
                    BindingError::PrincipalDrift => Some("principal_drift_detected"),
                    BindingError::VerificationFailed(_) => Some("binding_verification_failed"),
                    _ => None,
                };
                if let Some(reason) = pause_reason
                    && still_current
                {
                    match load_credential(inner.store.root_dir(), &self.config) {
                        Ok(recheck) => {
                            let same_gen =
                                credential_generation(&recheck) == snapshot.candidate_gen;
                            let same_stamp = recheck.as_deref().map(LoadedCredential::file_stamp)
                                == snapshot.candidate_file_stamp;
                            if !same_gen || !same_stamp {
                                self.attempt_condvar.notify_all();
                                return Err(BindingError::CandidateSuperseded);
                            }
                        }
                        Err(e) => {
                            inner.advance_binding_epoch();
                            if let Err(pe) = self.set_lifecycle_committed(
                                &mut inner,
                                LifecycleState::Paused,
                                Some("credential_unreadable"),
                            ) {
                                self.latch_fault(&mut inner, format!("pause_persist_failed:{pe}"));
                                self.attempt_condvar.notify_all();
                                return Err(BindingError::StorageFault(format!(
                                    "credential unreadable ({e}) and pause persistence failed: {pe}"
                                )));
                            }
                            self.attempt_condvar.notify_all();
                            return Err(BindingError::CredentialUnreadable(e));
                        }
                    }
                    inner.advance_binding_epoch();
                    if let Err(pe) = self.set_lifecycle_committed(
                        &mut inner,
                        LifecycleState::Paused,
                        Some(reason),
                    ) {
                        self.latch_fault(&mut inner, format!("pause_persist_failed:{pe}"));
                        self.attempt_condvar.notify_all();
                        return Err(BindingError::StorageFault(format!(
                            "{reason} and pause persistence failed: {pe}"
                        )));
                    }
                }
                self.attempt_condvar.notify_all();
                return Err(err);
            }
        };

        let cur_auth = match inner.store.load_authority() {
            Ok(a) => a,
            Err(e) => {
                self.attempt_condvar.notify_all();
                return Err(BindingError::StorageError(e));
            }
        };
        let recheck = match load_credential(inner.store.root_dir(), &self.config) {
            Ok(c) => c,
            Err(e) => {
                if still_current {
                    inner.advance_binding_epoch();
                    if let Err(pe) = self.set_lifecycle_committed(
                        &mut inner,
                        LifecycleState::Paused,
                        Some("credential_unreadable"),
                    ) {
                        self.latch_fault(&mut inner, format!("pause_persist_failed:{pe}"));
                        self.attempt_condvar.notify_all();
                        return Err(BindingError::StorageFault(format!(
                            "credential unreadable ({e}) and pause persistence failed: {pe}"
                        )));
                    }
                }
                self.attempt_condvar.notify_all();
                return Err(BindingError::CredentialUnreadable(e));
            }
        };

        let candidate_gen_matches = credential_generation(&recheck) == snapshot.candidate_gen;
        let file_stamp_matches =
            recheck.as_deref().map(LoadedCredential::file_stamp) == snapshot.candidate_file_stamp;
        let origin_matches = cur_auth.target_origin == self.config.target.origin
            && cur_auth.target_origin == snapshot.origin;
        let principal_matches = cur_auth.principal_id == snapshot.principal_id
            && (snapshot.purpose == VerificationPurposeCore::InitialBind
                || cur_auth
                    .principal_id
                    .as_deref()
                    .is_none_or(|p| p == principal_id));
        let input = ActivationCheckInput {
            purpose: snapshot.purpose,
            ticket_matches,
            epoch_matches: inner.binding_epoch == snapshot.epoch,
            draining: self.is_draining(),
            storage_fault: inner.storage_fault.is_some(),
            authority_uuid_matches: cur_auth.authority_uuid == snapshot.authority_uuid,
            origin_matches,
            principal_matches,
            prior_binding_matches: cur_auth.binding_fp == snapshot.binding_fp,
            prior_credential_matches: cur_auth.credential_fp == snapshot.credential_fp,
            candidate_generation_matches: candidate_gen_matches,
            file_stamp_matches,
            current_lifecycle: cur_auth.lifecycle.to_core(),
        };

        let decision = evaluate_binding_activation(input);
        let binding_fp = match decision {
            ActivationDecision::Discard => {
                self.attempt_condvar.notify_all();
                if self.is_draining() {
                    return Err(BindingError::Deferred(OutboundGate::ShuttingDown));
                }
                if let Some(ref f) = inner.storage_fault {
                    return Err(BindingError::StorageFault(f.clone()));
                }
                if !origin_matches {
                    if cur_auth.target_origin != self.config.target.origin {
                        let _ = self.ensure_origin_matches_pinned(&mut inner);
                    }
                    return Err(BindingError::OriginMismatch);
                }
                if cur_auth.lifecycle == LifecycleState::Paused {
                    return Err(BindingError::PausedDuringVerification);
                }
                if !candidate_gen_matches || !file_stamp_matches {
                    return Err(BindingError::CandidateSuperseded);
                }
                return Err(BindingError::Deferred(OutboundGate::BindingUnverified {
                    retry_after: 1,
                }));
            }
            ActivationDecision::ActivateKeepRunning => {
                let bfp = snapshot.binding_fp.clone().unwrap_or_else(|| {
                    compute_authority_binding(
                        &self.config.target.origin,
                        &principal_id,
                        binding_scope_for_target(&self.config),
                    )
                });
                if snapshot.candidate_gen != snapshot.credential_fp {
                    match inner.store.activate_rotated_credential(
                        &snapshot.authority_uuid,
                        &snapshot.origin,
                        &principal_id,
                        &bfp,
                        &snapshot.credential_fp,
                        &snapshot.candidate_gen,
                    ) {
                        Ok(true) => {
                            inner.credential_rotations_since_start =
                                inner.credential_rotations_since_start.saturating_add(1);
                            write_stderr_event_nonblocking(&format!(
                                "spent event=credential_rotated principal={principal_id}\n"
                            ));
                        }
                        Ok(false) => {
                            self.attempt_condvar.notify_all();
                            return Err(BindingError::Deferred(OutboundGate::BindingUnverified {
                                retry_after: 1,
                            }));
                        }
                        Err(e) => {
                            self.latch_fault(&mut inner, format!("rotation_activate_failed:{e}"));
                            self.attempt_condvar.notify_all();
                            return Err(BindingError::StorageFault(e));
                        }
                    }
                }
                bfp
            }
            ActivationDecision::ActivatePromoteRunning => {
                let bfp = compute_authority_binding(
                    &self.config.target.origin,
                    &principal_id,
                    binding_scope_for_target(&self.config),
                );
                let reset_breaker = (!self.config.has_safe_probe_route()
                    && inner.traffic.breaker.state == BreakerState::Open)
                    .then(Breaker::new);
                let wall_now = now_unix_secs();
                let clear_clock_to = if cur_auth.clock_discontinuity.is_some()
                    || inner.traffic.clock_discontinuity.is_some()
                    || inner.persisted_clock_discontinuity.is_some()
                    || wall_now <= 0
                    || detect_backward_clock_step_core(cur_auth.clock_high_water_unix, wall_now)
                {
                    if wall_now <= 0 {
                        self.attempt_condvar.notify_all();
                        return Err(BindingError::VerificationFailed(
                            "clock_discontinuity: host wall clock is non-positive".into(),
                        ));
                    }
                    Some(wall_now)
                } else {
                    None
                };
                match inner.store.commit_guarded_binding(GuardedBindingUpdate {
                    authority_uuid: &snapshot.authority_uuid,
                    target_origin: &snapshot.origin,
                    prior_lifecycle: snapshot.lifecycle,
                    prior_principal_id: snapshot.principal_id.as_deref(),
                    prior_binding_fp: snapshot.binding_fp.as_deref(),
                    prior_credential_fp: &snapshot.credential_fp,
                    new_principal_id: &principal_id,
                    new_credential_fp: &snapshot.candidate_gen,
                    new_binding_fp: &bfp,
                    next_lifecycle: LifecycleState::Running,
                    clear_pause_reason: true,
                    reset_breaker: reset_breaker.as_ref(),
                    clear_clock_discontinuity_to: clear_clock_to,
                }) {
                    Ok(true) => {
                        self.note_committed_lifecycle(&mut inner, LifecycleState::Running);
                        if let Some(new_br) = reset_breaker {
                            inner.traffic.breaker = new_br;
                        }
                        if let Some(wall_now) = clear_clock_to {
                            inner.traffic.clock_discontinuity = None;
                            inner.traffic.last_wall_unix = wall_now;
                            inner.persisted_clock_discontinuity = None;
                            inner.clock_anchor_unix = wall_now;
                            inner.clock_anchor_mono_secs = self.mono_ms() / 1_000;
                        }
                    }
                    Ok(false) => {
                        self.attempt_condvar.notify_all();
                        return Err(BindingError::PausedDuringVerification);
                    }
                    Err(e) => {
                        self.latch_fault(&mut inner, format!("resume_binding_persist_failed:{e}"));
                        self.attempt_condvar.notify_all();
                        return Err(BindingError::StorageFault(e));
                    }
                }
                bfp
            }
            ActivationDecision::ActivateInitialPaused => {
                let bfp = compute_authority_binding(
                    &self.config.target.origin,
                    &principal_id,
                    binding_scope_for_target(&self.config),
                );
                match inner.store.commit_guarded_binding(GuardedBindingUpdate {
                    authority_uuid: &snapshot.authority_uuid,
                    target_origin: &snapshot.origin,
                    prior_lifecycle: snapshot.lifecycle,
                    prior_principal_id: snapshot.principal_id.as_deref(),
                    prior_binding_fp: snapshot.binding_fp.as_deref(),
                    prior_credential_fp: &snapshot.credential_fp,
                    new_principal_id: &principal_id,
                    new_credential_fp: &snapshot.candidate_gen,
                    new_binding_fp: &bfp,
                    next_lifecycle: LifecycleState::Paused,
                    clear_pause_reason: false,
                    reset_breaker: None,
                    clear_clock_discontinuity_to: None,
                }) {
                    Ok(true) => {
                        self.note_committed_lifecycle(&mut inner, LifecycleState::Paused);
                    }
                    Ok(false) => {
                        self.attempt_condvar.notify_all();
                        return Err(BindingError::Deferred(OutboundGate::BindingUnverified {
                            retry_after: 1,
                        }));
                    }
                    Err(e) => {
                        self.latch_fault(&mut inner, format!("initial_bind_persist_failed:{e}"));
                        self.attempt_condvar.notify_all();
                        return Err(BindingError::StorageFault(e));
                    }
                }
                bfp
            }
        };

        inner.credential = candidate;
        inner.binding_verified_this_boot = true;
        inner.last_binding_verified_unix = Some(now_unix_secs());
        let _ = self.pinned_binding_fp.set(binding_fp.clone());
        inner.bump_binding_epoch_and_release_probe();
        let epoch = inner.binding_epoch;
        let probed = self.config.target.identity_path.is_some();
        if probed {
            inner.activity.record_usable(ActivityCategory::Identity);
        }
        let active_cred = inner.credential.clone();
        self.attempt_condvar.notify_all();
        Ok(BindingReady {
            binding_fp,
            credential: active_cred,
            epoch,
            probed,
        })
    }

    pub(super) fn op_resume(&self) -> IpcResponse {
        match self.ensure_binding_current(VerificationPurposeCore::Resume) {
            Ok(_) => IpcResponse::ok(json!({ "lifecycle": "running" })),
            Err(BindingError::Deferred(OutboundGate::StorageFault(fault))) => {
                IpcResponse::uncertain(
                    "storage_fault",
                    format!(
                        "cannot resume with latched storage fault ({fault}); restart daemon for durable recovery"
                    ),
                    None,
                )
            }
            Err(BindingError::StorageFault(e)) => IpcResponse::uncertain("storage_fault", e, None),
            Err(BindingError::StorageError(e)) => IpcResponse::uncertain("storage_error", e, None),
            Err(BindingError::Deferred(OutboundGate::ShuttingDown)) => IpcResponse::deferred(
                "shutting_down",
                NextAction::RetrySameRequest,
                Some(1),
                "Daemon is shutting down; retry resume after restart.",
                None,
            ),
            Err(BindingError::Deferred(OutboundGate::BindingUnverified { retry_after })) => {
                IpcResponse::pending(
                    "binding_unverified",
                    retry_after,
                    "Binding verification already in progress; retry resume.",
                    None,
                )
            }
            Err(BindingError::CandidateSuperseded) => IpcResponse::pending(
                "binding_unverified",
                1,
                "Credential changed mid-verification; retry resume.",
                None,
            ),
            Err(BindingError::TrafficRestricted { retry_after, .. }) => IpcResponse::pending(
                "traffic_restricted",
                retry_after,
                format!(
                    "Resume verification deferred by traffic policy; retry after {retry_after}s."
                ),
                None,
            ),
            Err(BindingError::PausedDuringVerification) => IpcResponse::refused(
                "paused",
                "Target was paused concurrently during resume verification; manual pause preserved.",
                None,
            ),
            Err(BindingError::OriginMismatch)
            | Err(BindingError::Deferred(OutboundGate::OriginMismatch)) => IpcResponse::refused(
                "binding_verification_failed",
                "cannot resume until binding verification passes: target_origin_drift_detected",
                None,
            ),
            Err(BindingError::PrincipalDrift) => IpcResponse::refused(
                "binding_verification_failed",
                "cannot resume until binding verification passes: remote_principal_changed",
                None,
            ),
            Err(BindingError::CredentialUnreadable(e)) => IpcResponse::refused(
                "binding_verification_failed",
                format!("cannot resume until binding verification passes: {e}"),
                None,
            ),
            Err(BindingError::VerificationFailed(e)) => IpcResponse::refused(
                "binding_verification_failed",
                format!("cannot resume until binding verification passes: {e}"),
                None,
            ),
            Err(BindingError::CredentialDrift)
            | Err(BindingError::Deferred(OutboundGate::Unbound))
            | Err(BindingError::Deferred(OutboundGate::Paused)) => IpcResponse::refused(
                "binding_verification_failed",
                "cannot resume until binding verification passes",
                None,
            ),
        }
    }

    pub(super) fn op_resolve_executed(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        execution_id: Option<&str>,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --executed requires non-empty --reason and --confirm",
            );
        }
        if let Err(resp) = validate_operator_reason(reason, "--executed") {
            return *resp;
        }
        let norm_exec_id = match execution_id {
            Some(raw) => match normalize_execution_id_str(raw) {
                Ok(norm) => Some(norm),
                Err(e) => return IpcResponse::refused("invalid_request", e, None),
            },
            None => None,
        };
        let (_guard, att) = match self.acquire_work_reconcile_lock(attempt_ref) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut plain = vec![reason];
        if let Some(eid) = execution_id {
            plain.push(eid);
        }
        let echo_cred = match self.resolve_echo_credential(&inner) {
            Ok(c) => c,
            Err(e) => {
                return IpcResponse::refused(
                    "credential_unreadable",
                    format!("cannot verify credential echo policy for attestation: {e}"),
                    None,
                );
            }
        };
        if let Err(resp) = Self::reject_if_input_echoes_secret(echo_cred.as_deref(), &plain, None) {
            return *resp;
        }
        let prev_bucket = inner.store.work_action_bucket_by_id(
            &att.work_id,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        );
        match inner.store.record_evidence(
            attempt_ref,
            EvidenceInput::ExecutionConfirmedOperator {
                execution_id: norm_exec_id.as_deref(),
            },
            "operator_resolve_executed",
            "operator_attestation",
            Some(operator_uid),
            Some(reason),
            "{}",
        ) {
            Ok(updated) => {
                self.sync_work_action_bucket_by_id(&mut inner, &att.work_id, prev_bucket);
                let view = match AttemptView::try_from_admin_record(
                    &updated,
                    &inner.failed_evidence_attempts,
                ) {
                    Ok(v) => v,
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                };
                if updated.state == "disputed" {
                    IpcResponse::uncertain(
                        "disputed",
                        "operator attestation contradicted existing evidence",
                        Some(json!({ "attempt": view })),
                    )
                } else {
                    IpcResponse::ok(json!({ "attempt": view }))
                }
            }
            Err(e) => {
                self.latch_fault(&mut inner, format!("resolve_accepted_persist_failed:{e}"));
                inner
                    .failed_evidence_attempts
                    .insert(attempt_ref.to_owned());
                self.sync_work_action_bucket_by_id(&mut inner, &att.work_id, prev_bucket);
                IpcResponse::uncertain("storage_error", e, None)
            }
        }
    }

    pub(super) fn op_resolve_not_executed(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        close: bool,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --not-executed requires non-empty --reason and --confirm",
            );
        }
        if let Err(resp) = validate_operator_reason(reason, "--not-executed") {
            return *resp;
        }
        let (_guard, att) = match self.acquire_work_reconcile_lock(attempt_ref) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let nonexec_id = format!("operator-nonexec:{attempt_ref}");
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let echo_cred = match self.resolve_echo_credential(&inner) {
            Ok(c) => c,
            Err(e) => {
                return IpcResponse::refused(
                    "credential_unreadable",
                    format!("cannot verify credential echo policy for attestation: {e}"),
                    None,
                );
            }
        };
        if let Err(resp) =
            Self::reject_if_input_echoes_secret(echo_cred.as_deref(), &[reason], None)
        {
            return *resp;
        }
        let prev_bucket = inner.store.work_action_bucket_by_id(
            &att.work_id,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        );
        if close {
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
            let active_senders_for_work = inner.has_active_sender_for_work(&att.work_id);
            let failed_set = inner.failed_evidence_attempts.clone();
            let close_res = inner.store.close_work_by_attempt(
                attempt_ref,
                true,
                Some(&nonexec_id),
                operator_uid,
                reason,
                effective_now,
                &self.config.target.limits,
                active_senders_for_work,
                false,
                &failed_set,
            );
            return self.finish_close_work_outcome(
                &mut inner,
                &att.work_id,
                prev_bucket,
                close_res,
            );
        }
        match inner.store.record_evidence(
            attempt_ref,
            EvidenceInput::NotExecuted {
                nonexec_id: &nonexec_id,
            },
            "operator_resolve_not_executed",
            "operator_attestation",
            Some(operator_uid),
            Some(reason),
            "{}",
        ) {
            Ok(updated) => {
                self.sync_work_action_bucket_by_id(&mut inner, &att.work_id, prev_bucket);
                let view = match AttemptView::try_from_admin_record(
                    &updated,
                    &inner.failed_evidence_attempts,
                ) {
                    Ok(v) => v,
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                };
                if updated.state == "disputed" {
                    IpcResponse::uncertain(
                        "disputed",
                        "non-execution attestation contradicted existing evidence",
                        Some(json!({ "attempt": view })),
                    )
                } else {
                    IpcResponse::ok(json!({
                        "attempt": view,
                        "note": "Non-execution recorded. No write sent. Use `spent resolve --help` to authorize a replacement revision or close the work."
                    }))
                }
            }
            Err(e) => {
                self.latch_fault(
                    &mut inner,
                    format!("resolve_not_executed_persist_failed:{e}"),
                );
                inner
                    .failed_evidence_attempts
                    .insert(attempt_ref.to_owned());
                self.sync_work_action_bucket_by_id(&mut inner, &att.work_id, prev_bucket);
                IpcResponse::uncertain("storage_error", e, None)
            }
        }
    }

    pub(super) fn op_resolve_close(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --close requires non-empty --reason and --confirm",
            );
        }
        if let Err(resp) = validate_operator_reason(reason, "--close") {
            return *resp;
        }
        let (_guard, att) = match self.acquire_work_reconcile_lock(attempt_ref) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let echo_cred = match self.resolve_echo_credential(&inner) {
            Ok(c) => c,
            Err(e) => {
                return IpcResponse::refused(
                    "credential_unreadable",
                    format!("cannot verify credential echo policy for closeout: {e}"),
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
        let prev_bucket = inner.store.work_action_bucket_by_id(
            &att.work_id,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        );
        let active_senders_for_work = inner.has_active_sender_for_work(&att.work_id);
        let failed_set = inner.failed_evidence_attempts.clone();
        let close_res = inner.store.close_work_by_attempt(
            attempt_ref,
            false,
            None,
            operator_uid,
            reason,
            effective_now,
            &self.config.target.limits,
            active_senders_for_work,
            false,
            &failed_set,
        );
        self.finish_close_work_outcome(&mut inner, &att.work_id, prev_bucket, close_res)
    }

    fn finish_close_work_outcome(
        &self,
        inner: &mut crate::daemon::DaemonInner,
        work_id: &str,
        prev_bucket: Result<Option<crate::work::HealthActionBucket>, String>,
        res: Result<CloseWorkOutcome, CloseWorkError>,
    ) -> IpcResponse {
        match res {
            Ok(CloseWorkOutcome::Closed {
                work_key,
                attempt_ref,
                revision,
                seal_seq,
            }) => {
                self.sync_work_action_bucket_by_id(inner, work_id, prev_bucket);
                IpcResponse::ok(json!({
                    "work_key": work_key,
                    "attempt_ref": attempt_ref,
                    "revision": revision,
                    "disposition": "not_executed_closed",
                    "seal_seq": seal_seq,
                }))
            }
            Ok(CloseWorkOutcome::AlreadyClosed {
                work_key,
                attempt_ref,
                revision,
            }) => IpcResponse::ok(json!({
                "work_key": work_key,
                "attempt_ref": attempt_ref,
                "revision": revision,
                "disposition": "not_executed_closed",
            })),
            Ok(CloseWorkOutcome::NotFound) => {
                IpcResponse::refused("not_found", "attempt not found", None)
            }
            Ok(CloseWorkOutcome::Refused(msg)) => IpcResponse::refused("close_refused", msg, None),
            Ok(CloseWorkOutcome::ClockDiscontinuity(disc)) => {
                IpcResponse::refused("clock_discontinuity", disc, None)
            }
            Err(CloseWorkError::StorageFault(e)) => {
                self.latch_fault(inner, format!("resolve_close_storage_fault:{e}"));
                IpcResponse::uncertain("storage_fault", e, None)
            }
            Err(CloseWorkError::PostCommitUncertain(e)) => {
                self.latch_fault(inner, format!("resolve_close_post_commit:{e}"));
                let _ = self.recompute_work_action_counts(inner);
                IpcResponse::uncertain("authority_error", e, None)
            }
        }
    }

    pub(super) fn op_resolve_lookup(self: &Arc<Self>, attempt_ref: &str) -> IpcResponse {
        let call_start_mono = self.mono_ms();
        let (_guard, att) = match self.acquire_work_reconcile_lock(attempt_ref) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let route_snap = match att.parsed_route_snapshot() {
            Ok(s) => s,
            Err(e) => return IpcResponse::uncertain("corrupt_snapshot", e, None),
        };
        let Some(lookup) = &route_snap.lookup else {
            return IpcResponse::refused(
                "lookup_not_configured",
                "attempt's route snapshot has no positive-only lookup contract",
                None,
            );
        };
        let (cred, expected_epoch, probed) = match self
            .ensure_binding_current(VerificationPurposeCore::Boot)
        {
            Ok(ready) => (ready.credential, ready.epoch, ready.probed),
            Err(BindingError::Deferred(OutboundGate::Paused)) => {
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let auth = match self.ensure_origin_matches_pinned(&mut inner) {
                    Ok(a) => a,
                    Err(_) => {
                        return IpcResponse::refused(
                            "origin_mismatch",
                            "refusing lookup due to origin mismatch",
                            None,
                        );
                    }
                };
                match load_credential(inner.store.root_dir(), &self.config) {
                    Ok(latest) if credential_generation(&latest) == auth.credential_fp => {
                        (latest, inner.binding_epoch, false)
                    }
                    Ok(_) => {
                        return IpcResponse::deferred(
                            "paused",
                            NextAction::OperatorRequired,
                            None,
                            "Lookup blocked while paused with unverified credential change; run `spent resume`.",
                            None,
                        );
                    }
                    Err(e) => {
                        return IpcResponse::deferred(
                            "paused",
                            NextAction::OperatorRequired,
                            None,
                            format!("Lookup blocked while credential unreadable ({e})."),
                            None,
                        );
                    }
                }
            }
            Err(BindingError::OriginMismatch)
            | Err(BindingError::Deferred(OutboundGate::OriginMismatch)) => {
                return IpcResponse::refused(
                    "origin_mismatch",
                    "refusing lookup due to origin mismatch",
                    None,
                );
            }
            Err(BindingError::Deferred(OutboundGate::ShuttingDown)) => {
                return IpcResponse::deferred(
                    "shutting_down",
                    NextAction::RetrySameRequest,
                    Some(1),
                    "Daemon is shutting down; retry lookup after restart.",
                    None,
                );
            }
            Err(BindingError::Deferred(OutboundGate::StorageFault(f)))
            | Err(BindingError::StorageFault(f)) => {
                return IpcResponse::uncertain("storage_fault", f, None);
            }
            Err(BindingError::StorageError(e)) => {
                return IpcResponse::uncertain("storage_error", e, None);
            }
            Err(BindingError::TrafficRestricted { retry_after, .. }) => {
                return IpcResponse::pending(
                    "traffic_restricted",
                    retry_after,
                    "Lookup binding verification deferred by traffic policy.",
                    None,
                );
            }
            Err(BindingError::Deferred(OutboundGate::BindingUnverified { retry_after })) => {
                return IpcResponse::pending(
                    "binding_unverified",
                    retry_after,
                    "Binding verification in progress; retry lookup shortly.",
                    None,
                );
            }
            Err(BindingError::CandidateSuperseded) => {
                return IpcResponse::pending(
                    "binding_unverified",
                    1,
                    "Credential changed during verification; retry lookup shortly.",
                    None,
                );
            }
            Err(BindingError::Deferred(OutboundGate::Unbound)) => {
                return IpcResponse::deferred(
                    "unbound",
                    NextAction::OperatorRequired,
                    None,
                    "Lookup blocked while target is unbound; run `spent resume`.",
                    None,
                );
            }
            Err(BindingError::CredentialDrift)
            | Err(BindingError::CredentialUnreadable(_))
            | Err(BindingError::PrincipalDrift)
            | Err(BindingError::VerificationFailed(_))
            | Err(BindingError::PausedDuringVerification) => {
                return IpcResponse::deferred(
                    "paused",
                    NextAction::OperatorRequired,
                    None,
                    "Lookup blocked while target is paused; review `spent health` or run `spent resume`.",
                    None,
                );
            }
        };

        if self.config.target.auth.scheme == AuthScheme::QueryParam
            && let Some(qauth) = self.config.target.auth.query_param_name.as_deref()
            && lookup.query.keys().any(|k| k.eq_ignore_ascii_case(qauth))
        {
            return IpcResponse::refused(
                "invalid_request",
                "stored lookup query collides with target.auth.query_param_name",
                None,
            );
        }
        let path = match lookup.resolve_target(&att.attempt_ref) {
            Ok(p) => p,
            Err(e) => return IpcResponse::uncertain("corrupt_snapshot", e, None),
        };
        let headers = match self.build_base_headers(None, None) {
            Ok(h) => h,
            Err(e) => return IpcResponse::refused("invalid_request", e, None),
        };
        let req = HttpRequestSpec {
            method: "GET",
            base_url: self.config.effective_base_url(),
            resolved_path: &path,
            headers,
            body: None,
            credential: cred.as_deref(),
            is_mutation: false,
            timeout_ms: self.config.target.limits.request_timeout_ms,
        };

        let inconclusive_lookup = |msg: String| -> IpcResponse {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let latest = match inner.store.load_attempt_by_ref(attempt_ref) {
                Ok(Some(a)) => a,
                Ok(None) => att.clone(),
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            let view = match AttemptView::try_from_admin_record(
                &latest,
                &inner.failed_evidence_attempts,
            ) {
                Ok(v) => v,
                Err(e) => return IpcResponse::uncertain("storage_error", e, None),
            };
            IpcResponse::uncertain(latest.state, msg, Some(json!({ "attempt": view })))
        };

        let continuation_slot = if probed && self.config.target.limits.min_spacing_ms > 0 {
            let budget_ms = self
                .config
                .target
                .limits
                .request_timeout_ms
                .min(DEFAULT_IPC_TIMEOUT_SECS.saturating_mul(1_000));
            match self.wait_for_continuation_slot(true, call_start_mono.saturating_add(budget_ms)) {
                Ok(slot) => slot,
                Err((secs, reason)) => {
                    return Self::response_for_continuation_err(secs, reason, None);
                }
            }
        } else {
            None
        };

        let resp = match self.execute_traffic_managed_request_inner(
            ActivityCategory::Lookup,
            true,
            &req,
            Some((attempt_ref, lookup.max_lookups)),
            Some(expected_epoch),
            continuation_slot,
        ) {
            Ok(TransportResult::Response(r)) if r.status == 200 => r,
            Err(msg) if msg.starts_with("origin_mismatch:") => {
                return IpcResponse::refused("origin_mismatch", msg, None);
            }
            Err(msg) if msg == "outbound_gate:shutting_down" => {
                return IpcResponse::deferred(
                    "shutting_down",
                    NextAction::RetrySameRequest,
                    Some(1),
                    "Daemon is shutting down; retry lookup after restart.",
                    None,
                );
            }
            Err(msg) if msg.starts_with("outbound_gate:binding_unverified:") => {
                return IpcResponse::pending(
                    "binding_unverified",
                    1,
                    "Binding changed before lookup; retry shortly.",
                    None,
                );
            }
            Err(msg) if msg.starts_with("storage_fault:") => {
                return IpcResponse::uncertain("storage_fault", msg, None);
            }
            Err(msg) if msg.starts_with("storage_error:") => {
                return IpcResponse::uncertain("storage_error", msg, None);
            }
            Err(msg) if msg.starts_with("lookup_limit_reached:") => {
                return IpcResponse::refused(
                    "lookup_limit_reached",
                    format!(
                        "bounded lookup limit ({}) reached; use operator reconciliation",
                        lookup.max_lookups
                    ),
                    None,
                );
            }
            Err(msg) if msg.starts_with("traffic_restricted:") => {
                let parts: Vec<&str> = msg.splitn(3, ':').collect();
                let secs = parts
                    .get(1)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(5);
                let reason = parts.get(2).copied().unwrap_or("traffic_restricted");
                return IpcResponse::pending(
                    reason,
                    secs,
                    "Lookup deferred by traffic policy.",
                    None,
                );
            }
            _ => {
                return inconclusive_lookup(
                    "positive lookup inconclusive; attempt remains unresolved".into(),
                );
            }
        };

        let guard = cred.as_deref().map(LoadedCredential::echo_guard);
        let Ok(val) = decode_strict(&resp.body, guard) else {
            return inconclusive_lookup(
                "lookup response invalid JSON; attempt remains unresolved".into(),
            );
        };

        let matched = json_pointer(&val, &lookup.match_attempt_ref_pointer)
            .and_then(Value::as_str)
            .is_some_and(|s| s == att.attempt_ref);
        if !matched {
            return inconclusive_lookup(
                "lookup did not establish strong positive attribution for this attempt_ref".into(),
            );
        }

        let Some(acc_val) = json_pointer(&val, &lookup.execution_id_pointer) else {
            return inconclusive_lookup(
                "lookup matched attempt_ref but lacked execution_id".into(),
            );
        };
        let Ok(exec_id) = normalize_execution_id_json(acc_val) else {
            return inconclusive_lookup(
                "lookup execution_id must be a non-null string or number".into(),
            );
        };
        let (receipt_fp, receipt_json) = if let Some(ptr) = lookup.receipt_pointer.as_deref() {
            let Some(rv) = json_pointer(&val, ptr).filter(|v| !v.is_null()) else {
                return inconclusive_lookup(format!(
                    "lookup response missing required receipt field at {ptr}"
                ));
            };
            let canon = canonical_json(rv);
            let fp = fingerprint_u64("spent.receipt.v1", canon.as_bytes());
            (Some(fp), Some(canon))
        } else {
            (None, None)
        };

        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.activity.record_usable(ActivityCategory::Lookup);
        let prev_bucket = inner.store.work_action_bucket_by_id(
            &att.work_id,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        );
        match inner.store.record_evidence(
            attempt_ref,
            EvidenceInput::ExecutionConfirmedLookup {
                execution_id: &exec_id,
                receipt_fp,
                receipt_json: receipt_json.as_deref(),
            },
            "route_positive_lookup",
            "upstream_lookup",
            None,
            None,
            "{}",
        ) {
            Ok(updated) => {
                self.sync_work_action_bucket_by_id(&mut inner, &att.work_id, prev_bucket);
                let view = match AttemptView::try_from_admin_record(
                    &updated,
                    &inner.failed_evidence_attempts,
                ) {
                    Ok(v) => v,
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                };
                if updated.state == "disputed" {
                    IpcResponse::uncertain(
                        "disputed",
                        "positive lookup contradicted stored evidence",
                        Some(json!({ "attempt": view })),
                    )
                } else {
                    IpcResponse::ok(json!({ "attempt": view }))
                }
            }
            Err(e) => {
                let msg = format!("lookup_evidence_persist_failed:{e}");
                self.latch_fault(&mut inner, msg);
                inner
                    .failed_evidence_attempts
                    .insert(attempt_ref.to_owned());
                self.sync_work_action_bucket_by_id(&mut inner, &att.work_id, prev_bucket);
                IpcResponse::uncertain("storage_error", e, None)
            }
        }
    }

    pub(super) fn op_resolve_replace(
        self: &Arc<Self>,
        operator_uid: u32,
        prior_attempt_ref: &str,
        params_json: &str,
        confirm: bool,
        wait_secs: u64,
    ) -> IpcResponse {
        if !confirm {
            return IpcResponse::local_error(
                "invalid_arguments",
                "resolve --replace requires --confirm and explicit replacement payload",
            );
        }
        if wait_secs > MAX_WAIT_SECS {
            return IpcResponse::refused(
                "invalid_request",
                format!("wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"),
                None,
            );
        }
        let call_start_mono = self.mono_ms();
        let (_guard, prior) = match self.acquire_work_reconcile_lock(prior_attempt_ref) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let Some(route) = self.config.routes.get(&prior.route).cloned() else {
            return IpcResponse::refused(
                "unknown_route",
                format!("route '{}' no longer declared in target.toml", prior.route),
                None,
            );
        };
        if route.kind != RouteKind::Mutation {
            return IpcResponse::refused(
                "invalid_route_kind",
                format!(
                    "route '{}' is a read route; replacement requires a mutation route",
                    prior.route
                ),
                None,
            );
        }
        let approved_by_uid = if route.approval.is_some() {
            let prior_caller_uid = {
                let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match inner.store.load_work_caller_uid(&prior.work_id) {
                    Ok(uid) => uid,
                    Err(e) => return IpcResponse::uncertain("storage_error", e, None),
                }
            };
            let custody_ok = self.verify_live_multi_account_custody().is_ok();
            if !authorize_approval_decision_core(
                self.config.target.operator_uid,
                operator_uid,
                prior_caller_uid,
                custody_ok,
                custody_ok,
            ) {
                return IpcResponse::refused(
                    "replacement_requires_operator",
                    "replacement on an approval-gated route requires configured operator_uid distinct from the original caller",
                    Some(json!({
                        "work_key": prior.work_key,
                        "attempt_ref": prior.attempt_ref,
                    })),
                );
            }
            Some(operator_uid)
        } else {
            None
        };
        let call_deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(wait_secs.min(MAX_WAIT_SECS));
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
                    return Self::response_for_continuation_err(
                        secs,
                        reason,
                        Some(&prior.work_key),
                    );
                }
            }
        } else {
            None
        };
        if let Err(resp) =
            Self::reject_if_input_echoes_secret(cred_opt.as_deref(), &[], Some(params_json))
        {
            return *resp;
        }

        let resolved = match canonicalize_params_and_digest(params_json.as_bytes()) {
            Ok((parsed, canon, pdig)) => match self.runtime_cache.routes.get(&prior.route) {
                Some(compiled) => {
                    let precompiled = compiled.precompiled_selectors();
                    match route.resolve_parsed_request(parsed, canon, pdig, &precompiled) {
                        Ok(r) => r,
                        Err(e) => return Self::response_for_resolve_error(e),
                    }
                }
                None => match route.resolve_request_typed(params_json.as_bytes()) {
                    Ok(r) => r,
                    Err(e) => return Self::response_for_resolve_error(e),
                },
            },
            Err(e) => {
                return Self::response_for_resolve_error(
                    crate::route::ResolveError::InvalidRequest(e),
                );
            }
        };
        if let Err(e) = route.validate_work_key(&prior.route, &prior.work_key, &resolved) {
            return Self::response_for_resolve_error(e);
        }
        let sum_debit = match self.config.extract_sum_debit(&route, &resolved) {
            Ok(d) => d,
            Err(e) => return Self::response_for_resolve_error(e),
        };
        let prepared = match route.prepare_from_resolved(
            &prior.route,
            &binding_fp,
            &self.config.target.headers,
            resolved,
            None,
        ) {
            Ok(p) => p,
            Err(e) => return IpcResponse::refused("invalid_request", e, None),
        };

        let (admission, admitted_cred, admitted_slot_ms) = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (_effective_now, auth) =
                match self.check_admission_preconditions(&mut inner, || {
                    "Daemon is shutting down; replacement not admitted. Retry after restart."
                        .to_owned()
                }) {
                    Ok(v) => v,
                    Err(resp) => return *resp,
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
                    "Binding or credential state changed before replacement admission; retry.",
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
            let mut other_reconciling = inner.active_reconciliations.clone();
            other_reconciling.remove(&prior.work_id);
            let prev_bucket = inner.store.work_action_bucket_by_id(
                &prior.work_id,
                &self.config.target.limits,
                &inner.failed_evidence_attempts,
            );
            match inner
                .store
                .admit_operator_replacement(ReplacementAdmissionRequest {
                    prior_attempt_ref,
                    operator_uid,
                    configured_operator_uid: self.config.target.operator_uid,
                    confirmed: confirm,
                    binding_fp: &binding_fp,
                    policy_digest: &self.runtime_cache.policy_digest,
                    allowance: self.allowance_limits(),
                    sum_debit,
                    approved_by_uid,
                    prepared: &prepared,
                    route: &route,
                    limits: &self.config.target.limits,
                    traffic_deferral,
                    active_senders_at_limit,
                    reconciling_works: &other_reconciling,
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
                Err(ReplacementError::Refused(e)) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    return IpcResponse::refused("replace_refused", e, None);
                }
                Err(ReplacementError::StorageFault(e)) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    self.latch_fault(&mut inner, format!("replacement_storage_fault:{e}"));
                    return IpcResponse::uncertain("storage_fault", e, None);
                }
                Err(ReplacementError::PostCommitUncertain {
                    attempt_ref,
                    message,
                }) => {
                    if let Some(slot) = continuation_slot.take() {
                        slot.consume_under_lock(&mut inner);
                    }
                    if let Some(aref) = attempt_ref {
                        inner.failed_evidence_attempts.insert(aref);
                    }
                    self.latch_fault(
                        &mut inner,
                        format!("replacement_post_commit_uncertain:{message}"),
                    );
                    let _ = self.recompute_work_action_counts(&mut inner);
                    return IpcResponse::uncertain(
                        "replacement_post_commit_uncertain",
                        message,
                        None,
                    );
                }
            }
        };

        drop(_guard);

        let route_arc = self
            .runtime_cache
            .routes
            .get(&prepared.route)
            .map(|c| Arc::clone(&c.config))
            .unwrap_or_else(|| Arc::new(route));
        match admission {
            AdmissionDecision::Admitted { permit, .. } => {
                let att_ref = permit.attempt().attempt_ref.clone();
                let wkey = permit.attempt().work_key.clone();
                let revision = permit.attempt().revision;
                let expected_cred_gen = credential_generation(&admitted_cred);
                self.spawn_mutation_sender(
                    permit,
                    route_arc,
                    admitted_cred,
                    prepared.wire_body,
                    expected_epoch,
                    expected_cred_gen,
                    approved_by_uid.is_some(),
                    admitted_slot_ms,
                );
                if wait_secs > 0 {
                    self.wait_for_attempt_settlement_until(&wkey, &att_ref, call_deadline, false)
                } else {
                    IpcResponse::pending(
                        "in_flight",
                        1,
                        "Replacement admitted; use `spent inspect` to check settlement.",
                        Some(json!({
                            "work_key": wkey,
                            "attempt_ref": att_ref,
                            "revision": revision,
                            "disposition": "in_flight",
                            "replayed": false,
                        })),
                    )
                }
            }
            AdmissionDecision::TargetGated {
                status,
                detail,
                retry_after_secs,
            } => Self::response_for_target_gated(
                status,
                detail,
                retry_after_secs,
                None,
                self.config.has_safe_probe_route(),
            ),
            AdmissionDecision::AllowanceExceeded { status, detail } => {
                IpcResponse::refused(status, detail, Some(json!({ "work_key": prior.work_key })))
            }
            AdmissionDecision::ClockDiscontinuity(disc) => {
                IpcResponse::refused("clock_discontinuity", disc, None)
            }
            AdmissionDecision::BlockedDisposition {
                disposition,
                latest_attempt,
            } => {
                let next = if matches!(
                    disposition,
                    crate::work::WorkDisposition::ExecutionConfirmed
                        | crate::work::WorkDisposition::HttpSuccessValidated
                        | crate::work::WorkDisposition::HttpRefusalValidated
                        | crate::work::WorkDisposition::NotExecutedClosed
                ) {
                    NextAction::Done
                } else {
                    NextAction::OperatorRequired
                };
                IpcResponse::refused_with_next(
                    "replace_refused",
                    next,
                    format!(
                        "replacement not permitted while work disposition is '{}'",
                        disposition.as_str()
                    ),
                    Some(json!({
                        "work_key": prior.work_key,
                        "disposition": disposition.as_str(),
                        "attempt_ref": latest_attempt.as_ref().map(|a| a.attempt_ref.clone()),
                        "revision": latest_attempt.as_ref().map(|a| a.revision),
                    })),
                )
            }
            _ => IpcResponse::uncertain("unexpected_admission_state", UNCERTAIN_DIRECTIVE, None),
        }
    }
}
