#![forbid(unsafe_code)]

use crate::binding::{
    CredentialFileStamp, LoadedCredential, binding_scope_for_target, compute_authority_binding,
    credential_generation, extract_principal, load_credential,
};
use crate::daemon::outbound::OutboundGate;
use crate::daemon::{BindingProbe, TargetDaemon};
use crate::ipc::{IpcResponse, MAX_WAIT_SECS, NextAction, UNCERTAIN_DIRECTIVE};
use crate::json_strict::{canonical_json, decode_strict, fingerprint_u64, json_pointer};
use crate::os::now_unix_secs;
use crate::policy_core::{
    ActivationCheckInput, ActivationDecision, VerificationPurposeCore, drain_allows_new_admission,
    evaluate_binding_activation,
};
use crate::route::{AuthScheme, RotationMode, RouteKind};
use crate::storage::{
    AdmissionDecision, AttemptRecord, AttemptView, AuthorityStore, LifecycleState,
    ReplacementError, normalize_acceptance_id_json, normalize_acceptance_id_str,
    operator_attestation_id,
};
use crate::traffic::{ActivityCategory, Breaker, BreakerState};
use crate::transport::{HttpRequestSpec, TransportResult};
use crate::work::AcceptanceSource;
use serde_json::{Value, json};
use std::sync::Arc;
use ureq::http::header::{ACCEPT, HeaderValue};

pub(super) struct BindingReady {
    pub(super) binding_fp: String,
    pub(super) credential: Option<Arc<LoadedCredential>>,
    pub(super) epoch: u64,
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
        fail_storage_as_uncertain: bool,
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
            return Err(Box::new(if fail_storage_as_uncertain {
                IpcResponse::uncertain("storage_fault", fault.clone(), None)
            } else {
                IpcResponse::refused(
                    "storage_fault",
                    format!(
                        "refusing resolve while storage fault is latched ({fault}); restart daemon first"
                    ),
                    None,
                )
            }));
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
                inner.binding_verified_this_boot = false;
                inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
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
                }));
            }
            if credential_changed
                && (self.config.target.auth.rotation_mode == RotationMode::Pause
                    || auth.principal_id.is_none()
                    || auth.binding_fp.is_none())
            {
                inner.binding_verified_this_boot = false;
                inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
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
                TransportResult::LocalAbort(fault)
                | TransportResult::Uncertain(fault)
                | TransportResult::PartialResponse { fault, .. } => {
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
                            inner.binding_verified_this_boot = false;
                            inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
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
                    inner.binding_verified_this_boot = false;
                    inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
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
                    inner.binding_verified_this_boot = false;
                    inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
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
                        Ok(true) => {}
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
                match inner.store.commit_guarded_binding(
                    &snapshot.authority_uuid,
                    &snapshot.origin,
                    snapshot.lifecycle,
                    snapshot.principal_id.as_deref(),
                    snapshot.binding_fp.as_deref(),
                    &snapshot.credential_fp,
                    &principal_id,
                    &snapshot.candidate_gen,
                    &bfp,
                    LifecycleState::Running,
                    true,
                    reset_breaker.as_ref(),
                ) {
                    Ok(true) => {
                        self.note_committed_lifecycle(&mut inner, LifecycleState::Running);
                        if let Some(new_br) = reset_breaker {
                            inner.traffic.breaker = new_br;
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
                match inner.store.commit_guarded_binding(
                    &snapshot.authority_uuid,
                    &snapshot.origin,
                    snapshot.lifecycle,
                    snapshot.principal_id.as_deref(),
                    snapshot.binding_fp.as_deref(),
                    &snapshot.credential_fp,
                    &principal_id,
                    &snapshot.candidate_gen,
                    &bfp,
                    LifecycleState::Paused,
                    false,
                    None,
                ) {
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
        let _ = self.pinned_binding_fp.set(binding_fp.clone());
        inner.binding_epoch = inner.binding_epoch.wrapping_add(1);
        let epoch = inner.binding_epoch;
        if self.config.target.identity_path.is_some() {
            inner.activity.record_usable(ActivityCategory::Identity);
        }
        let active_cred = inner.credential.clone();
        self.attempt_condvar.notify_all();
        Ok(BindingReady {
            binding_fp,
            credential: active_cred,
            epoch,
        })
    }

    pub(super) fn op_resume(&self) -> IpcResponse {
        match self.ensure_binding_current(VerificationPurposeCore::Resume) {
            Ok(_) => IpcResponse::ok("running", json!({ "lifecycle": "running" })),
            Err(BindingError::Deferred(OutboundGate::StorageFault(fault))) => IpcResponse::refused(
                "storage_fault",
                format!(
                    "cannot resume with latched storage fault ({fault}); restart daemon for durable recovery"
                ),
                None,
            ),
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

    pub(super) fn op_resolve_accepted(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        acceptance_id: Option<&str>,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm || reason.trim().is_empty() {
            return IpcResponse::refused(
                "invalid_request",
                "resolve --accepted requires non-empty --reason and --confirm",
                None,
            );
        }
        let norm_acc_id = match acceptance_id {
            Some(raw) => match normalize_acceptance_id_str(raw) {
                Ok(norm) => Some(norm),
                Err(e) => return IpcResponse::refused("invalid_request", e, None),
            },
            None => None,
        };
        let stored_acc_id = norm_acc_id
            .clone()
            .unwrap_or_else(|| operator_attestation_id(attempt_ref));
        let (_guard, _att) = match self.acquire_work_reconcile_lock(attempt_ref, false) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let ev = AuthorityStore::build_accepted_evidence(
            norm_acc_id.as_deref(),
            None,
            AcceptanceSource::OperatorAttestation,
        );
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut plain = vec![reason];
        if let Some(acc) = acceptance_id {
            plain.push(acc);
        }
        if let Err(resp) =
            Self::reject_if_input_echoes_secret(inner.credential.as_deref(), &plain, None)
        {
            return *resp;
        }
        match inner.store.record_evidence(
            attempt_ref,
            ev,
            Some(&stored_acc_id),
            None,
            "operator_resolve_accepted",
            "operator_attestation",
            Some(operator_uid),
            Some(reason),
            "{}",
        ) {
            Ok(updated) => {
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
                    IpcResponse::ok(updated.state.clone(), json!({ "attempt": view }))
                }
            }
            Err(e) => {
                self.latch_fault(&mut inner, format!("resolve_accepted_persist_failed:{e}"));
                inner
                    .failed_evidence_attempts
                    .insert(attempt_ref.to_owned());
                IpcResponse::uncertain("storage_error", e, None)
            }
        }
    }

    pub(super) fn op_resolve_not_executed(
        self: &Arc<Self>,
        operator_uid: u32,
        attempt_ref: &str,
        reason: &str,
        confirm: bool,
    ) -> IpcResponse {
        if !confirm || reason.trim().is_empty() {
            return IpcResponse::refused(
                "invalid_request",
                "resolve --not-executed requires non-empty --reason and --confirm",
                None,
            );
        }
        let (_guard, _att) = match self.acquire_work_reconcile_lock(attempt_ref, false) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let nonexec_id = format!("operator-nonexec:{attempt_ref}");
        let ev = AuthorityStore::build_not_executed_evidence(&nonexec_id);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(resp) =
            Self::reject_if_input_echoes_secret(inner.credential.as_deref(), &[reason], None)
        {
            return *resp;
        }
        match inner.store.record_evidence(
            attempt_ref,
            ev,
            Some(&nonexec_id),
            None,
            "operator_resolve_not_executed",
            "operator_attestation",
            Some(operator_uid),
            Some(reason),
            "{}",
        ) {
            Ok(updated) => {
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
                    IpcResponse::ok(
                        updated.state.clone(),
                        json!({
                            "attempt": view,
                            "note": "Non-execution recorded. No write sent. Use `spent resolve --help` to authorize a replacement revision."
                        }),
                    )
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
                IpcResponse::uncertain("storage_error", e, None)
            }
        }
    }

    pub(super) fn op_resolve_lookup(self: &Arc<Self>, attempt_ref: &str) -> IpcResponse {
        let (_guard, att) = match self.acquire_work_reconcile_lock(attempt_ref, true) {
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
        let cred = match self.ensure_binding_current(VerificationPurposeCore::Boot) {
            Ok(ready) => ready.credential,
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
                    Ok(latest) if credential_generation(&latest) == auth.credential_fp => latest,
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

        let resp = match self.execute_traffic_managed_request_inner(
            ActivityCategory::Lookup,
            true,
            &req,
            Some((attempt_ref, lookup.max_lookups)),
            None,
        ) {
            Ok(TransportResult::Response(r)) if (200..300).contains(&r.status) => r,
            Err(msg) if msg.starts_with("origin_mismatch:") => {
                return IpcResponse::refused("origin_mismatch", msg, None);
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
                return IpcResponse::pending(
                    "traffic_restricted",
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

        let Some(acc_val) = json_pointer(&val, &lookup.acceptance_id_pointer) else {
            return inconclusive_lookup(
                "lookup matched attempt_ref but lacked acceptance_id".into(),
            );
        };
        let Ok(acc_id) = normalize_acceptance_id_json(acc_val) else {
            return inconclusive_lookup(
                "lookup acceptance_id must be a non-null string or number".into(),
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

        let ev = AuthorityStore::build_accepted_evidence(
            Some(&acc_id),
            receipt_fp,
            AcceptanceSource::RouteLookup,
        );
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.activity.record_usable(ActivityCategory::Lookup);
        match inner.store.record_evidence(
            attempt_ref,
            ev,
            Some(&acc_id),
            receipt_json.as_deref(),
            "route_positive_lookup",
            "upstream_lookup",
            None,
            None,
            "{}",
        ) {
            Ok(updated) => {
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
                    IpcResponse::ok(updated.state.clone(), json!({ "attempt": view }))
                }
            }
            Err(e) => {
                let msg = format!("lookup_evidence_persist_failed:{e}");
                inner.storage_fault = Some(msg.clone());
                inner
                    .failed_evidence_attempts
                    .insert(attempt_ref.to_owned());
                let _ =
                    self.set_lifecycle_committed(&mut inner, LifecycleState::Paused, Some(&msg));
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
            return IpcResponse::refused(
                "invalid_request",
                "resolve --replace requires --confirm and explicit replacement payload",
                None,
            );
        }
        if wait_secs > MAX_WAIT_SECS {
            return IpcResponse::refused(
                "invalid_request",
                format!("wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"),
                None,
            );
        }
        let (_guard, prior) = match self.acquire_work_reconcile_lock(prior_attempt_ref, true) {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
        let Some(route) = self.config.routes.get(&prior.route_name).cloned() else {
            return IpcResponse::refused(
                "unknown_route",
                format!(
                    "route '{}' no longer declared in target.toml",
                    prior.route_name
                ),
                None,
            );
        };
        if route.kind != RouteKind::Mutation {
            return IpcResponse::refused(
                "invalid_route_kind",
                format!(
                    "route '{}' is a read route; replacement requires a mutation route",
                    prior.route_name
                ),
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
        if let Err(resp) =
            Self::reject_if_input_echoes_secret(cred_opt.as_deref(), &[], Some(params_json))
        {
            return *resp;
        }

        let prepared = match route.prepare_request(
            &prior.route_name,
            &binding_fp,
            &self.config.target.headers,
            params_json.as_bytes(),
        ) {
            Ok(p) => p,
            Err(e) => return IpcResponse::refused("invalid_request", e, None),
        };

        let (admission, admitted_cred) = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !drain_allows_new_admission(self.is_draining()) {
                return IpcResponse::deferred(
                    "shutting_down",
                    NextAction::RetrySameRequest,
                    Some(1),
                    "Daemon is shutting down; replacement not admitted. Retry after restart.",
                    None,
                );
            }
            if let Some(ref fault) = inner.storage_fault {
                return IpcResponse::uncertain("storage_fault", fault.clone(), None);
            }
            let auth = match self.ensure_origin_matches_pinned(&mut inner) {
                Ok(a) => a,
                Err(_) => {
                    return IpcResponse::deferred(
                        "paused",
                        NextAction::OperatorRequired,
                        None,
                        "Configured target.origin does not match pinned authority origin; target paused.",
                        None,
                    );
                }
            };
            if auth.lifecycle == LifecycleState::Unbound {
                return IpcResponse::deferred(
                    "unbound",
                    NextAction::OperatorRequired,
                    None,
                    "Target is unbound; run `spent resume` to verify binding and activate.",
                    None,
                );
            }
            if auth.lifecycle == LifecycleState::Paused {
                return IpcResponse::deferred(
                    "paused",
                    NextAction::OperatorRequired,
                    None,
                    "Target is paused; review `spent health` and run `spent resume` when ready.",
                    None,
                );
            }
            if inner.binding_epoch != expected_epoch
                || !inner.binding_verified_this_boot
                || inner.binding_probe.is_some()
                || auth.binding_fp.as_deref() != Some(binding_fp.as_str())
                || credential_generation(&inner.credential) != auth.credential_fp
            {
                return IpcResponse::pending(
                    "binding_unverified",
                    1,
                    "Binding or credential state changed before replacement admission; retry.",
                    None,
                );
            }
            inner.activity.record_logical(ActivityCategory::Mutation);
            let now_mono = self.mono_ms();
            let traffic_deferral = inner
                .traffic
                .check_dispatch_deferral(false, now_unix_secs(), now_mono)
                .or_else(|| {
                    (!inner.binding_verified_this_boot).then(|| (1, "binding_unverified".into()))
                });
            let active_senders_at_limit =
                inner.active_senders.len() >= self.config.target.limits.max_connections;
            match inner.store.admit_operator_replacement(
                prior_attempt_ref,
                operator_uid,
                &binding_fp,
                &prepared,
                &route,
                &self.config.target.limits,
                traffic_deferral,
                active_senders_at_limit,
            ) {
                Ok(dec) => {
                    let captured_cred = if let AdmissionDecision::Admitted {
                        ref permit,
                        ref work_id,
                    } = dec
                    {
                        inner
                            .active_senders
                            .insert(permit.attempt().attempt_ref.clone(), work_id.clone());
                        inner.credential.clone()
                    } else {
                        if matches!(dec, AdmissionDecision::TargetGated { .. }) {
                            inner.activity.record_deferred(ActivityCategory::Mutation);
                        }
                        None
                    };
                    (dec, captured_cred)
                }
                Err(ReplacementError::Refused(e)) => {
                    return IpcResponse::refused("replace_refused", e, None);
                }
                Err(ReplacementError::PostCommitUncertain {
                    attempt_ref,
                    message,
                }) => {
                    if let Some(aref) = attempt_ref {
                        inner.failed_evidence_attempts.insert(aref);
                    }
                    self.latch_fault(
                        &mut inner,
                        format!("replacement_post_commit_uncertain:{message}"),
                    );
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
            .get(&prepared.route_name)
            .map(|c| Arc::clone(&c.config))
            .unwrap_or_else(|| Arc::new(route));
        match admission {
            AdmissionDecision::Admitted { permit, .. } => {
                let att_ref = permit.attempt().attempt_ref.clone();
                let wkey = permit.attempt().work_key.clone();
                let revision = permit.attempt().intent_revision;
                self.spawn_mutation_sender(permit, route_arc, admitted_cred, prepared.wire_body);
                if wait_secs > 0 {
                    self.wait_for_attempt_settlement(&wkey, &att_ref, wait_secs)
                } else {
                    IpcResponse::pending(
                        "in_flight",
                        1,
                        "Replacement admitted; use `spent inspect` to check settlement.",
                        Some(
                            json!({ "work_key": wkey, "attempt_ref": att_ref, "revision": revision }),
                        ),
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
            AdmissionDecision::BlockedDisposition {
                disposition,
                latest_attempt,
            } => IpcResponse::refused(
                "replace_refused",
                format!(
                    "replacement not permitted while work disposition is '{}'",
                    disposition.as_str()
                ),
                Some(json!({
                    "work_key": prior.work_key,
                    "disposition": disposition.as_str(),
                    "attempt_ref": latest_attempt.as_ref().map(|a| a.attempt_ref.clone()),
                    "revision": latest_attempt.as_ref().map(|a| a.intent_revision),
                })),
            ),
            _ => IpcResponse::uncertain("unexpected_admission_state", UNCERTAIN_DIRECTIVE, None),
        }
    }
}
