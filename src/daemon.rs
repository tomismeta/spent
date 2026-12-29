#![forbid(unsafe_code)]

mod dispatch;
mod outbound;
mod query;
mod reconcile;
mod server;

pub(crate) use server::ReadyNotifier;
pub use server::{inspect_custody_mode, verify_approval_custody};

use crate::binding::{LoadedCredential, credential_generation, load_credential};
use crate::os::{
    CanonicalRoot, WakePipe, euid, harden_process, now_unix_secs, open_dir_nofollow,
    write_stderr_event_nonblocking,
};
use crate::policy_core::{
    VerificationPurposeCore, detect_backward_clock_step_core, effective_now_core,
};
use crate::route::{
    BodyBound, PrecompiledRouteSelectors, RotationMode, RouteConfig, TargetConfig, TemplatePart,
    read_target_config_from_dir,
};
use crate::selector::{CompiledObjectTree, CompiledPointer, CompiledRefusalContract};
use crate::storage::{
    AllowanceLimits, AuthorityRow, AuthorityStore, LifecycleState, WorkActionCounts,
};
use crate::traffic::{BreakerState, RequestActivity, TrafficGateState};
use crate::transport::{DestinationPolicy, SharedHttpTransport, parse_destination_policy};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use ureq::http::header::{HeaderName, HeaderValue};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainOutcome {
    Complete,
    GraceExpired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyMode {
    SingleUid,
    TwoUid { agent_gid: u32 },
    ThreeAccount { operator_gid: u32, agent_gid: u32 },
}

impl CustodyMode {
    pub fn is_isolated_multi_account(self) -> bool {
        matches!(self, Self::TwoUid { .. } | Self::ThreeAccount { .. })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CustodyReport {
    #[serde(skip_serializing)]
    pub mode: CustodyMode,
    pub isolation_mode: &'static str,
    pub duplicate_fence: bool,
    pub credential_custody: bool,
    pub credential_custody_status: &'static str,
    pub operator_separation: bool,
    pub operator_separation_status: &'static str,
    pub controller_uid: u32,
    pub operator_uid: Option<u32>,
    pub notes: Vec<String>,
}

pub(super) struct CompiledRoute {
    pub(super) config: Arc<RouteConfig>,
    pub(super) snapshot_json: Arc<str>,
    pub(super) assertions: Vec<(String, Value)>,
    pub(super) work_key_parts: Option<Vec<TemplatePart>>,
    pub(super) static_body_json: Option<Map<String, Value>>,
    pub(super) body_allowed_set: HashSet<String>,
    pub(super) object_tree: Option<CompiledObjectTree>,
    pub(super) bound_pointers: Vec<(String, CompiledPointer, BodyBound)>,
    pub(super) refusal_contract: Option<CompiledRefusalContract>,
}

impl CompiledRoute {
    pub(super) fn precompiled_selectors(&self) -> PrecompiledRouteSelectors<'_> {
        PrecompiledRouteSelectors {
            static_body: self.static_body_json.as_ref(),
            body_allowed: Some(&self.body_allowed_set),
            object_tree: self.object_tree.as_ref(),
            bound_pointers: Some(&self.bound_pointers),
        }
    }
}

pub(super) struct DaemonRuntimeCache {
    pub(super) authority_uuid: String,
    pub(super) policy_digest: String,
    pub(super) root_dir: Arc<File>,
    pub(super) checkpoint_due: Arc<AtomicBool>,
    pub(super) http: SharedHttpTransport,
    pub(super) static_headers: Vec<(HeaderName, HeaderValue)>,
    pub(super) routes: HashMap<String, CompiledRoute>,
}

impl DaemonRuntimeCache {
    pub(super) fn build(
        config: &TargetConfig,
        policy: &DestinationPolicy,
        root_dir: Arc<File>,
        checkpoint_due: Arc<AtomicBool>,
        authority_uuid: &str,
    ) -> Result<Self, String> {
        let policy_digest = config.policy_digest()?;
        let mut static_headers = Vec::with_capacity(config.target.headers.len());
        for (k, v) in &config.target.headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| "invalid static header name".to_owned())?;
            let val =
                HeaderValue::from_str(v).map_err(|_| "invalid static header value".to_owned())?;
            static_headers.push((name, val));
        }
        let mut routes = HashMap::with_capacity(config.routes.len());
        for (name, route) in &config.routes {
            let snapshot_json: Arc<str> = serde_json::to_string(route)
                .map_err(|e| format!("route snapshot encode: {e}"))?
                .into();
            let assertions = route.compile_assertions()?;
            let work_key_parts = route.compile_work_key_template()?;
            let static_body_json = route.compile_static_body()?;
            let body_allowed_set: HashSet<String> = route.body_allowed().iter().cloned().collect();
            let object_tree = if route.body_bounds.is_empty() {
                None
            } else {
                Some(route.compile_object_tree()?)
            };
            let mut bound_pointers = Vec::with_capacity(route.body_bounds.len());
            for (raw_key, bound) in &route.body_bounds {
                let ptr = CompiledPointer::compile_request_selector(raw_key)
                    .map_err(|e| format!("invalid body_bounds selector '{raw_key}': {e}"))?;
                bound_pointers.push((raw_key.clone(), ptr, bound.clone()));
            }
            let refusal_contract = route.compile_refusal_contract()?;
            routes.insert(
                name.clone(),
                CompiledRoute {
                    config: Arc::new(route.clone()),
                    snapshot_json,
                    assertions,
                    work_key_parts,
                    static_body_json,
                    body_allowed_set,
                    object_tree,
                    bound_pointers,
                    refusal_contract,
                },
            );
        }
        let http = SharedHttpTransport::new(policy, config.target.limits.request_timeout_ms);
        Ok(Self {
            authority_uuid: authority_uuid.to_owned(),
            policy_digest,
            root_dir,
            checkpoint_due,
            http,
            static_headers,
            routes,
        })
    }
}

pub struct TargetDaemon {
    pub canonical: CanonicalRoot,
    pub(crate) config: TargetConfig,
    pub(super) runtime_cache: DaemonRuntimeCache,
    pub custody: CustodyMode,
    pub controller_uid: u32,
    pub recovered_orphans: u64,
    started_instant: Instant,
    next_traffic_seq: AtomicU64,
    active_agent_connections: AtomicUsize,
    active_admin_connections: AtomicUsize,
    pending_lifecycle_events_count: AtomicUsize,
    pub(super) pinned_binding_fp: OnceLock<String>,
    drain_signal_name: OnceLock<&'static str>,
    drain_deadline: OnceLock<Instant>,
    pub(super) shutdown_wake: WakePipe,
    pub(super) notify_shutdown_lock: Mutex<()>,
    stderr_emit_lock: Mutex<bool>,
    state: Mutex<DaemonInner>,
    attempt_condvar: Condvar,
    pub(super) sender_threads: Arc<(Mutex<HashSet<String>>, Condvar)>,
}

pub(super) struct BindingProbe {
    pub(super) ticket: u64,
    pub(super) epoch: u64,
    pub(super) candidate_generation: String,
    pub(super) purpose: VerificationPurposeCore,
}

pub(super) struct DaemonInner {
    pub(super) store: AuthorityStore,
    pub(super) credential: Option<Arc<LoadedCredential>>,
    pub(super) binding_verified_this_boot: bool,
    pub(super) binding_epoch: u64,
    pub(super) binding_probe: Option<BindingProbe>,
    pub(super) next_probe_ticket: u64,
    pub(super) credential_rotations_since_start: u64,
    pub(super) last_binding_verified_unix: Option<i64>,
    pub(super) clock_anchor_unix: i64,
    pub(super) clock_anchor_mono_secs: u64,
    pub(super) persisted_clock_discontinuity: Option<String>,
    pub(super) traffic: TrafficGateState,
    pub(super) activity: RequestActivity,
    pub(super) work_action_counts: WorkActionCounts,
    pub(super) work_action_counts_dirty: bool,
    pub(super) active_senders: HashMap<String, String>,
    pub(super) active_reconciliations: HashSet<String>,
    pub(super) failed_evidence_attempts: HashSet<String>,
    pub(super) storage_fault: Option<String>,
    pub(super) lifecycle_events_enabled: bool,
    pub(super) last_committed_lifecycle: LifecycleState,
    pub(super) pending_lifecycle_events: VecDeque<LifecycleState>,
}

impl DaemonInner {
    pub(super) fn has_active_sender_for_work(&self, work_id: &str) -> bool {
        self.active_senders.values().any(|wid| wid == work_id)
    }

    pub(super) fn bump_binding_epoch_and_release_probe(&mut self) {
        self.binding_epoch = self.binding_epoch.wrapping_add(1);
        if self.traffic.breaker.state == BreakerState::HalfOpen {
            self.traffic.breaker.state = BreakerState::Open;
            self.traffic.breaker.owner = None;
        }
    }

    pub(super) fn advance_binding_epoch(&mut self) {
        self.binding_verified_this_boot = false;
        self.bump_binding_epoch_and_release_probe();
    }

    pub(super) fn is_ready(&self, auth: &AuthorityRow) -> bool {
        auth.lifecycle == LifecycleState::Running
            && self.storage_fault.is_none()
            && self.binding_verified_this_boot
            && self.binding_probe.is_none()
    }
}

impl TargetDaemon {
    pub fn open_local(
        canonical: CanonicalRoot,
        anchor_base: Option<&Path>,
    ) -> Result<Arc<Self>, String> {
        harden_process().map_err(|e| format!("process hardening failed: {e}"))?;

        let root_dir = open_dir_nofollow(&canonical.path)
            .map_err(|e| format!("cannot open root dir {}: {e}", canonical.path.display()))?;
        let raw_cfg = read_target_config_from_dir(&root_dir)?;
        drop(root_dir);
        let config = TargetConfig::parse_str_with_options(&raw_cfg, true).map_err(|e| e.message)?;
        verify_approval_custody(&canonical.path, &config, anchor_base)
            .map_err(|e| format!("{}: {}", e.reason, e.message))?;
        let policy = parse_destination_policy(config.target.loopback_relay.as_deref())?;
        let (mut store, orphans) = AuthorityStore::open_existing(&canonical.path, anchor_base)?;
        if orphans > 0 {
            write_stderr_event_nonblocking(&format!(
                "spent event=recovered marked_unknown={orphans}\n"
            ));
        }
        let auth = store.load_authority()?;
        if config.allowance.is_some() && !config.has_mutation_routes() && auth.admission_seq == 0 {
            return Err(
                "allowance_without_mutations: [allowance] requires at least one mutation route on an unused authority"
                    .into(),
            );
        }
        let loaded_cred = load_credential(store.root_dir(), &config)?;
        let cur_cred_gen = credential_generation(&loaded_cred);

        let initial_unbound =
            auth.lifecycle == LifecycleState::Unbound && auth.credential_fp == "unbound";
        let credential_changed = !initial_unbound && auth.credential_fp != cur_cred_gen;
        let startup_pause = if auth.target_origin != config.target.origin {
            Some("target_origin_drift_detected")
        } else if credential_changed && config.target.auth.rotation_mode == RotationMode::Pause {
            Some("credential_drift_detected")
        } else {
            None
        };
        let now_unix = now_unix_secs();
        let startup_clock_disc = if now_unix <= 0 {
            Some("non_positive_wall_clock_at_startup".to_owned())
        } else if detect_backward_clock_step_core(auth.clock_high_water_unix, now_unix) {
            Some(format!(
                "wall_clock_backward_{}s_at_startup",
                auth.clock_high_water_unix - now_unix
            ))
        } else {
            None
        };
        let effective_now = now_unix.max(auth.clock_high_water_unix);
        let policy_digest = config.policy_digest()?;
        store.apply_startup_state(
            &policy_digest,
            config.sum_domain_spec(),
            startup_pause,
            startup_clock_disc.as_deref(),
            effective_now,
        )?;

        let auth = store.load_authority()?;
        let active_cred = if !credential_changed && auth.lifecycle == LifecycleState::Running {
            loaded_cred
        } else {
            None
        };
        let mut traffic = TrafficGateState::from_persisted(
            auth.breaker,
            auth.server_not_before_unix,
            auth.restriction_reason,
            config.target.limits.min_spacing_ms,
            now_unix,
            0,
        );
        if traffic.clock_discontinuity.is_none() {
            traffic.clock_discontinuity = auth.clock_discontinuity.clone();
        }
        let custody_report = inspect_custody_mode(
            &canonical.path,
            config.target.operator_uid,
            config.target.auth.credential_file.as_deref(),
        );
        let initial_lifecycle = auth.lifecycle;
        let runtime_cache = DaemonRuntimeCache::build(
            &config,
            &policy,
            store.root_dir_arc(),
            store.checkpoint_due_flag(),
            &auth.authority_uuid,
        )?;
        let pinned_binding_fp = OnceLock::new();
        if let Some(bfp) = auth.binding_fp {
            let _ = pinned_binding_fp.set(bfp);
        }
        let work_action_counts =
            store.compute_work_action_counts(&config.target.limits, &HashSet::new())?;
        let persisted_clock_discontinuity = auth.clock_discontinuity;
        let shutdown_wake = WakePipe::new().map_err(|e| format!("shutdown wake pipe: {e}"))?;
        Ok(Arc::new(Self {
            canonical,
            config,
            runtime_cache,
            custody: custody_report.mode,
            controller_uid: euid(),
            recovered_orphans: orphans,
            started_instant: Instant::now(),
            next_traffic_seq: AtomicU64::new(auth.breaker.last_applied_start_seq.saturating_add(1)),
            active_agent_connections: AtomicUsize::new(0),
            active_admin_connections: AtomicUsize::new(0),
            pending_lifecycle_events_count: AtomicUsize::new(0),
            pinned_binding_fp,
            drain_signal_name: OnceLock::new(),
            drain_deadline: OnceLock::new(),
            shutdown_wake,
            notify_shutdown_lock: Mutex::new(()),
            stderr_emit_lock: Mutex::new(false),
            state: Mutex::new(DaemonInner {
                store,
                credential: active_cred,
                binding_verified_this_boot: false,
                binding_epoch: 1,
                binding_probe: None,
                next_probe_ticket: 0,
                credential_rotations_since_start: 0,
                last_binding_verified_unix: None,
                clock_anchor_unix: effective_now,
                clock_anchor_mono_secs: 0,
                persisted_clock_discontinuity,
                traffic,
                activity: RequestActivity::new(now_unix),
                work_action_counts,
                work_action_counts_dirty: false,
                active_senders: HashMap::new(),
                active_reconciliations: HashSet::new(),
                failed_evidence_attempts: HashSet::new(),
                storage_fault: None,
                lifecycle_events_enabled: false,
                last_committed_lifecycle: initial_lifecycle,
                pending_lifecycle_events: VecDeque::new(),
            }),
            attempt_condvar: Condvar::new(),
            sender_threads: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
        }))
    }

    pub fn run_startup_binding_verify(&self) {
        if self.is_draining() {
            return;
        }
        let is_running = {
            let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .store
                .load_authority()
                .is_ok_and(|a| a.lifecycle == LifecycleState::Running)
        };
        if is_running {
            let _ = self.ensure_binding_current(VerificationPurposeCore::Boot);
        }
    }

    pub fn open(canonical: CanonicalRoot, anchor_base: Option<&Path>) -> Result<Arc<Self>, String> {
        let daemon = Self::open_local(canonical, anchor_base)?;
        daemon.run_startup_binding_verify();
        Ok(daemon)
    }

    pub fn persisted_lifecycle(&self) -> Result<LifecycleState, String> {
        let inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(inner.store.load_authority()?.lifecycle)
    }

    pub fn mono_ms(&self) -> u64 {
        self.started_instant
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    pub(super) fn current_effective_now(
        &self,
        inner: &DaemonInner,
        durable_high_water_unix: i64,
    ) -> i64 {
        self.current_effective_now_at(
            inner,
            durable_high_water_unix,
            now_unix_secs(),
            self.mono_ms(),
        )
    }

    pub(super) fn current_effective_now_at(
        &self,
        inner: &DaemonInner,
        durable_high_water_unix: i64,
        wall_now: i64,
        now_mono_ms: u64,
    ) -> i64 {
        let elapsed_secs = (now_mono_ms / 1_000).saturating_sub(inner.clock_anchor_mono_secs);
        effective_now_core(
            wall_now,
            durable_high_water_unix,
            inner.clock_anchor_unix,
            elapsed_secs,
        )
    }

    pub(super) fn allowance_limits(&self) -> AllowanceLimits {
        AllowanceLimits {
            admissions: self.config.admissions_limit(),
            sum: self.config.sum_limit(),
        }
    }

    pub(super) fn active_clock_discontinuity(
        auth: &AuthorityRow,
        inner: &DaemonInner,
    ) -> Option<String> {
        auth.clock_discontinuity
            .clone()
            .or_else(|| inner.persisted_clock_discontinuity.clone())
            .or_else(|| inner.traffic.clock_discontinuity.clone())
    }

    pub(super) fn resolve_echo_credential(
        &self,
        inner: &DaemonInner,
    ) -> Result<Option<Arc<LoadedCredential>>, String> {
        if let Some(ref cred) = inner.credential {
            return Ok(Some(Arc::clone(cred)));
        }
        if !self.config.target.auth.has_credential_source() {
            return Ok(None);
        }
        load_credential(inner.store.root_dir(), &self.config)
    }

    pub(super) fn observe_effective_now(&self, inner: &mut DaemonInner) -> Result<i64, String> {
        let wall_now = now_unix_secs();
        let auth = inner.store.load_authority()?;
        let backward_reason = if wall_now <= 0 {
            Some("non_positive_wall_clock".to_owned())
        } else if detect_backward_clock_step_core(auth.clock_high_water_unix, wall_now) {
            Some(format!(
                "wall_clock_backward_{}s",
                auth.clock_high_water_unix.saturating_sub(wall_now)
            ))
        } else if detect_backward_clock_step_core(inner.traffic.last_wall_unix, wall_now) {
            Some(format!(
                "wall_clock_backward_{}s",
                inner.traffic.last_wall_unix.saturating_sub(wall_now)
            ))
        } else {
            None
        };
        if let Some(reason) = backward_reason {
            if inner.persisted_clock_discontinuity.is_none() {
                if let Err(e) = inner.store.latch_clock_discontinuity(&reason) {
                    self.latch_fault(inner, format!("clock_discontinuity_persist_failed:{e}"));
                    return Err(e);
                }
                inner.persisted_clock_discontinuity = Some(reason.clone());
            }
            if inner.traffic.clock_discontinuity.is_none() {
                inner.traffic.clock_discontinuity = Some(reason);
            }
        } else if wall_now > inner.traffic.last_wall_unix {
            inner.traffic.last_wall_unix = wall_now;
        }
        let elapsed_secs = (self.mono_ms() / 1_000).saturating_sub(inner.clock_anchor_mono_secs);
        Ok(effective_now_core(
            wall_now,
            auth.clock_high_water_unix,
            inner.clock_anchor_unix,
            elapsed_secs,
        ))
    }

    pub fn is_draining(&self) -> bool {
        self.drain_deadline.get().is_some()
    }

    pub fn drain_deadline(&self) -> Option<Instant> {
        self.drain_deadline.get().copied()
    }

    pub fn begin_shutdown(&self) -> Instant {
        self.begin_shutdown_with_signal("SIGTERM")
    }

    pub fn begin_shutdown_with_signal(&self, sig_name: &'static str) -> Instant {
        let _guard = self
            .notify_shutdown_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = self.drain_signal_name.set(sig_name);
        let grace = Duration::from_millis(self.config.target.limits.effective_shutdown_grace_ms());
        let deadline = *self.drain_deadline.get_or_init(|| Instant::now() + grace);
        self.shutdown_wake.wake();
        deadline
    }

    pub fn emit_draining_event_once(&self) {
        let mut draining_logged = self
            .stderr_emit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !*draining_logged {
            *draining_logged = true;
            let sig = self.drain_signal_name.get().copied().unwrap_or("SIGTERM");
            let grace_ms = self.config.target.limits.effective_shutdown_grace_ms();
            write_stderr_event_nonblocking(&format!(
                "spent event=draining signal={sig} grace_ms={grace_ms}\n"
            ));
        }
    }

    pub fn complete_shutdown_barrier(&self) {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.binding_verified_this_boot = false;
        self.attempt_condvar.notify_all();
    }

    pub fn request_shutdown(&self) -> Instant {
        let deadline = self.begin_shutdown();
        self.complete_shutdown_barrier();
        deadline
    }

    pub(super) fn wait_for_drain(&self, deadline: Instant) -> DrainOutcome {
        {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let drained = inner.active_senders.is_empty()
                    && inner.active_reconciliations.is_empty()
                    && inner.binding_probe.is_none()
                    && self.active_agent_connections.load(Ordering::Acquire) == 0
                    && self.active_admin_connections.load(Ordering::Acquire) == 0;
                if drained {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    return DrainOutcome::GraceExpired;
                }
                let rem = deadline.saturating_duration_since(now);
                let (guard, _) = self
                    .attempt_condvar
                    .wait_timeout(inner, rem)
                    .unwrap_or_else(|e| e.into_inner());
                inner = guard;
            }
        }
        let mut threads = self
            .sender_threads
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while !threads.is_empty() {
            let now = Instant::now();
            if now >= deadline {
                return DrainOutcome::GraceExpired;
            }
            let rem = deadline.saturating_duration_since(now);
            let (guard, _) = self
                .sender_threads
                .1
                .wait_timeout(threads, rem)
                .unwrap_or_else(|e| e.into_inner());
            threads = guard;
        }
        DrainOutcome::Complete
    }

    pub(super) fn set_lifecycle_committed(
        &self,
        inner: &mut DaemonInner,
        state: LifecycleState,
        pause_reason: Option<&str>,
    ) -> Result<(), String> {
        inner.store.set_lifecycle(state, pause_reason)?;
        self.note_committed_lifecycle(inner, state);
        Ok(())
    }

    pub(super) fn note_committed_lifecycle(&self, inner: &mut DaemonInner, state: LifecycleState) {
        if inner.lifecycle_events_enabled && inner.last_committed_lifecycle != state {
            inner.pending_lifecycle_events.push_back(state);
            self.pending_lifecycle_events_count
                .fetch_add(1, Ordering::Release);
        }
        inner.last_committed_lifecycle = state;
    }

    pub(super) fn announce_listening(&self) {
        let _emit_guard = self
            .stderr_emit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (lifecycle, ready) = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (lc, rd) = match inner.store.load_authority() {
                Ok(auth) => (auth.lifecycle, inner.is_ready(&auth)),
                Err(_) => (LifecycleState::Paused, false),
            };
            inner.last_committed_lifecycle = lc;
            inner.lifecycle_events_enabled = true;
            inner.pending_lifecycle_events.clear();
            self.pending_lifecycle_events_count
                .store(0, Ordering::Release);
            (lc, rd)
        };
        write_stderr_event_nonblocking(&format!(
            "spent event=listening lifecycle={} ready={ready}\n",
            lifecycle.as_str()
        ));
    }

    pub(super) fn flush_lifecycle_event(&self) {
        if self.pending_lifecycle_events_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let _emit_guard = self
            .stderr_emit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let events: Vec<LifecycleState> = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            inner.pending_lifecycle_events.drain(..).collect()
        };
        let emitted = events.len();
        for st in events {
            write_stderr_event_nonblocking(&format!(
                "spent event=lifecycle state={}\n",
                st.as_str()
            ));
        }
        if emitted > 0 {
            self.pending_lifecycle_events_count
                .fetch_sub(emitted, Ordering::AcqRel);
        }
    }

    pub(super) fn emit_stopped_event(&self, drain_label: &str) {
        let mut draining_logged = self
            .stderr_emit_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.is_draining() && !*draining_logged {
            *draining_logged = true;
            let sig = self.drain_signal_name.get().copied().unwrap_or("SIGTERM");
            let grace_ms = self.config.target.limits.effective_shutdown_grace_ms();
            write_stderr_event_nonblocking(&format!(
                "spent event=draining signal={sig} grace_ms={grace_ms}\n"
            ));
        }
        write_stderr_event_nonblocking(&format!("spent event=stopped drain={drain_label}\n"));
    }

    pub(super) fn latch_fault(&self, inner: &mut DaemonInner, reason: String) {
        inner.storage_fault = Some(reason.clone());
        inner.advance_binding_epoch();
        let _ = self.set_lifecycle_committed(inner, LifecycleState::Paused, Some(&reason));
    }

    pub(super) fn recompute_work_action_counts(
        &self,
        inner: &mut DaemonInner,
    ) -> Result<(), String> {
        match inner
            .store
            .compute_work_action_counts(&self.config.target.limits, &inner.failed_evidence_attempts)
        {
            Ok(counts) => {
                inner.work_action_counts = counts;
                inner.work_action_counts_dirty = false;
                Ok(())
            }
            Err(e) => {
                inner.work_action_counts_dirty = true;
                Err(e)
            }
        }
    }

    pub(super) fn sync_work_action_bucket_by_id(
        &self,
        inner: &mut DaemonInner,
        work_id: &str,
        prev_bucket: Result<Option<crate::work::HealthActionBucket>, String>,
    ) {
        if inner.work_action_counts_dirty {
            let _ = self.recompute_work_action_counts(inner);
            return;
        }
        let Ok(prev) = prev_bucket else {
            let _ = self.recompute_work_action_counts(inner);
            return;
        };
        match inner.store.work_action_bucket_by_id(
            work_id,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        ) {
            Ok(next_bucket) => inner.work_action_counts.transition(prev, next_bucket),
            Err(_) => {
                let _ = self.recompute_work_action_counts(inner);
            }
        }
    }

    pub(super) fn sync_work_action_bucket_by_key(
        &self,
        inner: &mut DaemonInner,
        work_key: &str,
        prev_bucket: Result<Option<crate::work::HealthActionBucket>, String>,
    ) {
        if inner.work_action_counts_dirty {
            let _ = self.recompute_work_action_counts(inner);
            return;
        }
        let Ok(prev) = prev_bucket else {
            let _ = self.recompute_work_action_counts(inner);
            return;
        };
        match inner.store.work_action_bucket_by_key(
            work_key,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        ) {
            Ok(next_bucket) => inner.work_action_counts.transition(prev, next_bucket),
            Err(_) => {
                let _ = self.recompute_work_action_counts(inner);
            }
        }
    }

    pub(super) fn sync_work_action_bucket_by_attempt(
        &self,
        inner: &mut DaemonInner,
        attempt_ref: &str,
        prev_bucket: Result<Option<crate::work::HealthActionBucket>, String>,
    ) {
        if inner.work_action_counts_dirty {
            let _ = self.recompute_work_action_counts(inner);
            return;
        }
        let Ok(prev) = prev_bucket else {
            let _ = self.recompute_work_action_counts(inner);
            return;
        };
        match inner.store.work_action_bucket_by_attempt_ref(
            attempt_ref,
            &self.config.target.limits,
            &inner.failed_evidence_attempts,
        ) {
            Ok(next_bucket) => inner.work_action_counts.transition(prev, next_bucket),
            Err(_) => {
                let _ = self.recompute_work_action_counts(inner);
            }
        }
    }
}

#[cfg(test)]
mod tests;
