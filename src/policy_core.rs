#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcCallKindCore {
    ReadOnly,
    AdminStateChange,
    WriteSubmission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcPrefaceCodeCore {
    Ready,
    ConnectionLimit,
    ShuttingDown,
    Unauthorized,
    PeerAuthFailed,
    InvalidOrMismatch,
    TransportClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcPrefaceDecision {
    ProceedToSubmit,
    RetryableExit2,
    RefusedExit3,
}

pub const fn classify_preface_decision(code: IpcPrefaceCodeCore) -> IpcPrefaceDecision {
    match code {
        IpcPrefaceCodeCore::Ready => IpcPrefaceDecision::ProceedToSubmit,
        IpcPrefaceCodeCore::ConnectionLimit
        | IpcPrefaceCodeCore::ShuttingDown
        | IpcPrefaceCodeCore::TransportClosed => IpcPrefaceDecision::RetryableExit2,
        IpcPrefaceCodeCore::Unauthorized
        | IpcPrefaceCodeCore::PeerAuthFailed
        | IpcPrefaceCodeCore::InvalidOrMismatch => IpcPrefaceDecision::RefusedExit3,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostSubmitOutcome {
    RetryableExit2,
    UncertainExit4,
}

pub const fn classify_post_submit_loss(kind: IpcCallKindCore) -> PostSubmitOutcome {
    match kind {
        IpcCallKindCore::ReadOnly => PostSubmitOutcome::RetryableExit2,
        IpcCallKindCore::AdminStateChange | IpcCallKindCore::WriteSubmission => {
            PostSubmitOutcome::UncertainExit4
        }
    }
}

pub const fn drain_allows_new_admission(is_draining: bool) -> bool {
    !is_draining
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyEncodingCore {
    Json,
    None,
    FormUrlencoded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestEntityPlan {
    NoBody,
    JsonEntity,
    FormUrlencodedEntity,
}

impl RequestEntityPlan {
    pub const fn content_type(self) -> Option<&'static str> {
        match self {
            Self::NoBody => None,
            Self::JsonEntity => Some("application/json"),
            Self::FormUrlencodedEntity => Some("application/x-www-form-urlencoded"),
        }
    }
}

pub const fn plan_mutation_entity(encoding: BodyEncodingCore) -> RequestEntityPlan {
    match encoding {
        BodyEncodingCore::None => RequestEntityPlan::NoBody,
        BodyEncodingCore::Json => RequestEntityPlan::JsonEntity,
        BodyEncodingCore::FormUrlencoded => RequestEntityPlan::FormUrlencodedEntity,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthSchemeCore {
    Header,
    Basic,
    QueryParam,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthSelectionDecision {
    Header,
    Basic,
    QueryParam,
    Unauthenticated,
    Rejected,
}

pub const fn select_auth_transport(
    scheme: AuthSchemeCore,
    has_credential_source: bool,
    allow_query_secret: bool,
    has_query_param_name: bool,
    loopback_relay: bool,
) -> AuthSelectionDecision {
    if loopback_relay {
        if has_credential_source
            || !matches!(scheme, AuthSchemeCore::Header)
            || allow_query_secret
            || has_query_param_name
        {
            return AuthSelectionDecision::Rejected;
        }
        return AuthSelectionDecision::Unauthenticated;
    }
    match scheme {
        AuthSchemeCore::Header => {
            if allow_query_secret || has_query_param_name {
                AuthSelectionDecision::Rejected
            } else if has_credential_source {
                AuthSelectionDecision::Header
            } else {
                AuthSelectionDecision::Unauthenticated
            }
        }
        AuthSchemeCore::Basic => {
            if has_credential_source && !allow_query_secret && !has_query_param_name {
                AuthSelectionDecision::Basic
            } else {
                AuthSelectionDecision::Rejected
            }
        }
        AuthSchemeCore::QueryParam => {
            if has_credential_source && allow_query_secret && has_query_param_name {
                AuthSelectionDecision::QueryParam
            } else {
                AuthSelectionDecision::Rejected
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationPurposeCore {
    InitialBind,
    Boot,
    Rotation,
    Resume,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleCore {
    Unbound,
    Paused,
    Running,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivationCheckInput {
    pub purpose: VerificationPurposeCore,
    pub ticket_matches: bool,
    pub epoch_matches: bool,
    pub draining: bool,
    pub storage_fault: bool,
    pub authority_uuid_matches: bool,
    pub origin_matches: bool,
    pub principal_matches: bool,
    pub prior_binding_matches: bool,
    pub prior_credential_matches: bool,
    pub candidate_generation_matches: bool,
    pub file_stamp_matches: bool,
    pub current_lifecycle: LifecycleCore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivationDecision {
    ActivateKeepRunning,
    ActivatePromoteRunning,
    ActivateInitialPaused,
    Discard,
}

pub const fn evaluate_binding_activation(input: ActivationCheckInput) -> ActivationDecision {
    if !input.ticket_matches
        || !input.epoch_matches
        || input.draining
        || input.storage_fault
        || !input.authority_uuid_matches
        || !input.origin_matches
        || !input.principal_matches
        || !input.prior_binding_matches
        || !input.prior_credential_matches
        || !input.candidate_generation_matches
        || !input.file_stamp_matches
    {
        return ActivationDecision::Discard;
    }
    match input.purpose {
        VerificationPurposeCore::Boot | VerificationPurposeCore::Rotation => {
            if matches!(input.current_lifecycle, LifecycleCore::Running) {
                ActivationDecision::ActivateKeepRunning
            } else {
                ActivationDecision::Discard
            }
        }
        VerificationPurposeCore::Resume => ActivationDecision::ActivatePromoteRunning,
        VerificationPurposeCore::InitialBind => {
            if matches!(input.current_lifecycle, LifecycleCore::Unbound) {
                ActivationDecision::ActivateInitialPaused
            } else {
                ActivationDecision::ActivateKeepRunning
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundScalarKindCore {
    Integer,
    Boolean,
    String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundConfigCore {
    pub min_int: Option<i64>,
    pub max_int: Option<i64>,
    pub max_bytes: Option<usize>,
    pub enum_present: bool,
    pub enum_kind: Option<BoundScalarKindCore>,
    pub enum_len: usize,
    pub enum_has_mixed_types: bool,
    pub enum_has_duplicates: bool,
    pub enum_all_in_range: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundInputCore {
    StrictInt(i64),
    FloatOrOutOfRangeNumber,
    Bool(bool),
    StrLen(usize),
    Null,
    Compound,
}

pub const fn validate_body_bound_config_core(
    cfg: BoundConfigCore,
    max_frame_bytes: usize,
) -> Result<BoundScalarKindCore, &'static str> {
    let has_int = cfg.min_int.is_some() || cfg.max_int.is_some();
    let has_max_bytes = cfg.max_bytes.is_some();
    if !has_int && !has_max_bytes && !cfg.enum_present {
        return Err("empty_body_bound");
    }
    if let (Some(lo), Some(hi)) = (cfg.min_int, cfg.max_int)
        && lo > hi
    {
        return Err("invalid_int_range");
    }
    if let Some(mb) = cfg.max_bytes
        && (mb == 0 || mb > max_frame_bytes)
    {
        return Err("invalid_max_bytes");
    }
    if has_int && has_max_bytes {
        return Err("contradictory_body_bound");
    }
    if cfg.enum_present {
        if cfg.enum_len == 0 {
            return Err("empty_enum");
        }
        if cfg.enum_has_mixed_types {
            return Err("mixed_type_enum");
        }
        if cfg.enum_has_duplicates {
            return Err("duplicate_enum_value");
        }
        let Some(kind) = cfg.enum_kind else {
            return Err("empty_enum");
        };
        if has_int && !matches!(kind, BoundScalarKindCore::Integer) {
            return Err("contradictory_body_bound");
        }
        if has_max_bytes && !matches!(kind, BoundScalarKindCore::String) {
            return Err("contradictory_body_bound");
        }
        if !cfg.enum_all_in_range {
            return match kind {
                BoundScalarKindCore::Integer => Err("enum_outside_int_bounds"),
                BoundScalarKindCore::String => Err("enum_exceeds_max_bytes"),
                BoundScalarKindCore::Boolean => Err("contradictory_body_bound"),
            };
        }
        return Ok(kind);
    }
    if has_int {
        Ok(BoundScalarKindCore::Integer)
    } else {
        Ok(BoundScalarKindCore::String)
    }
}

pub const fn check_body_bound_value_core(
    kind: BoundScalarKindCore,
    min_int: Option<i64>,
    max_int: Option<i64>,
    max_bytes: Option<usize>,
    enum_present: bool,
    enum_matched: bool,
    input: BoundInputCore,
) -> bool {
    match (kind, input) {
        (BoundScalarKindCore::Integer, BoundInputCore::StrictInt(v)) => {
            if let Some(lo) = min_int
                && v < lo
            {
                return false;
            }
            if let Some(hi) = max_int
                && v > hi
            {
                return false;
            }
            !enum_present || enum_matched
        }
        (BoundScalarKindCore::String, BoundInputCore::StrLen(len)) => {
            if let Some(mb) = max_bytes
                && len > mb
            {
                return false;
            }
            !enum_present || enum_matched
        }
        (BoundScalarKindCore::Boolean, BoundInputCore::Bool(_)) => enum_present && enum_matched,
        _ => false,
    }
}

pub const fn is_template_terminator_byte(b: u8) -> bool {
    b >= 0x21 && b <= 0x7e && !b.is_ascii_alphanumeric() && b != b'{' && b != b'}'
}

pub fn is_valid_template_value_bytes(bytes: &[u8], terminator: Option<u8>) -> bool {
    if bytes.is_empty() {
        return false;
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7f {
            return false;
        }
        if let Some(t) = terminator
            && b == t
        {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SumUnitModeCore {
    BodyField,
    Implicit,
}

impl SumUnitModeCore {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BodyField => "body_field",
            Self::Implicit => "implicit",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "body_field" => Ok(Self::BodyField),
            "implicit" => Ok(Self::Implicit),
            other => Err(format!("invalid sum unit mode '{other}'")),
        }
    }
}

pub const fn validate_sum_unit_config_core(
    has_unit_field: bool,
    has_unit_value: bool,
    has_implicit_unit: bool,
    field_equals_unit_field: bool,
) -> Result<SumUnitModeCore, &'static str> {
    if has_implicit_unit {
        if has_unit_field || has_unit_value {
            return Err("conflicting_sum_unit_mode");
        }
        return Ok(SumUnitModeCore::Implicit);
    }
    if !has_unit_field || !has_unit_value {
        return Err("missing_sum_unit_config");
    }
    if field_equals_unit_field {
        return Err("sum_field_equals_unit_field");
    }
    Ok(SumUnitModeCore::BodyField)
}

pub const fn is_allowed_refusal_http_status(status: u16) -> bool {
    status == 402
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowanceCheckCore {
    Allowed {
        next_admission_seq: i64,
        next_sum_used: i64,
    },
    AdmissionLimitExceeded,
    SumLimitExceeded,
}

pub const fn check_allowance_debit_core(
    admission_seq: i64,
    admissions_limit: Option<i64>,
    sum_used: i64,
    sum_limit: Option<i64>,
    sum_debit: i64,
) -> AllowanceCheckCore {
    if admission_seq < 0 || sum_used < 0 || sum_debit < 0 {
        return AllowanceCheckCore::SumLimitExceeded;
    }
    let Some(next_adm) = admission_seq.checked_add(1) else {
        return AllowanceCheckCore::AdmissionLimitExceeded;
    };
    if let Some(lim) = admissions_limit
        && (lim < 0 || next_adm > lim)
    {
        return AllowanceCheckCore::AdmissionLimitExceeded;
    }
    let Some(next_sum) = sum_used.checked_add(sum_debit) else {
        return AllowanceCheckCore::SumLimitExceeded;
    };
    if let Some(lim) = sum_limit
        && (lim < 0 || next_sum > lim)
    {
        return AllowanceCheckCore::SumLimitExceeded;
    }
    AllowanceCheckCore::Allowed {
        next_admission_seq: next_adm,
        next_sum_used: next_sum,
    }
}

pub const fn allowance_remaining_core(used: i64, limit: i64) -> i64 {
    if limit <= used { 0 } else { limit - used }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalRequirementCore {
    NotRequired,
    RequiredUnconditional,
    RequiredThreshold,
    MissingThresholdValue,
}

pub const fn evaluate_approval_requirement_core(
    has_approval_config: bool,
    above_threshold: Option<i64>,
    field_value: Option<i64>,
) -> ApprovalRequirementCore {
    if !has_approval_config {
        return ApprovalRequirementCore::NotRequired;
    }
    match above_threshold {
        None => ApprovalRequirementCore::RequiredUnconditional,
        Some(threshold) => match field_value {
            None => ApprovalRequirementCore::MissingThresholdValue,
            Some(v) if v > threshold => ApprovalRequirementCore::RequiredThreshold,
            Some(_) => ApprovalRequirementCore::NotRequired,
        },
    }
}

pub const fn authorize_approval_decision_core(
    configured_operator_uid: Option<u32>,
    peer_uid: u32,
    caller_uid: u32,
    two_uid_custody: bool,
    credential_custody: bool,
) -> bool {
    if !two_uid_custody || !credential_custody || peer_uid == 0 || peer_uid == caller_uid {
        return false;
    }
    matches!(configured_operator_uid, Some(op) if op == peer_uid)
}

pub const fn agent_mutation_allowed_on_approval_authority_core(
    has_any_approval_route: bool,
    controller_uid: u32,
    operator_uid: Option<u32>,
    peer_uid: u32,
) -> bool {
    if !has_any_approval_route {
        return true;
    }
    if peer_uid == controller_uid {
        return false;
    }
    !matches!(operator_uid, Some(op) if op == peer_uid)
}

pub const fn effective_now_core(
    wall_now: i64,
    durable_high_water: i64,
    anchor_unix: i64,
    elapsed_mono_secs: u64,
) -> i64 {
    let elapsed_i64 = if elapsed_mono_secs > i64::MAX as u64 {
        i64::MAX
    } else {
        elapsed_mono_secs as i64
    };
    let mono_now = anchor_unix.saturating_add(elapsed_i64);
    let m1 = if wall_now >= durable_high_water {
        wall_now
    } else {
        durable_high_water
    };
    if m1 >= mono_now { m1 } else { mono_now }
}

pub const fn is_approval_expired_core(effective_now: i64, expires_at_unix: i64) -> bool {
    effective_now >= expires_at_unix
}

pub const fn detect_backward_clock_step_core(prev_ref_unix: i64, wall_now: i64) -> bool {
    wall_now <= 0 || (prev_ref_unix > wall_now && prev_ref_unix.saturating_sub(wall_now) > 5)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredApprovalStateCore {
    Pending,
    Expired,
    Invalidated,
}

impl StoredApprovalStateCore {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Expired => "expired",
            Self::Invalidated => "invalidated",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "pending" => Ok(Self::Pending),
            "expired" => Ok(Self::Expired),
            "invalidated" => Ok(Self::Invalidated),
            other => Err(format!("invalid approval state '{other}'")),
        }
    }
}

pub const fn resume_stored_approval_state_core(
    stored: StoredApprovalStateCore,
) -> StoredApprovalStateCore {
    match stored {
        StoredApprovalStateCore::Pending => StoredApprovalStateCore::Invalidated,
        StoredApprovalStateCore::Expired => StoredApprovalStateCore::Expired,
        StoredApprovalStateCore::Invalidated => StoredApprovalStateCore::Invalidated,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EligibilityDecisionCore {
    Eligible,
    ExistingResult,
    InputRejected,
    AuthorityBlocked,
    TemporarilyDeferred,
    StorageFault,
    PostCommitUncertain,
}

pub const fn occupied_keys_core(
    works_count: u64,
    disjoint_tombstones_count: u64,
    disjoint_live_pending_count: u64,
) -> u64 {
    works_count
        .saturating_add(disjoint_tombstones_count)
        .saturating_add(disjoint_live_pending_count)
}

pub const fn can_acquire_key_slot_core(
    key_already_counted: bool,
    occupied_keys: u64,
    max_work_keys: u64,
) -> bool {
    key_already_counted || occupied_keys < max_work_keys
}

pub const fn risk_slots_used_core(
    unresolved_attempts: u32,
    admitted_unsettled_attempts: u32,
) -> u32 {
    unresolved_attempts.saturating_add(admitted_unsettled_attempts)
}

pub const fn can_admit_risk_slot_core(
    unresolved_attempts: u32,
    admitted_unsettled_attempts: u32,
    max_unresolved_attempts: u32,
) -> bool {
    risk_slots_used_core(unresolved_attempts, admitted_unsettled_attempts) < max_unresolved_attempts
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewEligibilityInputCore {
    pub storage_fault: bool,
    pub draining: bool,
    pub clock_discontinuity: bool,
    pub lifecycle_running: bool,
    pub binding_and_cred_ready: bool,
    pub live_cred_drift: bool,
    pub work_tombstoned: bool,
    pub concurrent_reconcile: bool,
    pub allowance_ok: bool,
    pub key_already_counted: bool,
    pub occupied_keys: u64,
    pub max_work_keys: u64,
    pub unresolved_attempts: u32,
    pub admitted_unsettled_attempts: u32,
    pub max_unresolved_attempts: u32,
    pub free_disk_bytes: u64,
    pub min_free_disk_bytes: u64,
    pub approval_buffer_ok: bool,
}

pub const fn evaluate_review_eligibility_core(
    input: ReviewEligibilityInputCore,
) -> EligibilityDecisionCore {
    if input.storage_fault {
        return EligibilityDecisionCore::StorageFault;
    }
    if input.work_tombstoned || input.clock_discontinuity || !input.allowance_ok {
        return EligibilityDecisionCore::AuthorityBlocked;
    }
    if input.draining
        || !input.lifecycle_running
        || !input.binding_and_cred_ready
        || input.live_cred_drift
        || input.concurrent_reconcile
    {
        return EligibilityDecisionCore::TemporarilyDeferred;
    }
    if !can_admit_risk_slot_core(
        input.unresolved_attempts,
        input.admitted_unsettled_attempts,
        input.max_unresolved_attempts,
    ) || !can_acquire_key_slot_core(
        input.key_already_counted,
        input.occupied_keys,
        input.max_work_keys,
    ) || input.free_disk_bytes < input.min_free_disk_bytes
    {
        return EligibilityDecisionCore::TemporarilyDeferred;
    }
    if !input.approval_buffer_ok {
        return EligibilityDecisionCore::AuthorityBlocked;
    }
    EligibilityDecisionCore::Eligible
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkSealStateCore {
    Unsealed,
    Tombstoned,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchAdmissionInputCore {
    pub storage_fault: bool,
    pub draining: bool,
    pub clock_discontinuity: bool,
    pub lifecycle_running: bool,
    pub binding_and_cred_ready: bool,
    pub work_seal: WorkSealStateCore,
    pub concurrent_reconcile: bool,
    pub allowance_ok: bool,
    pub key_already_counted: bool,
    pub occupied_keys: u64,
    pub max_work_keys: u64,
    pub unresolved_attempts: u32,
    pub admitted_unsettled_attempts: u32,
    pub max_unresolved_attempts: u32,
    pub free_disk_bytes: u64,
    pub min_free_disk_bytes: u64,
    pub traffic_clear: bool,
    pub sender_capacity_ok: bool,
}

pub const fn evaluate_dispatch_admission_core(
    input: DispatchAdmissionInputCore,
) -> EligibilityDecisionCore {
    if input.storage_fault {
        return EligibilityDecisionCore::StorageFault;
    }
    if !matches!(input.work_seal, WorkSealStateCore::Unsealed)
        || input.clock_discontinuity
        || !input.allowance_ok
    {
        return EligibilityDecisionCore::AuthorityBlocked;
    }
    if input.draining
        || !input.lifecycle_running
        || !input.binding_and_cred_ready
        || input.concurrent_reconcile
        || !input.traffic_clear
        || !input.sender_capacity_ok
    {
        return EligibilityDecisionCore::TemporarilyDeferred;
    }
    if !can_admit_risk_slot_core(
        input.unresolved_attempts,
        input.admitted_unsettled_attempts,
        input.max_unresolved_attempts,
    ) || !can_acquire_key_slot_core(
        input.key_already_counted,
        input.occupied_keys,
        input.max_work_keys,
    ) || input.free_disk_bytes < input.min_free_disk_bytes
    {
        return EligibilityDecisionCore::TemporarilyDeferred;
    }
    EligibilityDecisionCore::Eligible
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreWireAuthInputCore {
    pub storage_fault: bool,
    pub draining: bool,
    pub clock_discontinuity: bool,
    pub lifecycle_running: bool,
    pub origin_matches: bool,
    pub binding_epoch_matches: bool,
    pub credential_matches: bool,
    pub restriction_clear: bool,
    pub breaker_permits: bool,
}

pub const fn evaluate_pre_wire_authorization_core(
    input: PreWireAuthInputCore,
) -> EligibilityDecisionCore {
    if input.storage_fault {
        return EligibilityDecisionCore::StorageFault;
    }
    if input.clock_discontinuity || !input.origin_matches {
        return EligibilityDecisionCore::AuthorityBlocked;
    }
    if input.draining
        || !input.lifecycle_running
        || !input.binding_epoch_matches
        || !input.credential_matches
        || !input.restriction_clear
        || !input.breaker_permits
    {
        return EligibilityDecisionCore::TemporarilyDeferred;
    }
    EligibilityDecisionCore::Eligible
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessRecoveryDecisionCore {
    Matched,
    AdvanceOneStep,
    RejectMismatch,
}

#[allow(clippy::too_many_arguments)]
pub const fn evaluate_witness_startup_recovery_core(
    seal_replay_verified: bool,
    same_authority_uuid: bool,
    checkpoints_equal: bool,
    db_continuity_seq: u64,
    witness_continuity_seq: u64,
    db_admission_seq: u64,
    witness_admission_seq: u64,
    db_prev_digest_matches_witness: bool,
) -> WitnessRecoveryDecisionCore {
    if !seal_replay_verified || !same_authority_uuid {
        return WitnessRecoveryDecisionCore::RejectMismatch;
    }
    if checkpoints_equal {
        return WitnessRecoveryDecisionCore::Matched;
    }
    let cont_one_step = match witness_continuity_seq.checked_add(1) {
        Some(next) => db_continuity_seq == next,
        None => false,
    };
    let adm_valid = db_admission_seq == witness_admission_seq
        || match witness_admission_seq.checked_add(1) {
            Some(next) => db_admission_seq == next,
            None => false,
        };
    if cont_one_step && adm_valid && db_prev_digest_matches_witness {
        WitnessRecoveryDecisionCore::AdvanceOneStep
    } else {
        WitnessRecoveryDecisionCore::RejectMismatch
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn t_ipc_preface_rejection_never_submits_and_lost_write_never_retries() {
        let sel: u8 = kani::any();
        kani::assume(sel < 7);
        let code = match sel {
            0 => IpcPrefaceCodeCore::Ready,
            1 => IpcPrefaceCodeCore::ConnectionLimit,
            2 => IpcPrefaceCodeCore::ShuttingDown,
            3 => IpcPrefaceCodeCore::Unauthorized,
            4 => IpcPrefaceCodeCore::PeerAuthFailed,
            5 => IpcPrefaceCodeCore::InvalidOrMismatch,
            _ => IpcPrefaceCodeCore::TransportClosed,
        };
        let dec = classify_preface_decision(code);
        if code != IpcPrefaceCodeCore::Ready {
            assert_ne!(dec, IpcPrefaceDecision::ProceedToSubmit);
        }
        if matches!(
            code,
            IpcPrefaceCodeCore::ConnectionLimit | IpcPrefaceCodeCore::ShuttingDown
        ) {
            assert_eq!(dec, IpcPrefaceDecision::RetryableExit2);
        }
        assert_eq!(
            classify_post_submit_loss(IpcCallKindCore::WriteSubmission),
            PostSubmitOutcome::UncertainExit4
        );
        assert_eq!(
            classify_post_submit_loss(IpcCallKindCore::AdminStateChange),
            PostSubmitOutcome::UncertainExit4
        );
        assert_eq!(
            classify_post_submit_loss(IpcCallKindCore::ReadOnly),
            PostSubmitOutcome::RetryableExit2
        );
        kani::cover!(dec == IpcPrefaceDecision::ProceedToSubmit);
        kani::cover!(dec == IpcPrefaceDecision::RetryableExit2);
        kani::cover!(dec == IpcPrefaceDecision::RefusedExit3);
    }

    #[kani::proof]
    fn t_drain_cutoff_blocks_new_admissions() {
        let draining: bool = kani::any();
        let allowed = drain_allows_new_admission(draining);
        if draining {
            assert!(!allowed);
        } else {
            assert!(allowed);
        }
        kani::cover!(allowed);
        kani::cover!(!allowed);
    }

    #[kani::proof]
    fn t_bodyless_encoding_forbids_entity_dispatch() {
        let sel: u8 = kani::any();
        kani::assume(sel < 3);
        let enc = match sel {
            0 => BodyEncodingCore::Json,
            1 => BodyEncodingCore::None,
            _ => BodyEncodingCore::FormUrlencoded,
        };
        let plan = plan_mutation_entity(enc);
        if enc == BodyEncodingCore::None {
            assert_eq!(plan, RequestEntityPlan::NoBody);
            assert!(plan.content_type().is_none());
        } else {
            assert_ne!(plan, RequestEntityPlan::NoBody);
            assert!(plan.content_type().is_some());
        }
        kani::cover!(plan == RequestEntityPlan::NoBody);
        kani::cover!(plan == RequestEntityPlan::JsonEntity);
        kani::cover!(plan == RequestEntityPlan::FormUrlencodedEntity);
    }

    #[kani::proof]
    fn t_query_auth_requires_explicit_opt_in_and_source() {
        let sel: u8 = kani::any();
        kani::assume(sel < 3);
        let scheme = match sel {
            0 => AuthSchemeCore::Header,
            1 => AuthSchemeCore::Basic,
            _ => AuthSchemeCore::QueryParam,
        };
        let has_source: bool = kani::any();
        let allow_query: bool = kani::any();
        let has_qname: bool = kani::any();
        let loopback: bool = kani::any();
        let dec = select_auth_transport(scheme, has_source, allow_query, has_qname, loopback);
        if dec == AuthSelectionDecision::QueryParam {
            assert!(allow_query);
            assert!(has_source);
            assert!(has_qname);
            assert!(!loopback);
            assert_eq!(scheme, AuthSchemeCore::QueryParam);
        }
        if loopback {
            assert_ne!(dec, AuthSelectionDecision::Header);
            assert_ne!(dec, AuthSelectionDecision::Basic);
            assert_ne!(dec, AuthSelectionDecision::QueryParam);
        }
        kani::cover!(dec == AuthSelectionDecision::QueryParam);
        kani::cover!(dec == AuthSelectionDecision::Basic);
        kani::cover!(dec == AuthSelectionDecision::Header);
        kani::cover!(dec == AuthSelectionDecision::Unauthenticated);
        kani::cover!(dec == AuthSelectionDecision::Rejected);
    }

    #[kani::proof]
    fn t_rotation_activation_requires_all_guards() {
        let p_sel: u8 = kani::any();
        kani::assume(p_sel < 4);
        let purpose = match p_sel {
            0 => VerificationPurposeCore::InitialBind,
            1 => VerificationPurposeCore::Boot,
            2 => VerificationPurposeCore::Rotation,
            _ => VerificationPurposeCore::Resume,
        };
        let l_sel: u8 = kani::any();
        kani::assume(l_sel < 3);
        let current_lifecycle = match l_sel {
            0 => LifecycleCore::Unbound,
            1 => LifecycleCore::Paused,
            _ => LifecycleCore::Running,
        };
        let input = ActivationCheckInput {
            purpose,
            ticket_matches: kani::any(),
            epoch_matches: kani::any(),
            draining: kani::any(),
            storage_fault: kani::any(),
            authority_uuid_matches: kani::any(),
            origin_matches: kani::any(),
            principal_matches: kani::any(),
            prior_binding_matches: kani::any(),
            prior_credential_matches: kani::any(),
            candidate_generation_matches: kani::any(),
            file_stamp_matches: kani::any(),
            current_lifecycle,
        };
        let dec = evaluate_binding_activation(input);
        if dec != ActivationDecision::Discard {
            assert!(input.ticket_matches);
            assert!(input.epoch_matches);
            assert!(!input.draining);
            assert!(!input.storage_fault);
            assert!(input.authority_uuid_matches);
            assert!(input.origin_matches);
            assert!(input.principal_matches);
            assert!(input.prior_binding_matches);
            assert!(input.prior_credential_matches);
            assert!(input.candidate_generation_matches);
            assert!(input.file_stamp_matches);
        }
        if matches!(
            purpose,
            VerificationPurposeCore::Boot | VerificationPurposeCore::Rotation
        ) {
            assert_ne!(dec, ActivationDecision::ActivatePromoteRunning);
            if current_lifecycle != LifecycleCore::Running {
                assert_eq!(dec, ActivationDecision::Discard);
            }
        }
        if dec == ActivationDecision::ActivatePromoteRunning {
            assert_eq!(purpose, VerificationPurposeCore::Resume);
        }
        kani::cover!(dec == ActivationDecision::ActivateKeepRunning);
        kani::cover!(dec == ActivationDecision::ActivatePromoteRunning);
        kani::cover!(dec == ActivationDecision::ActivateInitialPaused);
        kani::cover!(dec == ActivationDecision::Discard);
    }

    #[kani::proof]
    fn b_body_bounds_strict_i64_and_scalar_rules() {
        let min_int: Option<i64> = if kani::any() { Some(kani::any()) } else { None };
        let max_int: Option<i64> = if kani::any() { Some(kani::any()) } else { None };
        let max_bytes: Option<usize> = if kani::any() {
            let v: usize = kani::any();
            kani::assume(v <= 2 * 1024 * 1024);
            Some(v)
        } else {
            None
        };
        let enum_present: bool = kani::any();
        let kind_sel: u8 = kani::any();
        kani::assume(kind_sel < 4);
        let enum_kind = match kind_sel {
            0 => None,
            1 => Some(BoundScalarKindCore::Integer),
            2 => Some(BoundScalarKindCore::Boolean),
            _ => Some(BoundScalarKindCore::String),
        };
        let enum_len: usize = kani::any();
        kani::assume(enum_len <= 8);
        let cfg = BoundConfigCore {
            min_int,
            max_int,
            max_bytes,
            enum_present,
            enum_kind,
            enum_len,
            enum_has_mixed_types: kani::any(),
            enum_has_duplicates: kani::any(),
            enum_all_in_range: kani::any(),
        };
        let max_frame = 1024 * 1024;
        let validated = validate_body_bound_config_core(cfg, max_frame);
        if let Ok(kind) = validated {
            let enum_matched: bool = kani::any();
            let in_sel: u8 = kani::any();
            kani::assume(in_sel < 6);
            let input = match in_sel {
                0 => BoundInputCore::StrictInt(kani::any()),
                1 => BoundInputCore::FloatOrOutOfRangeNumber,
                2 => BoundInputCore::Bool(kani::any()),
                3 => {
                    let sl: usize = kani::any();
                    kani::assume(sl <= 2 * 1024 * 1024);
                    BoundInputCore::StrLen(sl)
                }
                4 => BoundInputCore::Null,
                _ => BoundInputCore::Compound,
            };
            let ok = check_body_bound_value_core(
                kind,
                min_int,
                max_int,
                max_bytes,
                enum_present,
                enum_matched,
                input,
            );
            if matches!(
                input,
                BoundInputCore::FloatOrOutOfRangeNumber
                    | BoundInputCore::Null
                    | BoundInputCore::Compound
            ) {
                assert!(!ok);
            }
            kani::cover!(ok && kind == BoundScalarKindCore::Integer);
            kani::cover!(ok && kind == BoundScalarKindCore::String);
            kani::cover!(ok && kind == BoundScalarKindCore::Boolean);
            kani::cover!(!ok);
        } else {
            kani::cover!(validated.is_err());
        }
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn b_work_key_template_injective_under_terminators() {
        let p_len: usize = kani::any();
        kani::assume(p_len <= 2);
        let p_buf: [u8; 2] = kani::any();
        let s_len: usize = kani::any();
        kani::assume((1..=2).contains(&s_len));
        let s_buf: [u8; 2] = kani::any();
        kani::assume(is_template_terminator_byte(s_buf[0]));
        let q_len: usize = kani::any();
        kani::assume(q_len <= 2);
        let q_buf: [u8; 2] = kani::any();
        let q_term = if q_len > 0 {
            kani::assume(is_template_terminator_byte(q_buf[0]));
            Some(q_buf[0])
        } else {
            None
        };

        let a1_len: usize = kani::any();
        let a2_len: usize = kani::any();
        let b1_len: usize = kani::any();
        let b2_len: usize = kani::any();
        kani::assume((1..=3).contains(&a1_len));
        kani::assume((1..=3).contains(&a2_len));
        kani::assume((1..=3).contains(&b1_len));
        kani::assume((1..=3).contains(&b2_len));
        let a1_buf: [u8; 3] = kani::any();
        let a2_buf: [u8; 3] = kani::any();
        let b1_buf: [u8; 3] = kani::any();
        let b2_buf: [u8; 3] = kani::any();

        let a1 = &a1_buf[..a1_len];
        let a2 = &a2_buf[..a2_len];
        let b1 = &b1_buf[..b1_len];
        let b2 = &b2_buf[..b2_len];
        kani::assume(is_valid_template_value_bytes(a1, Some(s_buf[0])));
        kani::assume(is_valid_template_value_bytes(a2, Some(s_buf[0])));
        kani::assume(is_valid_template_value_bytes(b1, q_term));
        kani::assume(is_valid_template_value_bytes(b2, q_term));

        let mut out1 = [0u8; 12];
        let mut n1 = 0usize;
        for &b in &p_buf[..p_len] {
            out1[n1] = b;
            n1 += 1;
        }
        for &b in a1 {
            out1[n1] = b;
            n1 += 1;
        }
        for &b in &s_buf[..s_len] {
            out1[n1] = b;
            n1 += 1;
        }
        for &b in b1 {
            out1[n1] = b;
            n1 += 1;
        }
        for &b in &q_buf[..q_len] {
            out1[n1] = b;
            n1 += 1;
        }

        let mut out2 = [0u8; 12];
        let mut n2 = 0usize;
        for &b in &p_buf[..p_len] {
            out2[n2] = b;
            n2 += 1;
        }
        for &b in a2 {
            out2[n2] = b;
            n2 += 1;
        }
        for &b in &s_buf[..s_len] {
            out2[n2] = b;
            n2 += 1;
        }
        for &b in b2 {
            out2[n2] = b;
            n2 += 1;
        }
        for &b in &q_buf[..q_len] {
            out2[n2] = b;
            n2 += 1;
        }

        let rendered_equal = n1 == n2 && out1[..n1] == out2[..n2];
        if rendered_equal {
            assert_eq!(a1, a2);
            assert_eq!(b1, b2);
        }
        kani::cover!(rendered_equal && q_len == 0);
        kani::cover!(rendered_equal && q_len > 0);
        kani::cover!(!rendered_equal);
    }

    #[kani::proof]
    fn b_allowance_checked_debit_monotonic_and_unit_modes() {
        let admission_seq: i64 = kani::any();
        let sum_used: i64 = kani::any();
        let sum_debit: i64 = kani::any();
        kani::assume(admission_seq >= 0 && sum_used >= 0 && sum_debit >= 0);

        let adm_limit: Option<i64> = if kani::any() {
            let l: i64 = kani::any();
            kani::assume(l >= 0);
            Some(l)
        } else {
            None
        };
        let sum_limit: Option<i64> = if kani::any() {
            let l: i64 = kani::any();
            kani::assume(l >= 0);
            Some(l)
        } else {
            None
        };

        let res =
            check_allowance_debit_core(admission_seq, adm_limit, sum_used, sum_limit, sum_debit);
        if let AllowanceCheckCore::Allowed {
            next_admission_seq,
            next_sum_used,
        } = res
        {
            assert_eq!(next_admission_seq, admission_seq + 1);
            assert_eq!(next_sum_used, sum_used + sum_debit);
            if let Some(lim) = adm_limit {
                assert!(next_admission_seq <= lim);
            }
            if let Some(lim) = sum_limit {
                assert!(next_sum_used <= lim);
            }
        }

        let has_uf: bool = kani::any();
        let has_uv: bool = kani::any();
        let has_imp: bool = kani::any();
        let eq_f: bool = kani::any();
        let um = validate_sum_unit_config_core(has_uf, has_uv, has_imp, eq_f);
        match um {
            Ok(SumUnitModeCore::Implicit) => {
                assert!(has_imp && !has_uf && !has_uv);
            }
            Ok(SumUnitModeCore::BodyField) => {
                assert!(!has_imp && has_uf && has_uv && !eq_f);
            }
            Err(_) => {
                assert!(
                    (has_imp && (has_uf || has_uv)) || (!has_imp && (!has_uf || !has_uv || eq_f))
                );
            }
        }

        let status: u16 = kani::any();
        assert_eq!(is_allowed_refusal_http_status(status), status == 402);

        kani::cover!(um == Ok(SumUnitModeCore::Implicit));
        kani::cover!(um == Ok(SumUnitModeCore::BodyField));
        kani::cover!(um.is_err());
        kani::cover!(matches!(res, AllowanceCheckCore::Allowed { .. }));
        kani::cover!(res == AllowanceCheckCore::SumLimitExceeded);
    }

    #[kani::proof]
    fn b_approval_threshold_strictly_greater() {
        let has_cfg: bool = kani::any();
        let has_above: bool = kani::any();
        let thresh: i64 = kani::any();
        let val_present: bool = kani::any();
        let val: i64 = kani::any();
        let above = has_above.then_some(thresh);
        let field_val = val_present.then_some(val);
        let req = evaluate_approval_requirement_core(has_cfg, above, field_val);
        if !has_cfg {
            assert_eq!(req, ApprovalRequirementCore::NotRequired);
        } else if !has_above {
            assert_eq!(req, ApprovalRequirementCore::RequiredUnconditional);
        } else if !val_present {
            assert_eq!(req, ApprovalRequirementCore::MissingThresholdValue);
        } else if val > thresh {
            assert_eq!(req, ApprovalRequirementCore::RequiredThreshold);
        } else {
            assert_eq!(req, ApprovalRequirementCore::NotRequired);
        }
        kani::cover!(req == ApprovalRequirementCore::NotRequired && has_cfg && has_above);
        kani::cover!(req == ApprovalRequirementCore::RequiredUnconditional);
        kani::cover!(req == ApprovalRequirementCore::RequiredThreshold);
        kani::cover!(req == ApprovalRequirementCore::MissingThresholdValue);
    }

    #[kani::proof]
    fn b_approval_requires_distinct_authenticated_operator() {
        let has_op: bool = kani::any();
        let op_val: u32 = kani::any();
        let op_uid = has_op.then_some(op_val);
        let peer_uid: u32 = kani::any();
        let caller_uid: u32 = kani::any();
        let controller_uid: u32 = kani::any();
        let two_uid: bool = kani::any();
        let cred_custody: bool = kani::any();

        let allowed =
            authorize_approval_decision_core(op_uid, peer_uid, caller_uid, two_uid, cred_custody);
        if allowed {
            assert!(two_uid);
            assert!(cred_custody);
            assert_eq!(op_uid, Some(peer_uid));
            assert_ne!(peer_uid, 0);
            assert_ne!(peer_uid, caller_uid);
        }
        let agent_ok = agent_mutation_allowed_on_approval_authority_core(
            true,
            controller_uid,
            op_uid,
            peer_uid,
        );
        if peer_uid == controller_uid || op_uid == Some(peer_uid) {
            assert!(!agent_ok);
        } else {
            assert!(agent_ok);
        }
        kani::cover!(allowed);
        kani::cover!(!allowed && peer_uid == caller_uid);
        kani::cover!(agent_ok);
        kani::cover!(!agent_ok);
    }

    #[kani::proof]
    fn b_approval_clock_monotonic_and_expiry_inclusive() {
        let wall_now: i64 = kani::any();
        let durable_hw: i64 = kani::any();
        let anchor_unix: i64 = kani::any();
        let e1: u64 = kani::any();
        let e2: u64 = kani::any();
        kani::assume(durable_hw >= 0 && anchor_unix >= 0 && e2 >= e1);

        let t1 = effective_now_core(wall_now, durable_hw, anchor_unix, e1);
        let t2 = effective_now_core(wall_now, durable_hw, anchor_unix, e2);
        assert!(t1 >= wall_now && t1 >= durable_hw && t1 >= anchor_unix && t2 >= t1);

        let expires_at: i64 = kani::any();
        kani::assume(expires_at > 0);
        assert!(is_approval_expired_core(expires_at, expires_at));
        assert!(!is_approval_expired_core(expires_at - 1, expires_at));

        assert_eq!(
            resume_stored_approval_state_core(StoredApprovalStateCore::Pending),
            StoredApprovalStateCore::Invalidated
        );
        assert_eq!(
            resume_stored_approval_state_core(StoredApprovalStateCore::Expired),
            StoredApprovalStateCore::Expired
        );
        kani::cover!(is_approval_expired_core(t1, expires_at));
        kani::cover!(!is_approval_expired_core(t1, expires_at));
    }

    #[kani::proof]
    fn p_reserved_key_and_pessimistic_risk_ceiling_safety() {
        let works: u64 = kani::any();
        let disjoint_tombs: u64 = kani::any();
        let disjoint_pending: u64 = kani::any();
        let max_keys: u64 = kani::any();
        kani::assume(works <= 100_000 && disjoint_tombs <= 100_000 && disjoint_pending <= 64);
        kani::assume(max_keys >= 1 && max_keys <= 100_000);

        let occ = occupied_keys_core(works, disjoint_tombs, disjoint_pending);
        let ordinary_new_ok = can_acquire_key_slot_core(false, occ, max_keys);
        if works + disjoint_tombs + disjoint_pending >= max_keys {
            assert!(!ordinary_new_ok);
        }
        let convert_existing_ok = can_acquire_key_slot_core(true, occ, max_keys);
        assert!(convert_existing_ok);

        let unresolved: u32 = kani::any();
        let admitted: u32 = kani::any();
        let max_unres: u32 = kani::any();
        kani::assume(
            unresolved <= 100_000 && admitted <= 1024 && max_unres >= 1 && max_unres <= 100_000,
        );
        let risk_ok = can_admit_risk_slot_core(unresolved, admitted, max_unres);
        assert_eq!(risk_ok, unresolved + admitted < max_unres);
        if risk_ok {
            assert!(risk_slots_used_core(unresolved, admitted + 1) <= max_unres);
        }

        let key_counted_rev: bool = kani::any();
        let review_dec = evaluate_review_eligibility_core(ReviewEligibilityInputCore {
            storage_fault: kani::any(),
            draining: kani::any(),
            clock_discontinuity: kani::any(),
            lifecycle_running: kani::any(),
            binding_and_cred_ready: kani::any(),
            live_cred_drift: kani::any(),
            work_tombstoned: kani::any(),
            concurrent_reconcile: kani::any(),
            allowance_ok: kani::any(),
            key_already_counted: key_counted_rev,
            occupied_keys: occ,
            max_work_keys: max_keys,
            unresolved_attempts: unresolved,
            admitted_unsettled_attempts: admitted,
            max_unresolved_attempts: max_unres,
            free_disk_bytes: kani::any(),
            min_free_disk_bytes: kani::any(),
            approval_buffer_ok: kani::any(),
        });
        if review_dec == EligibilityDecisionCore::Eligible {
            assert!(key_counted_rev || ordinary_new_ok);
            assert!(risk_ok);
        }

        let key_counted_disp: bool = kani::any();
        let work_seal = match kani::any::<u8>() % 3 {
            0 => WorkSealStateCore::Unsealed,
            1 => WorkSealStateCore::Tombstoned,
            _ => WorkSealStateCore::Closed,
        };
        let dispatch_dec = evaluate_dispatch_admission_core(DispatchAdmissionInputCore {
            storage_fault: kani::any(),
            draining: kani::any(),
            clock_discontinuity: kani::any(),
            lifecycle_running: kani::any(),
            binding_and_cred_ready: kani::any(),
            work_seal,
            concurrent_reconcile: kani::any(),
            allowance_ok: kani::any(),
            key_already_counted: key_counted_disp,
            occupied_keys: occ,
            max_work_keys: max_keys,
            unresolved_attempts: unresolved,
            admitted_unsettled_attempts: admitted,
            max_unresolved_attempts: max_unres,
            free_disk_bytes: kani::any(),
            min_free_disk_bytes: kani::any(),
            traffic_clear: kani::any(),
            sender_capacity_ok: kani::any(),
        });
        if dispatch_dec == EligibilityDecisionCore::Eligible {
            assert!(matches!(work_seal, WorkSealStateCore::Unsealed));
            assert!(key_counted_disp || ordinary_new_ok);
            assert!(risk_ok);
        }

        kani::cover!(review_dec == EligibilityDecisionCore::Eligible && !key_counted_rev);
        kani::cover!(
            dispatch_dec == EligibilityDecisionCore::Eligible
                && key_counted_disp
                && occ >= max_keys
        );
        kani::cover!(!ordinary_new_ok && disjoint_pending > 0);
        kani::cover!(!risk_ok && admitted > 0 && unresolved < max_unres);
    }

    #[kani::proof]
    fn p_witness_startup_recovery_requires_verified_seals_and_exact_one_step() {
        let seal_ok: bool = kani::any();
        let same_uuid: bool = kani::any();
        let cp_eq: bool = kani::any();
        let db_c: u64 = kani::any();
        let w_c: u64 = kani::any();
        let db_a: u64 = kani::any();
        let w_a: u64 = kani::any();
        let prev_ok: bool = kani::any();

        let dec = evaluate_witness_startup_recovery_core(
            seal_ok, same_uuid, cp_eq, db_c, w_c, db_a, w_a, prev_ok,
        );
        if !seal_ok || !same_uuid {
            assert_eq!(dec, WitnessRecoveryDecisionCore::RejectMismatch);
        }
        if dec == WitnessRecoveryDecisionCore::AdvanceOneStep {
            assert!(seal_ok && same_uuid && !cp_eq && prev_ok);
            assert_eq!(w_c.checked_add(1), Some(db_c));
            assert!(db_a == w_a || w_a.checked_add(1) == Some(db_a));
        }

        let pw_in = PreWireAuthInputCore {
            storage_fault: kani::any(),
            draining: kani::any(),
            clock_discontinuity: kani::any(),
            lifecycle_running: kani::any(),
            origin_matches: kani::any(),
            binding_epoch_matches: kani::any(),
            credential_matches: kani::any(),
            restriction_clear: kani::any(),
            breaker_permits: kani::any(),
        };
        let pre_wire = evaluate_pre_wire_authorization_core(pw_in);
        if pw_in.storage_fault {
            assert_eq!(pre_wire, EligibilityDecisionCore::StorageFault);
        }
        if pre_wire == EligibilityDecisionCore::Eligible {
            assert!(!pw_in.storage_fault);
            assert!(!pw_in.draining);
            assert!(!pw_in.clock_discontinuity);
            assert!(pw_in.lifecycle_running);
            assert!(pw_in.origin_matches);
            assert!(pw_in.binding_epoch_matches);
            assert!(pw_in.credential_matches);
            assert!(pw_in.restriction_clear);
            assert!(pw_in.breaker_permits);
        }

        kani::cover!(dec == WitnessRecoveryDecisionCore::Matched);
        kani::cover!(dec == WitnessRecoveryDecisionCore::AdvanceOneStep);
        kani::cover!(dec == WitnessRecoveryDecisionCore::RejectMismatch && !seal_ok);
        kani::cover!(pre_wire == EligibilityDecisionCore::Eligible);
        kani::cover!(
            pw_in.storage_fault
                && !pw_in.lifecycle_running
                && pre_wire == EligibilityDecisionCore::StorageFault
        );
    }
}
