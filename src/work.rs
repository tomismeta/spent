#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptStateKind {
    Admitted,
    AbortedLocal,
    OutcomeUnknown,
    HttpSuccessValidated,
    HttpRefusalValidated,
    ExecutionConfirmed,
    NotExecuted,
    Disputed,
}

impl AttemptStateKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::AbortedLocal => "aborted_local",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::HttpSuccessValidated => "http_success_validated",
            Self::HttpRefusalValidated => "http_refusal_validated",
            Self::ExecutionConfirmed => "execution_confirmed",
            Self::NotExecuted => "not_executed",
            Self::Disputed => "disputed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "admitted" => Ok(Self::Admitted),
            "aborted_local" => Ok(Self::AbortedLocal),
            "outcome_unknown" => Ok(Self::OutcomeUnknown),
            "http_success_validated" => Ok(Self::HttpSuccessValidated),
            "http_refusal_validated" => Ok(Self::HttpRefusalValidated),
            "execution_confirmed" => Ok(Self::ExecutionConfirmed),
            "not_executed" => Ok(Self::NotExecuted),
            "disputed" => Ok(Self::Disputed),
            other => Err(format!("unknown attempt state: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionSource {
    OperatorAttestation,
    RouteLookup,
}

impl ExecutionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorAttestation => "operator_attestation",
            Self::RouteLookup => "route_lookup",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "operator_attestation" => Ok(Self::OperatorAttestation),
            "route_lookup" => Ok(Self::RouteLookup),
            other => Err(format!("unknown execution source: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptState {
    Admitted,
    AbortedLocal,
    OutcomeUnknown,
    HttpSuccessValidated {
        receipt_fp: Option<u64>,
    },
    HttpRefusalValidated,
    ExecutionConfirmed {
        execution_id: Option<u64>,
        receipt_fp: Option<u64>,
        source: ExecutionSource,
    },
    NotExecuted {
        nonexec_id: u64,
    },
    Disputed,
}

impl AttemptState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::AbortedLocal => "aborted_local",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::HttpSuccessValidated { .. } => "http_success_validated",
            Self::HttpRefusalValidated => "http_refusal_validated",
            Self::ExecutionConfirmed { .. } => "execution_confirmed",
            Self::NotExecuted { .. } => "not_executed",
            Self::Disputed => "disputed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    LocalAbort,
    Uncertain,
    LookupInconclusive,
    HttpSuccessValidated {
        receipt_fp: Option<u64>,
    },
    HttpRefusalValidated,
    ExecutionConfirmed {
        execution_id: Option<u64>,
        receipt_fp: Option<u64>,
        source: ExecutionSource,
    },
    NotExecuted {
        nonexec_id: u64,
    },
}

const fn opt_compatible(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        _ => true,
    }
}

const fn merge_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), _) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

const fn merge_source(a: ExecutionSource, b: ExecutionSource) -> ExecutionSource {
    match (a, b) {
        (ExecutionSource::RouteLookup, _) | (_, ExecutionSource::RouteLookup) => {
            ExecutionSource::RouteLookup
        }
        (ExecutionSource::OperatorAttestation, ExecutionSource::OperatorAttestation) => {
            ExecutionSource::OperatorAttestation
        }
    }
}

pub const fn apply_evidence(
    state: AttemptState,
    evidence: Evidence,
    route_allows_lookup: bool,
) -> AttemptState {
    match evidence {
        Evidence::LookupInconclusive => return state,
        Evidence::ExecutionConfirmed {
            source: ExecutionSource::RouteLookup,
            ..
        } if !route_allows_lookup => return state,
        _ => {}
    }

    match state {
        AttemptState::Disputed => AttemptState::Disputed,
        AttemptState::Admitted => match evidence {
            Evidence::LocalAbort => AttemptState::AbortedLocal,
            Evidence::Uncertain => AttemptState::OutcomeUnknown,
            Evidence::LookupInconclusive => AttemptState::Admitted,
            Evidence::HttpSuccessValidated { receipt_fp } => {
                AttemptState::HttpSuccessValidated { receipt_fp }
            }
            Evidence::HttpRefusalValidated => AttemptState::HttpRefusalValidated,
            Evidence::ExecutionConfirmed {
                execution_id,
                receipt_fp,
                source,
            } => AttemptState::ExecutionConfirmed {
                execution_id,
                receipt_fp,
                source,
            },
            Evidence::NotExecuted { nonexec_id } => AttemptState::NotExecuted { nonexec_id },
        },
        AttemptState::AbortedLocal => match evidence {
            Evidence::LocalAbort | Evidence::LookupInconclusive => AttemptState::AbortedLocal,
            Evidence::Uncertain
            | Evidence::HttpSuccessValidated { .. }
            | Evidence::HttpRefusalValidated
            | Evidence::ExecutionConfirmed { .. }
            | Evidence::NotExecuted { .. } => AttemptState::Disputed,
        },
        AttemptState::OutcomeUnknown => match evidence {
            Evidence::Uncertain | Evidence::LookupInconclusive => AttemptState::OutcomeUnknown,
            Evidence::LocalAbort => AttemptState::Disputed,
            Evidence::HttpSuccessValidated { receipt_fp } => {
                AttemptState::HttpSuccessValidated { receipt_fp }
            }
            Evidence::HttpRefusalValidated => AttemptState::HttpRefusalValidated,
            Evidence::ExecutionConfirmed {
                execution_id,
                receipt_fp,
                source,
            } => AttemptState::ExecutionConfirmed {
                execution_id,
                receipt_fp,
                source,
            },
            Evidence::NotExecuted { nonexec_id } => AttemptState::NotExecuted { nonexec_id },
        },
        AttemptState::HttpSuccessValidated { receipt_fp: cur_fp } => match evidence {
            Evidence::Uncertain | Evidence::LookupInconclusive => {
                AttemptState::HttpSuccessValidated { receipt_fp: cur_fp }
            }
            Evidence::LocalAbort
            | Evidence::HttpRefusalValidated
            | Evidence::NotExecuted { .. } => AttemptState::Disputed,
            Evidence::HttpSuccessValidated { receipt_fp: new_fp } => {
                if opt_compatible(cur_fp, new_fp) {
                    AttemptState::HttpSuccessValidated {
                        receipt_fp: merge_opt(cur_fp, new_fp),
                    }
                } else {
                    AttemptState::Disputed
                }
            }
            Evidence::ExecutionConfirmed {
                execution_id,
                receipt_fp: ev_fp,
                source,
            } => {
                if opt_compatible(cur_fp, ev_fp) {
                    AttemptState::ExecutionConfirmed {
                        execution_id,
                        receipt_fp: merge_opt(cur_fp, ev_fp),
                        source,
                    }
                } else {
                    AttemptState::Disputed
                }
            }
        },
        AttemptState::HttpRefusalValidated => match evidence {
            Evidence::Uncertain | Evidence::LookupInconclusive | Evidence::HttpRefusalValidated => {
                AttemptState::HttpRefusalValidated
            }
            Evidence::LocalAbort
            | Evidence::HttpSuccessValidated { .. }
            | Evidence::ExecutionConfirmed { .. }
            | Evidence::NotExecuted { .. } => AttemptState::Disputed,
        },
        AttemptState::ExecutionConfirmed {
            execution_id: cur_id,
            receipt_fp: cur_fp,
            source: cur_src,
        } => match evidence {
            Evidence::Uncertain | Evidence::LookupInconclusive => {
                AttemptState::ExecutionConfirmed {
                    execution_id: cur_id,
                    receipt_fp: cur_fp,
                    source: cur_src,
                }
            }
            Evidence::LocalAbort
            | Evidence::HttpRefusalValidated
            | Evidence::NotExecuted { .. } => AttemptState::Disputed,
            Evidence::HttpSuccessValidated { receipt_fp: new_fp } => {
                if opt_compatible(cur_fp, new_fp) {
                    AttemptState::ExecutionConfirmed {
                        execution_id: cur_id,
                        receipt_fp: merge_opt(cur_fp, new_fp),
                        source: cur_src,
                    }
                } else {
                    AttemptState::Disputed
                }
            }
            Evidence::ExecutionConfirmed {
                execution_id: new_id,
                receipt_fp: new_fp,
                source: new_src,
            } => {
                if opt_compatible(cur_id, new_id) && opt_compatible(cur_fp, new_fp) {
                    AttemptState::ExecutionConfirmed {
                        execution_id: merge_opt(cur_id, new_id),
                        receipt_fp: merge_opt(cur_fp, new_fp),
                        source: merge_source(cur_src, new_src),
                    }
                } else {
                    AttemptState::Disputed
                }
            }
        },
        AttemptState::NotExecuted { nonexec_id: cur_id } => match evidence {
            Evidence::Uncertain | Evidence::LookupInconclusive => {
                AttemptState::NotExecuted { nonexec_id: cur_id }
            }
            Evidence::LocalAbort
            | Evidence::HttpSuccessValidated { .. }
            | Evidence::HttpRefusalValidated
            | Evidence::ExecutionConfirmed { .. } => AttemptState::Disputed,
            Evidence::NotExecuted { nonexec_id: new_id } => {
                if cur_id == new_id {
                    AttemptState::NotExecuted { nonexec_id: cur_id }
                } else {
                    AttemptState::Disputed
                }
            }
        },
    }
}

pub const fn apply_orphan_scan(state: AttemptState) -> AttemptState {
    match state {
        AttemptState::Admitted => AttemptState::OutcomeUnknown,
        other => other,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkDisposition {
    Disputed,
    InFlight,
    OutcomeUnknown,
    ExecutionConfirmed,
    HttpSuccessValidated,
    HttpRefusalValidated,
    NotExecutedClosed,
    BlockedCapacity,
    ReplacementRequired,
    LocalAbortLimit,
    Unseen,
    Eligible,
}

impl WorkDisposition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disputed => "disputed",
            Self::InFlight => "in_flight",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::ExecutionConfirmed => "execution_confirmed",
            Self::HttpSuccessValidated => "http_success_validated",
            Self::HttpRefusalValidated => "http_refusal_validated",
            Self::NotExecutedClosed => "not_executed_closed",
            Self::BlockedCapacity => "blocked_capacity",
            Self::ReplacementRequired => "replacement_required",
            Self::LocalAbortLimit => "local_abort_limit",
            Self::Unseen => "unseen",
            Self::Eligible => "eligible",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "disputed" => Some(Self::Disputed),
            "in_flight" => Some(Self::InFlight),
            "outcome_unknown" => Some(Self::OutcomeUnknown),
            "execution_confirmed" => Some(Self::ExecutionConfirmed),
            "http_success_validated" => Some(Self::HttpSuccessValidated),
            "http_refusal_validated" => Some(Self::HttpRefusalValidated),
            "not_executed_closed" => Some(Self::NotExecutedClosed),
            "blocked_capacity" => Some(Self::BlockedCapacity),
            "replacement_required" => Some(Self::ReplacementRequired),
            "local_abort_limit" => Some(Self::LocalAbortLimit),
            "unseen" => Some(Self::Unseen),
            "eligible" => Some(Self::Eligible),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionBasis {
    Settled,
    Unresolved,
    Admitted,
    AfterLocalAbort,
    AfterNotExecuted,
}

impl ActionBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Settled => "settled",
            Self::Unresolved => "unresolved",
            Self::Admitted => "admitted",
            Self::AfterLocalAbort => "after_local_abort",
            Self::AfterNotExecuted => "after_not_executed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "settled" => Ok(Self::Settled),
            "unresolved" => Ok(Self::Unresolved),
            "admitted" => Ok(Self::Admitted),
            "after_local_abort" => Ok(Self::AfterLocalAbort),
            "after_not_executed" => Ok(Self::AfterNotExecuted),
            other => Err(format!("unknown action_basis: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthActionBucket {
    UnresolvedWorks,
    ReplacementRequired,
    BlockedWorks,
    InFlight,
    RetryableWorks,
}

impl HealthActionBucket {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnresolvedWorks => "unresolved_works",
            Self::ReplacementRequired => "replacement_required",
            Self::BlockedWorks => "blocked_works",
            Self::InFlight => "in_flight",
            Self::RetryableWorks => "retryable_works",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkSummary {
    pub exists: bool,
    pub is_closed: bool,
    pub is_tombstoned: bool,
    pub total_attempts: u32,
    pub revisions_used: u32,
    pub max_attempts_per_work: u32,
    pub max_revisions_per_work: u32,
    pub current_rev_attempts: u32,
    pub current_rev_local_aborts: u32,
    pub max_local_aborts_per_revision: u32,
    pub any_disputed: bool,
    pub any_in_flight: bool,
    pub any_unknown: bool,
    pub any_execution_confirmed: bool,
    pub any_http_success_validated: bool,
    pub any_http_refusal_validated: bool,
    pub current_rev_not_executed: bool,
}

pub const fn empty_work_summary(
    exists: bool,
    is_closed: bool,
    revisions_used: u32,
    max_attempts_per_work: u32,
    max_revisions_per_work: u32,
    max_local_aborts_per_revision: u32,
) -> WorkSummary {
    WorkSummary {
        exists,
        is_closed,
        is_tombstoned: false,
        total_attempts: 0,
        revisions_used,
        max_attempts_per_work,
        max_revisions_per_work,
        current_rev_attempts: 0,
        current_rev_local_aborts: 0,
        max_local_aborts_per_revision,
        any_disputed: false,
        any_in_flight: false,
        any_unknown: false,
        any_execution_confirmed: false,
        any_http_success_validated: false,
        any_http_refusal_validated: false,
        current_rev_not_executed: false,
    }
}

pub const fn fold_attempt_into_summary(
    mut summary: WorkSummary,
    current_revision: u32,
    attempt_revision: u32,
    state: AttemptStateKind,
) -> WorkSummary {
    summary.total_attempts = summary.total_attempts.saturating_add(1);
    if attempt_revision == current_revision {
        summary.current_rev_attempts = summary.current_rev_attempts.saturating_add(1);
    }
    match state {
        AttemptStateKind::Disputed => summary.any_disputed = true,
        AttemptStateKind::Admitted => summary.any_in_flight = true,
        AttemptStateKind::OutcomeUnknown => summary.any_unknown = true,
        AttemptStateKind::ExecutionConfirmed => summary.any_execution_confirmed = true,
        AttemptStateKind::HttpSuccessValidated => summary.any_http_success_validated = true,
        AttemptStateKind::HttpRefusalValidated => summary.any_http_refusal_validated = true,
        AttemptStateKind::NotExecuted => {
            if attempt_revision == current_revision {
                summary.current_rev_not_executed = true;
            }
        }
        AttemptStateKind::AbortedLocal => {
            if attempt_revision == current_revision {
                summary.current_rev_local_aborts =
                    summary.current_rev_local_aborts.saturating_add(1);
            }
        }
    }
    summary
}

pub const fn evaluate_work_disposition(s: WorkSummary) -> WorkDisposition {
    if s.any_disputed {
        return WorkDisposition::Disputed;
    }
    if s.any_in_flight {
        return WorkDisposition::InFlight;
    }
    if s.any_unknown {
        return WorkDisposition::OutcomeUnknown;
    }
    if s.any_execution_confirmed {
        return WorkDisposition::ExecutionConfirmed;
    }
    if s.any_http_success_validated {
        return WorkDisposition::HttpSuccessValidated;
    }
    if s.any_http_refusal_validated {
        return WorkDisposition::HttpRefusalValidated;
    }
    if s.is_closed {
        return WorkDisposition::NotExecutedClosed;
    }
    if s.total_attempts >= s.max_attempts_per_work {
        return WorkDisposition::BlockedCapacity;
    }
    if s.current_rev_not_executed {
        if s.revisions_used >= s.max_revisions_per_work {
            return WorkDisposition::BlockedCapacity;
        }
        return WorkDisposition::ReplacementRequired;
    }
    if !s.exists {
        if s.max_revisions_per_work == 0 {
            return WorkDisposition::BlockedCapacity;
        }
        return WorkDisposition::Unseen;
    }
    if s.current_rev_local_aborts >= s.max_local_aborts_per_revision {
        return WorkDisposition::LocalAbortLimit;
    }
    WorkDisposition::Eligible
}

pub const fn derive_action_basis(s: WorkSummary) -> ActionBasis {
    if s.any_disputed {
        return ActionBasis::Unresolved;
    }
    if s.any_in_flight {
        return ActionBasis::Admitted;
    }
    if s.any_unknown {
        return ActionBasis::Unresolved;
    }
    if s.any_execution_confirmed
        || s.any_http_success_validated
        || s.any_http_refusal_validated
        || s.is_closed
        || s.is_tombstoned
    {
        return ActionBasis::Settled;
    }
    if s.current_rev_not_executed {
        return ActionBasis::AfterNotExecuted;
    }
    ActionBasis::AfterLocalAbort
}

pub const fn evaluate_action_bucket_from_disposition(
    disp: WorkDisposition,
    is_tombstoned: bool,
) -> Option<HealthActionBucket> {
    match disp {
        WorkDisposition::Disputed | WorkDisposition::OutcomeUnknown => {
            Some(HealthActionBucket::UnresolvedWorks)
        }
        WorkDisposition::InFlight => Some(HealthActionBucket::InFlight),
        _ if is_tombstoned => None,
        WorkDisposition::ReplacementRequired => Some(HealthActionBucket::ReplacementRequired),
        WorkDisposition::BlockedCapacity | WorkDisposition::LocalAbortLimit => {
            Some(HealthActionBucket::BlockedWorks)
        }
        WorkDisposition::Eligible => Some(HealthActionBucket::RetryableWorks),
        WorkDisposition::ExecutionConfirmed
        | WorkDisposition::HttpSuccessValidated
        | WorkDisposition::HttpRefusalValidated
        | WorkDisposition::NotExecutedClosed
        | WorkDisposition::Unseen => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub const fn evaluate_action_bucket_from_basis(
    basis: ActionBasis,
    revisions_used: u32,
    attempt_count: u32,
    local_abort_count: u32,
    failed_evidence_overlay: bool,
    max_attempts_per_work: u32,
    max_revisions_per_work: u32,
    max_local_aborts_per_revision: u32,
) -> Option<HealthActionBucket> {
    match basis {
        ActionBasis::Settled => None,
        ActionBasis::Unresolved => Some(HealthActionBucket::UnresolvedWorks),
        ActionBasis::Admitted => {
            if failed_evidence_overlay {
                Some(HealthActionBucket::UnresolvedWorks)
            } else {
                Some(HealthActionBucket::InFlight)
            }
        }
        ActionBasis::AfterNotExecuted => {
            if attempt_count >= max_attempts_per_work || revisions_used >= max_revisions_per_work {
                Some(HealthActionBucket::BlockedWorks)
            } else {
                Some(HealthActionBucket::ReplacementRequired)
            }
        }
        ActionBasis::AfterLocalAbort => {
            if attempt_count >= max_attempts_per_work
                || local_abort_count >= max_local_aborts_per_revision
            {
                Some(HealthActionBucket::BlockedWorks)
            } else {
                Some(HealthActionBucket::RetryableWorks)
            }
        }
    }
}

pub const fn evaluate_closeout_eligibility(
    s: WorkSummary,
    has_tombstone: bool,
    has_pending_approval: bool,
    has_live_sender: bool,
    has_competing_reconcile: bool,
    has_fault_or_failed_evidence: bool,
) -> bool {
    if !s.exists
        || s.is_closed
        || has_tombstone
        || has_pending_approval
        || has_live_sender
        || has_competing_reconcile
        || has_fault_or_failed_evidence
    {
        return false;
    }
    if s.any_disputed
        || s.any_in_flight
        || s.any_unknown
        || s.any_execution_confirmed
        || s.any_http_success_validated
        || s.any_http_refusal_validated
    {
        return false;
    }
    s.current_rev_not_executed
        || (s.current_rev_attempts > 0 && s.current_rev_local_aborts == s.current_rev_attempts)
}

pub const fn permits_ordinary_admission(disposition: WorkDisposition) -> bool {
    matches!(
        disposition,
        WorkDisposition::Unseen | WorkDisposition::Eligible
    )
}

pub const fn permits_replacement_admission(
    disposition: WorkDisposition,
    operator_confirmed: bool,
) -> bool {
    operator_confirmed && matches!(disposition, WorkDisposition::ReplacementRequired)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhaseADecisionCore {
    Unauthorized,
    WorkBindingConflict,
    ReplaySettled,
    ReplayRefused,
    ReturnExistingDisposition,
    ProceedToPolicy,
}

pub const fn evaluate_phase_a_precedence(
    work_exists: bool,
    caller_matches: bool,
    route_and_params_match: bool,
    disposition: WorkDisposition,
    new_policy_allows: bool,
) -> PhaseADecisionCore {
    let _ = new_policy_allows;
    if !work_exists {
        return PhaseADecisionCore::ProceedToPolicy;
    }
    if !caller_matches {
        return PhaseADecisionCore::Unauthorized;
    }
    if !route_and_params_match {
        return PhaseADecisionCore::WorkBindingConflict;
    }
    match disposition {
        WorkDisposition::ExecutionConfirmed | WorkDisposition::HttpSuccessValidated => {
            PhaseADecisionCore::ReplaySettled
        }
        WorkDisposition::HttpRefusalValidated => PhaseADecisionCore::ReplayRefused,
        WorkDisposition::InFlight
        | WorkDisposition::OutcomeUnknown
        | WorkDisposition::Disputed
        | WorkDisposition::NotExecutedClosed
        | WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit => PhaseADecisionCore::ReturnExistingDisposition,
        WorkDisposition::Unseen | WorkDisposition::Eligible => PhaseADecisionCore::ProceedToPolicy,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalLifecycleCore {
    Pending,
    Expired,
    Invalidated,
    Denied,
    Withdrawn,
    Consumed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalActionCore {
    Approve,
    Deny,
    Withdraw,
    MaterializeExpiry,
    InvalidateDrift,
    ResumeClockReset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalTransitionInputCore {
    pub state: ApprovalLifecycleCore,
    pub work_exists: bool,
    pub approval_ref_matches: bool,
    pub caller_matches: bool,
    pub expired: bool,
    pub operator_distinct: bool,
    pub policy_and_digest_match: bool,
    pub credential_matches: bool,
    pub allowance_ok: bool,
    pub risk_headroom_ok: bool,
    pub lifecycle_running: bool,
    pub clock_discontinuity: bool,
    pub action: ApprovalActionCore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalTransitionResultCore {
    pub next_state: ApprovalLifecycleCore,
    pub permitted_consumption: bool,
    pub mutated: bool,
    pub permanent_seal: bool,
    pub retains_frozen_payload: bool,
    pub idempotent_ok: bool,
}

const fn retains_payload(state: ApprovalLifecycleCore) -> bool {
    matches!(state, ApprovalLifecycleCore::Pending)
}

const fn is_permanent_tombstone(state: ApprovalLifecycleCore) -> bool {
    matches!(
        state,
        ApprovalLifecycleCore::Denied | ApprovalLifecycleCore::Withdrawn
    )
}

pub const fn apply_approval_transition_core(
    input: ApprovalTransitionInputCore,
) -> ApprovalTransitionResultCore {
    match input.action {
        ApprovalActionCore::ResumeClockReset | ApprovalActionCore::InvalidateDrift => {
            match input.state {
                ApprovalLifecycleCore::Pending => ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Invalidated,
                    permitted_consumption: false,
                    mutated: true,
                    permanent_seal: false,
                    retains_frozen_payload: false,
                    idempotent_ok: false,
                },
                other => ApprovalTransitionResultCore {
                    next_state: other,
                    permitted_consumption: false,
                    mutated: false,
                    permanent_seal: is_permanent_tombstone(other),
                    retains_frozen_payload: retains_payload(other),
                    idempotent_ok: false,
                },
            }
        }
        ApprovalActionCore::MaterializeExpiry => match input.state {
            ApprovalLifecycleCore::Pending if input.expired => ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Expired,
                permitted_consumption: false,
                mutated: true,
                permanent_seal: false,
                retains_frozen_payload: false,
                idempotent_ok: false,
            },
            other => ApprovalTransitionResultCore {
                next_state: other,
                permitted_consumption: false,
                mutated: false,
                permanent_seal: is_permanent_tombstone(other),
                retains_frozen_payload: retains_payload(other),
                idempotent_ok: false,
            },
        },
        ApprovalActionCore::Withdraw => {
            if matches!(input.state, ApprovalLifecycleCore::Withdrawn)
                && input.approval_ref_matches
                && input.caller_matches
                && !input.work_exists
            {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Withdrawn,
                    permitted_consumption: false,
                    mutated: false,
                    permanent_seal: true,
                    retains_frozen_payload: false,
                    idempotent_ok: true,
                };
            }
            if !matches!(input.state, ApprovalLifecycleCore::Pending)
                || !input.approval_ref_matches
                || !input.caller_matches
                || input.work_exists
                || input.expired
                || input.clock_discontinuity
            {
                return ApprovalTransitionResultCore {
                    next_state: input.state,
                    permitted_consumption: false,
                    mutated: false,
                    permanent_seal: is_permanent_tombstone(input.state),
                    retains_frozen_payload: retains_payload(input.state),
                    idempotent_ok: false,
                };
            }
            ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Withdrawn,
                permitted_consumption: false,
                mutated: true,
                permanent_seal: true,
                retains_frozen_payload: false,
                idempotent_ok: false,
            }
        }
        ApprovalActionCore::Deny => {
            if !matches!(input.state, ApprovalLifecycleCore::Pending)
                || !input.approval_ref_matches
                || input.expired
                || !input.operator_distinct
                || input.clock_discontinuity
            {
                return ApprovalTransitionResultCore {
                    next_state: input.state,
                    permitted_consumption: false,
                    mutated: false,
                    permanent_seal: is_permanent_tombstone(input.state),
                    retains_frozen_payload: retains_payload(input.state),
                    idempotent_ok: false,
                };
            }
            ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Denied,
                permitted_consumption: false,
                mutated: true,
                permanent_seal: true,
                retains_frozen_payload: false,
                idempotent_ok: false,
            }
        }
        ApprovalActionCore::Approve => {
            if !matches!(input.state, ApprovalLifecycleCore::Pending) {
                return ApprovalTransitionResultCore {
                    next_state: input.state,
                    permitted_consumption: false,
                    mutated: false,
                    permanent_seal: is_permanent_tombstone(input.state),
                    retains_frozen_payload: retains_payload(input.state),
                    idempotent_ok: false,
                };
            }
            if !input.approval_ref_matches
                || input.expired
                || !input.operator_distinct
                || input.clock_discontinuity
                || !input.lifecycle_running
            {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Pending,
                    permitted_consumption: false,
                    mutated: false,
                    permanent_seal: false,
                    retains_frozen_payload: true,
                    idempotent_ok: false,
                };
            }
            if !input.policy_and_digest_match || !input.credential_matches {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Invalidated,
                    permitted_consumption: false,
                    mutated: true,
                    permanent_seal: false,
                    retains_frozen_payload: false,
                    idempotent_ok: false,
                };
            }
            if !input.allowance_ok || !input.risk_headroom_ok {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Pending,
                    permitted_consumption: false,
                    mutated: false,
                    permanent_seal: false,
                    retains_frozen_payload: true,
                    idempotent_ok: false,
                };
            }
            ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Consumed,
                permitted_consumption: true,
                mutated: true,
                permanent_seal: false,
                retains_frozen_payload: false,
                idempotent_ok: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_summary() -> WorkSummary {
        WorkSummary {
            exists: true,
            is_closed: false,
            is_tombstoned: false,
            total_attempts: 1,
            revisions_used: 1,
            max_attempts_per_work: 5,
            max_revisions_per_work: 3,
            current_rev_attempts: 1,
            current_rev_local_aborts: 0,
            max_local_aborts_per_revision: 3,
            any_disputed: false,
            any_in_flight: false,
            any_unknown: false,
            any_execution_confirmed: false,
            any_http_success_validated: false,
            any_http_refusal_validated: false,
            current_rev_not_executed: false,
        }
    }

    #[test]
    fn contradiction_pairs_are_symmetric_and_disputed_is_absorbing() {
        let pairs = [
            (Evidence::LocalAbort, Evidence::Uncertain),
            (
                Evidence::LocalAbort,
                Evidence::HttpSuccessValidated {
                    receipt_fp: Some(7),
                },
            ),
            (Evidence::LocalAbort, Evidence::HttpRefusalValidated),
            (
                Evidence::LocalAbort,
                Evidence::ExecutionConfirmed {
                    execution_id: Some(11),
                    receipt_fp: Some(7),
                    source: ExecutionSource::OperatorAttestation,
                },
            ),
            (
                Evidence::LocalAbort,
                Evidence::NotExecuted { nonexec_id: 19 },
            ),
            (
                Evidence::HttpSuccessValidated {
                    receipt_fp: Some(7),
                },
                Evidence::HttpRefusalValidated,
            ),
            (
                Evidence::HttpSuccessValidated {
                    receipt_fp: Some(7),
                },
                Evidence::NotExecuted { nonexec_id: 19 },
            ),
            (
                Evidence::HttpRefusalValidated,
                Evidence::ExecutionConfirmed {
                    execution_id: Some(11),
                    receipt_fp: Some(7),
                    source: ExecutionSource::RouteLookup,
                },
            ),
            (
                Evidence::HttpRefusalValidated,
                Evidence::NotExecuted { nonexec_id: 19 },
            ),
            (
                Evidence::ExecutionConfirmed {
                    execution_id: Some(11),
                    receipt_fp: Some(7),
                    source: ExecutionSource::OperatorAttestation,
                },
                Evidence::NotExecuted { nonexec_id: 19 },
            ),
            (
                Evidence::HttpSuccessValidated {
                    receipt_fp: Some(7),
                },
                Evidence::HttpSuccessValidated {
                    receipt_fp: Some(8),
                },
            ),
            (
                Evidence::ExecutionConfirmed {
                    execution_id: Some(11),
                    receipt_fp: Some(7),
                    source: ExecutionSource::RouteLookup,
                },
                Evidence::ExecutionConfirmed {
                    execution_id: Some(12),
                    receipt_fp: Some(7),
                    source: ExecutionSource::RouteLookup,
                },
            ),
            (
                Evidence::NotExecuted { nonexec_id: 19 },
                Evidence::NotExecuted { nonexec_id: 20 },
            ),
            (
                Evidence::HttpSuccessValidated {
                    receipt_fp: Some(7),
                },
                Evidence::ExecutionConfirmed {
                    execution_id: Some(11),
                    receipt_fp: Some(8),
                    source: ExecutionSource::RouteLookup,
                },
            ),
        ];

        let e_a = Evidence::HttpSuccessValidated { receipt_fp: None };
        let e_b = Evidence::HttpSuccessValidated {
            receipt_fp: Some(7),
        };
        let e_c = Evidence::ExecutionConfirmed {
            execution_id: Some(11),
            receipt_fp: None,
            source: ExecutionSource::RouteLookup,
        };
        let expected_abc = AttemptState::ExecutionConfirmed {
            execution_id: Some(11),
            receipt_fp: Some(7),
            source: ExecutionSource::RouteLookup,
        };
        for [x, y, z] in [
            [e_a, e_b, e_c],
            [e_a, e_c, e_b],
            [e_b, e_a, e_c],
            [e_b, e_c, e_a],
            [e_c, e_a, e_b],
            [e_c, e_b, e_a],
        ] {
            let s = apply_evidence(
                apply_evidence(apply_evidence(AttemptState::Admitted, x, true), y, true),
                z,
                true,
            );
            assert_eq!(s, expected_abc);
        }

        for (a, b) in pairs {
            let involves_lookup = matches!(
                a,
                Evidence::ExecutionConfirmed {
                    source: ExecutionSource::RouteLookup,
                    ..
                }
            ) || matches!(
                b,
                Evidence::ExecutionConfirmed {
                    source: ExecutionSource::RouteLookup,
                    ..
                }
            );
            let allows: &[bool] = if involves_lookup {
                &[true]
            } else {
                &[false, true]
            };
            for &allow in allows {
                let ab = apply_evidence(apply_evidence(AttemptState::Admitted, a, allow), b, allow);
                let ba = apply_evidence(apply_evidence(AttemptState::Admitted, b, allow), a, allow);
                assert_eq!(ab, AttemptState::Disputed);
                assert_eq!(ba, AttemptState::Disputed);
                for next in [
                    Evidence::LocalAbort,
                    Evidence::Uncertain,
                    Evidence::HttpSuccessValidated {
                        receipt_fp: Some(7),
                    },
                    Evidence::HttpRefusalValidated,
                    Evidence::ExecutionConfirmed {
                        execution_id: Some(11),
                        receipt_fp: Some(7),
                        source: ExecutionSource::OperatorAttestation,
                    },
                    Evidence::NotExecuted { nonexec_id: 19 },
                ] {
                    assert_eq!(
                        apply_evidence(AttemptState::Disputed, next, allow),
                        AttemptState::Disputed
                    );
                }
            }
        }
    }

    #[test]
    fn hold_only_route_cannot_auto_strengthen_http_success_validated() {
        let s = AttemptState::HttpSuccessValidated {
            receipt_fp: Some(42),
        };
        let lookup_ev = Evidence::ExecutionConfirmed {
            execution_id: Some(99),
            receipt_fp: Some(42),
            source: ExecutionSource::RouteLookup,
        };
        assert_eq!(apply_evidence(s, lookup_ev, false), s);
        assert_eq!(
            apply_evidence(s, lookup_ev, true),
            AttemptState::ExecutionConfirmed {
                execution_id: Some(99),
                receipt_fp: Some(42),
                source: ExecutionSource::RouteLookup,
            }
        );
        let op_ev = Evidence::ExecutionConfirmed {
            execution_id: Some(99),
            receipt_fp: Some(42),
            source: ExecutionSource::OperatorAttestation,
        };
        assert_eq!(
            apply_evidence(s, op_ev, false),
            AttemptState::ExecutionConfirmed {
                execution_id: Some(99),
                receipt_fp: Some(42),
                source: ExecutionSource::OperatorAttestation,
            }
        );

        let unattested = apply_evidence(
            AttemptState::OutcomeUnknown,
            Evidence::ExecutionConfirmed {
                execution_id: None,
                receipt_fp: None,
                source: ExecutionSource::OperatorAttestation,
            },
            true,
        );
        assert_eq!(
            unattested,
            AttemptState::ExecutionConfirmed {
                execution_id: None,
                receipt_fp: None,
                source: ExecutionSource::OperatorAttestation,
            }
        );
        assert_eq!(
            apply_evidence(unattested, lookup_ev, true),
            AttemptState::ExecutionConfirmed {
                execution_id: Some(99),
                receipt_fp: Some(42),
                source: ExecutionSource::RouteLookup,
            }
        );
    }

    #[test]
    fn orphan_scan_only_marks_admitted_and_preserves_settled_and_refusal() {
        assert_eq!(
            apply_orphan_scan(AttemptState::Admitted),
            AttemptState::OutcomeUnknown
        );
        assert_eq!(
            apply_orphan_scan(AttemptState::AbortedLocal),
            AttemptState::AbortedLocal
        );
        assert_eq!(
            apply_orphan_scan(AttemptState::HttpRefusalValidated),
            AttemptState::HttpRefusalValidated
        );
        assert_eq!(
            apply_orphan_scan(AttemptState::HttpSuccessValidated { receipt_fp: None }),
            AttemptState::HttpSuccessValidated { receipt_fp: None }
        );
    }

    #[test]
    fn blocked_capacity_closeout_and_local_abort_limit_rules() {
        let mut s = base_summary();
        s.total_attempts = 5;
        s.current_rev_not_executed = true;
        s.current_rev_local_aborts = 3;
        assert_eq!(
            evaluate_work_disposition(s),
            WorkDisposition::BlockedCapacity
        );
        assert!(!permits_replacement_admission(
            evaluate_work_disposition(s),
            true
        ));
        assert!(evaluate_closeout_eligibility(
            s, false, false, false, false, false
        ));

        let mut aborted_limit = base_summary();
        aborted_limit.total_attempts = 3;
        aborted_limit.current_rev_attempts = 3;
        aborted_limit.current_rev_local_aborts = 3;
        assert_eq!(
            evaluate_work_disposition(aborted_limit),
            WorkDisposition::LocalAbortLimit
        );
        assert!(evaluate_closeout_eligibility(
            aborted_limit,
            false,
            false,
            false,
            false,
            false
        ));
        assert!(!evaluate_closeout_eligibility(
            aborted_limit,
            false,
            true,
            false,
            false,
            false
        ));

        let mut closed = aborted_limit;
        closed.is_closed = true;
        assert_eq!(
            evaluate_work_disposition(closed),
            WorkDisposition::NotExecutedClosed
        );
        assert_eq!(derive_action_basis(closed), ActionBasis::Settled);

        let mut disputed_closed = closed;
        disputed_closed.any_disputed = true;
        assert_eq!(
            evaluate_work_disposition(disputed_closed),
            WorkDisposition::Disputed
        );
        assert_eq!(
            derive_action_basis(disputed_closed),
            ActionBasis::Unresolved
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_opt_u64() -> Option<u64> {
        if kani::any() { Some(kani::any()) } else { None }
    }

    fn any_source() -> ExecutionSource {
        if kani::any() {
            ExecutionSource::OperatorAttestation
        } else {
            ExecutionSource::RouteLookup
        }
    }

    fn any_state() -> AttemptState {
        match kani::any::<u8>() % 8 {
            0 => AttemptState::Admitted,
            1 => AttemptState::AbortedLocal,
            2 => AttemptState::OutcomeUnknown,
            3 => AttemptState::HttpSuccessValidated {
                receipt_fp: any_opt_u64(),
            },
            4 => AttemptState::HttpRefusalValidated,
            5 => AttemptState::ExecutionConfirmed {
                execution_id: any_opt_u64(),
                receipt_fp: any_opt_u64(),
                source: any_source(),
            },
            6 => AttemptState::NotExecuted {
                nonexec_id: kani::any(),
            },
            _ => AttemptState::Disputed,
        }
    }

    fn any_evidence() -> Evidence {
        match kani::any::<u8>() % 7 {
            0 => Evidence::LocalAbort,
            1 => Evidence::Uncertain,
            2 => Evidence::LookupInconclusive,
            3 => Evidence::HttpSuccessValidated {
                receipt_fp: any_opt_u64(),
            },
            4 => Evidence::HttpRefusalValidated,
            5 => Evidence::ExecutionConfirmed {
                execution_id: any_opt_u64(),
                receipt_fp: any_opt_u64(),
                source: any_source(),
            },
            _ => Evidence::NotExecuted {
                nonexec_id: kani::any(),
            },
        }
    }

    fn any_state_kind() -> AttemptStateKind {
        match kani::any::<u8>() % 8 {
            0 => AttemptStateKind::Admitted,
            1 => AttemptStateKind::AbortedLocal,
            2 => AttemptStateKind::OutcomeUnknown,
            3 => AttemptStateKind::HttpSuccessValidated,
            4 => AttemptStateKind::HttpRefusalValidated,
            5 => AttemptStateKind::ExecutionConfirmed,
            6 => AttemptStateKind::NotExecuted,
            _ => AttemptStateKind::Disputed,
        }
    }

    #[kani::proof]
    fn w_disputed_absorbing_and_inconclusive_non_erasing() {
        let state = any_state();
        let ev = any_evidence();
        let allow: bool = kani::any();
        let next = apply_evidence(state, ev, allow);

        if state == AttemptState::Disputed {
            assert_eq!(next, AttemptState::Disputed);
        }
        assert_eq!(
            apply_evidence(state, Evidence::LookupInconclusive, allow),
            state
        );
        if matches!(
            ev,
            Evidence::ExecutionConfirmed {
                source: ExecutionSource::RouteLookup,
                ..
            }
        ) && !allow
        {
            assert_eq!(next, state);
        }
        if ev == Evidence::Uncertain {
            match state {
                AttemptState::HttpSuccessValidated { .. }
                | AttemptState::HttpRefusalValidated
                | AttemptState::ExecutionConfirmed { .. }
                | AttemptState::NotExecuted { .. }
                | AttemptState::Disputed => assert_eq!(next, state),
                AttemptState::AbortedLocal => assert_eq!(next, AttemptState::Disputed),
                AttemptState::Admitted | AttemptState::OutcomeUnknown => {
                    assert_eq!(next, AttemptState::OutcomeUnknown)
                }
            }
        }
        if state == AttemptState::AbortedLocal
            && !matches!(ev, Evidence::LocalAbort | Evidence::LookupInconclusive)
            && !(matches!(
                ev,
                Evidence::ExecutionConfirmed {
                    source: ExecutionSource::RouteLookup,
                    ..
                }
            ) && !allow)
        {
            assert_eq!(next, AttemptState::Disputed);
        }
        if state == AttemptState::HttpRefusalValidated {
            match ev {
                Evidence::Uncertain
                | Evidence::LookupInconclusive
                | Evidence::HttpRefusalValidated => {
                    assert_eq!(next, AttemptState::HttpRefusalValidated);
                }
                Evidence::ExecutionConfirmed {
                    source: ExecutionSource::RouteLookup,
                    ..
                } if !allow => {
                    assert_eq!(next, AttemptState::HttpRefusalValidated);
                }
                _ => {
                    assert_eq!(next, AttemptState::Disputed);
                }
            }
        }

        kani::cover!(state == AttemptState::Disputed && next == AttemptState::Disputed);
        kani::cover!(
            matches!(state, AttemptState::HttpSuccessValidated { .. })
                && matches!(next, AttemptState::ExecutionConfirmed { .. })
        );
        kani::cover!(state == AttemptState::HttpRefusalValidated && next == AttemptState::Disputed);
        kani::cover!(
            state == AttemptState::AbortedLocal
                && ev == Evidence::LookupInconclusive
                && next == AttemptState::AbortedLocal
        );
    }

    #[kani::proof]
    fn w_disposition_precedence_and_admission_safety() {
        let s = WorkSummary {
            exists: kani::any(),
            is_closed: kani::any(),
            is_tombstoned: kani::any(),
            total_attempts: kani::any(),
            revisions_used: kani::any(),
            max_attempts_per_work: kani::any(),
            max_revisions_per_work: kani::any(),
            current_rev_attempts: kani::any(),
            current_rev_local_aborts: kani::any(),
            max_local_aborts_per_revision: kani::any(),
            any_disputed: kani::any(),
            any_in_flight: kani::any(),
            any_unknown: kani::any(),
            any_execution_confirmed: kani::any(),
            any_http_success_validated: kani::any(),
            any_http_refusal_validated: kani::any(),
            current_rev_not_executed: kani::any(),
        };
        let confirmed: bool = kani::any();
        let disp = evaluate_work_disposition(s);

        if s.any_disputed
            || s.any_in_flight
            || s.any_unknown
            || s.any_execution_confirmed
            || s.any_http_success_validated
            || s.any_http_refusal_validated
            || s.is_closed
        {
            assert!(!permits_ordinary_admission(disp));
            assert!(!permits_replacement_admission(disp, confirmed));
        }

        if s.any_disputed {
            assert_eq!(disp, WorkDisposition::Disputed);
        }

        if permits_replacement_admission(disp, confirmed) {
            assert!(confirmed);
            assert!(!s.is_closed);
            assert!(!s.any_http_refusal_validated);
            assert!(s.current_rev_not_executed);
            assert!(s.total_attempts < s.max_attempts_per_work);
            assert!(s.revisions_used < s.max_revisions_per_work);
        }

        kani::cover!(disp == WorkDisposition::Disputed && s.is_closed);
        kani::cover!(disp == WorkDisposition::NotExecutedClosed);
        kani::cover!(disp == WorkDisposition::HttpRefusalValidated);
        kani::cover!(disp == WorkDisposition::BlockedCapacity && s.current_rev_not_executed);
        kani::cover!(disp == WorkDisposition::ReplacementRequired);
        kani::cover!(disp == WorkDisposition::LocalAbortLimit);
        kani::cover!(disp == WorkDisposition::Eligible);
        kani::cover!(disp == WorkDisposition::Unseen);
    }

    #[kani::proof]
    fn w_action_basis_refines_disposition_bucket_and_health() {
        let s = WorkSummary {
            exists: true,
            is_closed: kani::any(),
            is_tombstoned: kani::any(),
            total_attempts: kani::any(),
            revisions_used: kani::any(),
            max_attempts_per_work: kani::any(),
            max_revisions_per_work: kani::any(),
            current_rev_attempts: kani::any(),
            current_rev_local_aborts: kani::any(),
            max_local_aborts_per_revision: kani::any(),
            any_disputed: kani::any(),
            any_in_flight: kani::any(),
            any_unknown: kani::any(),
            any_execution_confirmed: kani::any(),
            any_http_success_validated: kani::any(),
            any_http_refusal_validated: kani::any(),
            current_rev_not_executed: kani::any(),
        };
        let overlay: bool = kani::any();
        let effective_summary = if overlay && s.any_in_flight && !s.any_disputed {
            WorkSummary {
                any_in_flight: false,
                any_unknown: true,
                ..s
            }
        } else {
            s
        };
        let basis = derive_action_basis(s);
        let bucket_from_basis = evaluate_action_bucket_from_basis(
            basis,
            s.revisions_used,
            s.total_attempts,
            s.current_rev_local_aborts,
            overlay,
            s.max_attempts_per_work,
            s.max_revisions_per_work,
            s.max_local_aborts_per_revision,
        );
        let bucket_from_disp = evaluate_action_bucket_from_disposition(
            evaluate_work_disposition(effective_summary),
            s.is_tombstoned,
        );
        assert_eq!(bucket_from_basis, bucket_from_disp);
        if s.is_tombstoned && s.any_disputed {
            assert_eq!(basis, ActionBasis::Unresolved);
            assert_eq!(bucket_from_basis, Some(HealthActionBucket::UnresolvedWorks));
        }

        kani::cover!(basis == ActionBasis::Settled && s.is_tombstoned && !s.is_closed);
        kani::cover!(basis == ActionBasis::Unresolved && s.is_tombstoned && s.any_disputed);
        kani::cover!(
            basis == ActionBasis::Admitted
                && overlay
                && bucket_from_basis == Some(HealthActionBucket::UnresolvedWorks)
        );
        kani::cover!(
            basis == ActionBasis::AfterNotExecuted
                && bucket_from_basis == Some(HealthActionBucket::BlockedWorks)
        );
        kani::cover!(
            basis == ActionBasis::AfterNotExecuted
                && bucket_from_basis == Some(HealthActionBucket::ReplacementRequired)
        );
        kani::cover!(
            basis == ActionBasis::AfterLocalAbort
                && bucket_from_basis == Some(HealthActionBucket::RetryableWorks)
        );
    }

    #[kani::proof]
    fn w_closeout_vs_replacement_and_dispute_safety() {
        let s = WorkSummary {
            exists: kani::any(),
            is_closed: kani::any(),
            is_tombstoned: false,
            total_attempts: kani::any(),
            revisions_used: kani::any(),
            max_attempts_per_work: kani::any(),
            max_revisions_per_work: kani::any(),
            current_rev_attempts: kani::any(),
            current_rev_local_aborts: kani::any(),
            max_local_aborts_per_revision: kani::any(),
            any_disputed: kani::any(),
            any_in_flight: kani::any(),
            any_unknown: kani::any(),
            any_execution_confirmed: kani::any(),
            any_http_success_validated: kani::any(),
            any_http_refusal_validated: kani::any(),
            current_rev_not_executed: kani::any(),
        };
        let has_tombstone: bool = kani::any();
        let has_pending: bool = kani::any();
        let has_sender: bool = kani::any();
        let has_reconcile: bool = kani::any();
        let has_fault: bool = kani::any();
        let can_close = evaluate_closeout_eligibility(
            s,
            has_tombstone,
            has_pending,
            has_sender,
            has_reconcile,
            has_fault,
        );
        if can_close {
            assert!(s.exists);
            assert!(!s.is_closed);
            assert!(!has_tombstone);
            assert!(!has_pending);
            assert!(!has_sender);
            assert!(!has_reconcile);
            assert!(!has_fault);
            assert!(!s.any_disputed);
            assert!(!s.any_in_flight);
            assert!(!s.any_unknown);
            assert!(!s.any_execution_confirmed);
            assert!(!s.any_http_success_validated);
            assert!(!s.any_http_refusal_validated);
            assert!(
                s.current_rev_not_executed
                    || (s.current_rev_attempts > 0
                        && s.current_rev_local_aborts == s.current_rev_attempts)
            );
            let after_close = WorkSummary {
                is_closed: true,
                ..s
            };
            let closed_disp = evaluate_work_disposition(after_close);
            assert_eq!(closed_disp, WorkDisposition::NotExecutedClosed);
            assert!(!permits_ordinary_admission(closed_disp));
            assert!(!permits_replacement_admission(closed_disp, true));

            let after_contradiction = WorkSummary {
                any_disputed: true,
                ..after_close
            };
            assert_eq!(
                evaluate_work_disposition(after_contradiction),
                WorkDisposition::Disputed
            );
            assert!(after_contradiction.is_closed);
            assert!(!permits_ordinary_admission(evaluate_work_disposition(
                after_contradiction
            )));
            assert!(!permits_replacement_admission(
                evaluate_work_disposition(after_contradiction),
                true
            ));
        }

        kani::cover!(can_close && s.current_rev_not_executed);
        kani::cover!(can_close && !s.current_rev_not_executed);
        kani::cover!(!can_close && s.any_unknown);
        kani::cover!(!can_close && has_pending);
    }

    #[kani::proof]
    fn w_contradiction_symmetry() {
        let a = any_evidence();
        let b = any_evidence();
        let c = any_evidence();
        let allow: bool = kani::any();
        let ab = apply_evidence(apply_evidence(AttemptState::Admitted, a, allow), b, allow);
        let ba = apply_evidence(apply_evidence(AttemptState::Admitted, b, allow), a, allow);
        assert_eq!(ab == AttemptState::Disputed, ba == AttemptState::Disputed);
        assert_eq!(ab, ba);

        let abc = apply_evidence(ab, c, allow);
        let acb = apply_evidence(
            apply_evidence(apply_evidence(AttemptState::Admitted, a, allow), c, allow),
            b,
            allow,
        );
        let bac = apply_evidence(ba, c, allow);
        let cab = apply_evidence(
            apply_evidence(apply_evidence(AttemptState::Admitted, c, allow), a, allow),
            b,
            allow,
        );
        assert_eq!(abc, acb);
        assert_eq!(abc, bac);
        assert_eq!(abc, cab);

        let pos_lookup = Evidence::ExecutionConfirmed {
            execution_id: Some(kani::any()),
            receipt_fp: any_opt_u64(),
            source: ExecutionSource::RouteLookup,
        };
        if allow {
            assert_eq!(
                apply_evidence(
                    apply_evidence(AttemptState::Admitted, Evidence::HttpRefusalValidated, true),
                    pos_lookup,
                    true
                ),
                AttemptState::Disputed
            );
            assert_eq!(
                apply_evidence(
                    apply_evidence(AttemptState::Admitted, pos_lookup, true),
                    Evidence::HttpRefusalValidated,
                    true
                ),
                AttemptState::Disputed
            );
        }

        kani::cover!(abc == AttemptState::Disputed);
        kani::cover!(matches!(abc, AttemptState::ExecutionConfirmed { .. }));
        kani::cover!(abc == AttemptState::HttpRefusalValidated);
    }

    #[kani::proof]
    fn w_orphan_scan_preserves_settled() {
        let state = any_state();
        let next = apply_orphan_scan(state);
        if state == AttemptState::Admitted {
            assert_eq!(next, AttemptState::OutcomeUnknown);
        } else {
            assert_eq!(next, state);
        }
        kani::cover!(state == AttemptState::Admitted && next == AttemptState::OutcomeUnknown);
        kani::cover!(state == AttemptState::AbortedLocal && next == AttemptState::AbortedLocal);
        kani::cover!(
            state == AttemptState::HttpRefusalValidated
                && next == AttemptState::HttpRefusalValidated
        );
    }

    #[kani::proof]
    fn w_lookup_evidence_is_positive_only_and_detects_contradictions() {
        let state = any_state();
        let allow: bool = kani::any();
        let lookup_ev = Evidence::ExecutionConfirmed {
            execution_id: Some(kani::any()),
            receipt_fp: any_opt_u64(),
            source: ExecutionSource::RouteLookup,
        };
        let next = apply_evidence(state, lookup_ev, allow);
        let inc = apply_evidence(state, Evidence::LookupInconclusive, allow);
        assert_eq!(inc, state);

        if !allow {
            assert_eq!(next, state);
        } else {
            assert!(!matches!(
                next,
                AttemptState::AbortedLocal | AttemptState::Admitted
            ));
            if !matches!(state, AttemptState::NotExecuted { .. }) {
                assert!(!matches!(next, AttemptState::NotExecuted { .. }));
            }
            match state {
                AttemptState::OutcomeUnknown | AttemptState::Admitted => {
                    assert!(matches!(next, AttemptState::ExecutionConfirmed { .. }));
                }
                AttemptState::NotExecuted { .. }
                | AttemptState::AbortedLocal
                | AttemptState::HttpRefusalValidated => {
                    assert_eq!(next, AttemptState::Disputed);
                }
                AttemptState::Disputed => {
                    assert_eq!(next, AttemptState::Disputed);
                }
                AttemptState::HttpSuccessValidated { .. }
                | AttemptState::ExecutionConfirmed { .. } => {
                    assert!(matches!(
                        next,
                        AttemptState::ExecutionConfirmed { .. } | AttemptState::Disputed
                    ));
                }
            }
        }

        kani::cover!(
            !allow && state == AttemptState::AbortedLocal && next == AttemptState::AbortedLocal
        );
        kani::cover!(
            allow
                && state == AttemptState::OutcomeUnknown
                && matches!(next, AttemptState::ExecutionConfirmed { .. })
        );
        kani::cover!(
            allow && state == AttemptState::HttpRefusalValidated && next == AttemptState::Disputed
        );
        kani::cover!(
            allow && state == AttemptState::AbortedLocal && next == AttemptState::Disputed
        );
    }

    #[kani::proof]
    fn w_work_summary_preserves_blocking_evidence() {
        let current_revision: u32 = kani::any();
        let revisions_used: u32 = kani::any();
        let max_attempts: u32 = kani::any();
        let max_revisions: u32 = kani::any();
        let max_aborts: u32 = kani::any();
        let is_closed: bool = kani::any();
        let confirmed: bool = kani::any();

        let s0 = empty_work_summary(
            true,
            is_closed,
            revisions_used,
            max_attempts,
            max_revisions,
            max_aborts,
        );
        let r1: u32 = kani::any();
        let k1 = any_state_kind();
        let r2: u32 = kani::any();
        let k2 = any_state_kind();
        let r3: u32 = kani::any();
        let k3 = any_state_kind();

        let s1 = fold_attempt_into_summary(s0, current_revision, r1, k1);
        let s2 = fold_attempt_into_summary(s1, current_revision, r2, k2);
        let s3 = fold_attempt_into_summary(s2, current_revision, r3, k3);

        assert_eq!(s3.total_attempts, 3);
        let saw_blocking = |k: AttemptStateKind| {
            matches!(
                k,
                AttemptStateKind::Disputed
                    | AttemptStateKind::Admitted
                    | AttemptStateKind::OutcomeUnknown
                    | AttemptStateKind::ExecutionConfirmed
                    | AttemptStateKind::HttpSuccessValidated
                    | AttemptStateKind::HttpRefusalValidated
            )
        };
        let any_blocking = saw_blocking(k1) || saw_blocking(k2) || saw_blocking(k3) || is_closed;
        let disp = evaluate_work_disposition(s3);
        if any_blocking {
            assert!(!permits_ordinary_admission(disp));
            assert!(!permits_replacement_admission(disp, confirmed));
        }

        let saw_disputed = matches!(k1, AttemptStateKind::Disputed)
            || matches!(k2, AttemptStateKind::Disputed)
            || matches!(k3, AttemptStateKind::Disputed);
        if saw_disputed {
            assert_eq!(disp, WorkDisposition::Disputed);
        }

        kani::cover!(any_blocking && disp == WorkDisposition::OutcomeUnknown);
        kani::cover!(any_blocking && disp == WorkDisposition::HttpRefusalValidated);
        kani::cover!(any_blocking && disp == WorkDisposition::NotExecutedClosed);
        kani::cover!(!any_blocking && disp == WorkDisposition::ReplacementRequired);
        kani::cover!(!any_blocking && disp == WorkDisposition::Eligible);
    }

    #[kani::proof]
    fn w_existing_disposition_precedes_new_policy() {
        let work_exists: bool = kani::any();
        let caller_matches: bool = kani::any();
        let route_and_params_match: bool = kani::any();
        let new_policy_allows: bool = kani::any();
        let d_sel: u8 = kani::any();
        kani::assume(d_sel < 12);
        let disp = match d_sel {
            0 => WorkDisposition::Disputed,
            1 => WorkDisposition::InFlight,
            2 => WorkDisposition::OutcomeUnknown,
            3 => WorkDisposition::ExecutionConfirmed,
            4 => WorkDisposition::HttpSuccessValidated,
            5 => WorkDisposition::HttpRefusalValidated,
            6 => WorkDisposition::NotExecutedClosed,
            7 => WorkDisposition::BlockedCapacity,
            8 => WorkDisposition::ReplacementRequired,
            9 => WorkDisposition::LocalAbortLimit,
            10 => WorkDisposition::Unseen,
            _ => WorkDisposition::Eligible,
        };
        let dec = evaluate_phase_a_precedence(
            work_exists,
            caller_matches,
            route_and_params_match,
            disp,
            new_policy_allows,
        );
        let dec_alt = evaluate_phase_a_precedence(
            work_exists,
            caller_matches,
            route_and_params_match,
            disp,
            !new_policy_allows,
        );
        assert_eq!(dec, dec_alt);

        if work_exists && caller_matches && route_and_params_match {
            if disp == WorkDisposition::HttpRefusalValidated {
                assert_eq!(dec, PhaseADecisionCore::ReplayRefused);
            }
            if disp == WorkDisposition::NotExecutedClosed {
                assert_eq!(dec, PhaseADecisionCore::ReturnExistingDisposition);
            }
        }
        kani::cover!(dec == PhaseADecisionCore::ReplaySettled && !new_policy_allows);
        kani::cover!(dec == PhaseADecisionCore::ReplayRefused && !new_policy_allows);
        kani::cover!(dec == PhaseADecisionCore::ReturnExistingDisposition && !new_policy_allows);
        kani::cover!(dec == PhaseADecisionCore::ProceedToPolicy && work_exists);
    }

    #[kani::proof]
    fn w_approval_withdraw_deny_expiry_rotation_and_payload_strip() {
        let s_sel: u8 = kani::any();
        kani::assume(s_sel < 6);
        let state = match s_sel {
            0 => ApprovalLifecycleCore::Pending,
            1 => ApprovalLifecycleCore::Expired,
            2 => ApprovalLifecycleCore::Invalidated,
            3 => ApprovalLifecycleCore::Denied,
            4 => ApprovalLifecycleCore::Withdrawn,
            _ => ApprovalLifecycleCore::Consumed,
        };
        let a_sel: u8 = kani::any();
        kani::assume(a_sel < 6);
        let action = match a_sel {
            0 => ApprovalActionCore::Approve,
            1 => ApprovalActionCore::Deny,
            2 => ApprovalActionCore::Withdraw,
            3 => ApprovalActionCore::MaterializeExpiry,
            4 => ApprovalActionCore::InvalidateDrift,
            _ => ApprovalActionCore::ResumeClockReset,
        };
        let input = ApprovalTransitionInputCore {
            state,
            work_exists: kani::any(),
            approval_ref_matches: kani::any(),
            caller_matches: kani::any(),
            expired: kani::any(),
            operator_distinct: kani::any(),
            policy_and_digest_match: kani::any(),
            credential_matches: kani::any(),
            allowance_ok: kani::any(),
            risk_headroom_ok: kani::any(),
            lifecycle_running: kani::any(),
            clock_discontinuity: kani::any(),
            action,
        };
        let res = apply_approval_transition_core(input);

        assert_eq!(
            res.retains_frozen_payload,
            matches!(res.next_state, ApprovalLifecycleCore::Pending)
        );

        if res.permitted_consumption {
            assert_eq!(state, ApprovalLifecycleCore::Pending);
            assert_eq!(action, ApprovalActionCore::Approve);
            assert_eq!(res.next_state, ApprovalLifecycleCore::Consumed);
            assert!(input.approval_ref_matches);
            assert!(!input.expired);
            assert!(input.operator_distinct);
            assert!(input.policy_and_digest_match);
            assert!(input.credential_matches);
            assert!(input.allowance_ok);
            assert!(input.risk_headroom_ok);
            assert!(input.lifecycle_running);
            assert!(!input.clock_discontinuity);

            let follow_approve = apply_approval_transition_core(ApprovalTransitionInputCore {
                state: res.next_state,
                action: ApprovalActionCore::Approve,
                ..input
            });
            assert!(!follow_approve.permitted_consumption);
            let follow_withdraw = apply_approval_transition_core(ApprovalTransitionInputCore {
                state: res.next_state,
                action: ApprovalActionCore::Withdraw,
                ..input
            });
            assert!(!follow_withdraw.mutated);
            assert!(!follow_withdraw.permanent_seal);
        }

        if matches!(
            state,
            ApprovalLifecycleCore::Denied
                | ApprovalLifecycleCore::Withdrawn
                | ApprovalLifecycleCore::Expired
                | ApprovalLifecycleCore::Invalidated
                | ApprovalLifecycleCore::Consumed
        ) {
            assert!(!res.permitted_consumption);
            assert!(!res.mutated);
            assert_eq!(res.next_state, state);
        }

        if action == ApprovalActionCore::Withdraw && res.mutated {
            assert_eq!(res.next_state, ApprovalLifecycleCore::Withdrawn);
            assert!(!input.work_exists);
            assert!(input.approval_ref_matches);
            assert!(input.caller_matches);
            assert!(res.permanent_seal);
            let post_withdraw_approve =
                apply_approval_transition_core(ApprovalTransitionInputCore {
                    state: res.next_state,
                    action: ApprovalActionCore::Approve,
                    ..input
                });
            assert!(!post_withdraw_approve.permitted_consumption);
            assert_eq!(
                post_withdraw_approve.next_state,
                ApprovalLifecycleCore::Withdrawn
            );
        }

        if action == ApprovalActionCore::Deny && res.mutated {
            assert_eq!(res.next_state, ApprovalLifecycleCore::Denied);
            assert!(res.permanent_seal);
            let post_deny_approve = apply_approval_transition_core(ApprovalTransitionInputCore {
                state: res.next_state,
                action: ApprovalActionCore::Approve,
                ..input
            });
            assert!(!post_deny_approve.permitted_consumption);
            assert_eq!(post_deny_approve.next_state, ApprovalLifecycleCore::Denied);
        }

        if action == ApprovalActionCore::Approve
            && state == ApprovalLifecycleCore::Pending
            && input.approval_ref_matches
            && !input.expired
            && input.operator_distinct
            && !input.clock_discontinuity
            && input.lifecycle_running
            && !input.credential_matches
        {
            assert_eq!(res.next_state, ApprovalLifecycleCore::Invalidated);
            assert!(!res.permitted_consumption);
            assert!(!res.retains_frozen_payload);
        }

        kani::cover!(res.permitted_consumption);
        kani::cover!(action == ApprovalActionCore::Withdraw && res.mutated);
        kani::cover!(action == ApprovalActionCore::Withdraw && res.idempotent_ok);
        kani::cover!(action == ApprovalActionCore::Deny && res.mutated && input.work_exists);
        kani::cover!(
            action == ApprovalActionCore::Approve
                && !input.credential_matches
                && res.next_state == ApprovalLifecycleCore::Invalidated
        );
        kani::cover!(action == ApprovalActionCore::MaterializeExpiry && res.mutated);
    }
}
