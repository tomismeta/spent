#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptStateKind {
    Admitted,
    AbortedLocal,
    Unknown,
    DispatchedUnverified,
    Accepted,
    NotExecuted,
    Disputed,
}

impl AttemptStateKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "admitted" => Ok(Self::Admitted),
            "aborted_local" => Ok(Self::AbortedLocal),
            "unknown" => Ok(Self::Unknown),
            "dispatched_unverified" => Ok(Self::DispatchedUnverified),
            "accepted" => Ok(Self::Accepted),
            "not_executed" => Ok(Self::NotExecuted),
            "disputed" => Ok(Self::Disputed),
            other => Err(format!("unknown attempt state: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptState {
    Admitted,
    AbortedLocal,
    Unknown,
    DispatchedUnverified {
        receipt_fp: Option<u64>,
    },
    Accepted {
        acceptance_id: Option<u64>,
        receipt_fp: Option<u64>,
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
            Self::Unknown => "unknown",
            Self::DispatchedUnverified { .. } => "dispatched_unverified",
            Self::Accepted { .. } => "accepted",
            Self::NotExecuted { .. } => "not_executed",
            Self::Disputed => "disputed",
        }
    }

    pub const fn is_terminal_positive(self) -> bool {
        matches!(
            self,
            Self::Accepted { .. } | Self::DispatchedUnverified { .. }
        )
    }

    pub const fn is_blocking_uncertain(self) -> bool {
        matches!(self, Self::Admitted | Self::Unknown | Self::Disputed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptanceSource {
    OperatorAttestation,
    RouteLookup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    LocalAbort,
    Uncertain,
    ValidResponse {
        receipt_fp: Option<u64>,
    },
    Accepted {
        acceptance_id: Option<u64>,
        receipt_fp: Option<u64>,
        source: AcceptanceSource,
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

pub const fn apply_evidence(
    state: AttemptState,
    evidence: Evidence,
    route_allows_lookup: bool,
) -> AttemptState {
    let normalized = match evidence {
        Evidence::Accepted {
            source: AcceptanceSource::RouteLookup,
            ..
        } if !route_allows_lookup => Evidence::Uncertain,
        other => other,
    };

    match state {
        AttemptState::Disputed => AttemptState::Disputed,
        AttemptState::Admitted => match normalized {
            Evidence::LocalAbort => AttemptState::AbortedLocal,
            Evidence::Uncertain => AttemptState::Unknown,
            Evidence::ValidResponse { receipt_fp } => {
                AttemptState::DispatchedUnverified { receipt_fp }
            }
            Evidence::Accepted {
                acceptance_id,
                receipt_fp,
                ..
            } => AttemptState::Accepted {
                acceptance_id,
                receipt_fp,
            },
            Evidence::NotExecuted { nonexec_id } => AttemptState::NotExecuted { nonexec_id },
        },
        AttemptState::AbortedLocal => match normalized {
            Evidence::LocalAbort => AttemptState::AbortedLocal,
            Evidence::Uncertain
            | Evidence::ValidResponse { .. }
            | Evidence::Accepted { .. }
            | Evidence::NotExecuted { .. } => AttemptState::Disputed,
        },
        AttemptState::Unknown => match normalized {
            Evidence::Uncertain => AttemptState::Unknown,
            Evidence::LocalAbort => AttemptState::Disputed,
            Evidence::ValidResponse { receipt_fp } => {
                AttemptState::DispatchedUnverified { receipt_fp }
            }
            Evidence::Accepted {
                acceptance_id,
                receipt_fp,
                ..
            } => AttemptState::Accepted {
                acceptance_id,
                receipt_fp,
            },
            Evidence::NotExecuted { nonexec_id } => AttemptState::NotExecuted { nonexec_id },
        },
        AttemptState::DispatchedUnverified { receipt_fp: cur_fp } => match normalized {
            Evidence::Uncertain => AttemptState::DispatchedUnverified { receipt_fp: cur_fp },
            Evidence::LocalAbort | Evidence::NotExecuted { .. } => AttemptState::Disputed,
            Evidence::ValidResponse { receipt_fp: new_fp } => {
                if opt_eq(cur_fp, new_fp) {
                    AttemptState::DispatchedUnverified { receipt_fp: cur_fp }
                } else {
                    AttemptState::Disputed
                }
            }
            Evidence::Accepted {
                acceptance_id,
                receipt_fp: ev_fp,
                ..
            } => {
                if opt_compatible(cur_fp, ev_fp) {
                    AttemptState::Accepted {
                        acceptance_id,
                        receipt_fp: merge_opt(cur_fp, ev_fp),
                    }
                } else {
                    AttemptState::Disputed
                }
            }
        },
        AttemptState::Accepted {
            acceptance_id: cur_id,
            receipt_fp: cur_fp,
        } => match normalized {
            Evidence::Uncertain => AttemptState::Accepted {
                acceptance_id: cur_id,
                receipt_fp: cur_fp,
            },
            Evidence::LocalAbort | Evidence::NotExecuted { .. } => AttemptState::Disputed,
            Evidence::ValidResponse { receipt_fp: new_fp } => {
                if opt_compatible(cur_fp, new_fp) {
                    AttemptState::Accepted {
                        acceptance_id: cur_id,
                        receipt_fp: merge_opt(cur_fp, new_fp),
                    }
                } else {
                    AttemptState::Disputed
                }
            }
            Evidence::Accepted {
                acceptance_id: new_id,
                receipt_fp: new_fp,
                ..
            } => {
                if opt_compatible(cur_id, new_id) && opt_compatible(cur_fp, new_fp) {
                    AttemptState::Accepted {
                        acceptance_id: merge_opt(cur_id, new_id),
                        receipt_fp: merge_opt(cur_fp, new_fp),
                    }
                } else {
                    AttemptState::Disputed
                }
            }
        },
        AttemptState::NotExecuted { nonexec_id: cur_id } => match normalized {
            Evidence::Uncertain => AttemptState::NotExecuted { nonexec_id: cur_id },
            Evidence::LocalAbort | Evidence::ValidResponse { .. } | Evidence::Accepted { .. } => {
                AttemptState::Disputed
            }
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

const fn opt_eq(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

pub const fn apply_orphan_scan(state: AttemptState) -> AttemptState {
    match state {
        AttemptState::Admitted => AttemptState::Unknown,
        other => other,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkDisposition {
    Disputed,
    InFlight,
    Unknown,
    Accepted,
    DispatchedUnverified,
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
            Self::Unknown => "unknown",
            Self::Accepted => "accepted",
            Self::DispatchedUnverified => "dispatched_unverified",
            Self::BlockedCapacity => "blocked_capacity",
            Self::ReplacementRequired => "replacement_required",
            Self::LocalAbortLimit => "local_abort_limit",
            Self::Unseen => "unseen",
            Self::Eligible => "eligible",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkSummary {
    pub exists: bool,
    pub total_attempts: u32,
    pub revisions_used: u32,
    pub max_attempts_per_work: u32,
    pub max_revisions_per_work: u32,
    pub current_rev_local_aborts: u32,
    pub max_local_aborts_per_revision: u32,
    pub any_disputed: bool,
    pub any_in_flight: bool,
    pub any_unknown: bool,
    pub any_accepted: bool,
    pub any_dispatched_unverified: bool,
    pub current_rev_not_executed: bool,
}

pub const fn empty_work_summary(
    exists: bool,
    revisions_used: u32,
    max_attempts_per_work: u32,
    max_revisions_per_work: u32,
    max_local_aborts_per_revision: u32,
) -> WorkSummary {
    WorkSummary {
        exists,
        total_attempts: 0,
        revisions_used,
        max_attempts_per_work,
        max_revisions_per_work,
        current_rev_local_aborts: 0,
        max_local_aborts_per_revision,
        any_disputed: false,
        any_in_flight: false,
        any_unknown: false,
        any_accepted: false,
        any_dispatched_unverified: false,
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
    match state {
        AttemptStateKind::Disputed => summary.any_disputed = true,
        AttemptStateKind::Admitted => summary.any_in_flight = true,
        AttemptStateKind::Unknown => summary.any_unknown = true,
        AttemptStateKind::Accepted => summary.any_accepted = true,
        AttemptStateKind::DispatchedUnverified => summary.any_dispatched_unverified = true,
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
        return WorkDisposition::Unknown;
    }
    if s.any_accepted {
        return WorkDisposition::Accepted;
    }
    if s.any_dispatched_unverified {
        return WorkDisposition::DispatchedUnverified;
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
        WorkDisposition::Accepted | WorkDisposition::DispatchedUnverified => {
            PhaseADecisionCore::ReplaySettled
        }
        WorkDisposition::InFlight
        | WorkDisposition::Unknown
        | WorkDisposition::Disputed
        | WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit => PhaseADecisionCore::ReturnExistingDisposition,
        WorkDisposition::Unseen | WorkDisposition::Eligible => PhaseADecisionCore::ProceedToPolicy,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalLifecycleCore {
    Pending,
    Denied,
    Invalidated,
    Consumed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalActionCore {
    Approve,
    Deny,
    InvalidateDrift,
    ResumeClockReset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalTransitionInputCore {
    pub state: ApprovalLifecycleCore,
    pub expired: bool,
    pub operator_distinct: bool,
    pub policy_and_digest_match: bool,
    pub allowance_ok: bool,
    pub lifecycle_running: bool,
    pub clock_discontinuity: bool,
    pub action: ApprovalActionCore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalTransitionResultCore {
    pub next_state: ApprovalLifecycleCore,
    pub permitted_consumption: bool,
    pub mutated: bool,
}

pub const fn apply_approval_transition_core(
    input: ApprovalTransitionInputCore,
) -> ApprovalTransitionResultCore {
    match input.action {
        ApprovalActionCore::ResumeClockReset => match input.state {
            ApprovalLifecycleCore::Pending => ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Invalidated,
                permitted_consumption: false,
                mutated: true,
            },
            other => ApprovalTransitionResultCore {
                next_state: other,
                permitted_consumption: false,
                mutated: false,
            },
        },
        ApprovalActionCore::InvalidateDrift => match input.state {
            ApprovalLifecycleCore::Pending => ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Invalidated,
                permitted_consumption: false,
                mutated: true,
            },
            other => ApprovalTransitionResultCore {
                next_state: other,
                permitted_consumption: false,
                mutated: false,
            },
        },
        ApprovalActionCore::Deny => {
            if !matches!(input.state, ApprovalLifecycleCore::Pending)
                || input.expired
                || !input.operator_distinct
                || input.clock_discontinuity
            {
                return ApprovalTransitionResultCore {
                    next_state: input.state,
                    permitted_consumption: false,
                    mutated: false,
                };
            }
            ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Denied,
                permitted_consumption: false,
                mutated: true,
            }
        }
        ApprovalActionCore::Approve => {
            if !matches!(input.state, ApprovalLifecycleCore::Pending) {
                return ApprovalTransitionResultCore {
                    next_state: input.state,
                    permitted_consumption: false,
                    mutated: false,
                };
            }
            if input.expired || !input.operator_distinct || input.clock_discontinuity {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Pending,
                    permitted_consumption: false,
                    mutated: false,
                };
            }
            if !input.lifecycle_running {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Pending,
                    permitted_consumption: false,
                    mutated: false,
                };
            }
            if !input.policy_and_digest_match {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Invalidated,
                    permitted_consumption: false,
                    mutated: true,
                };
            }
            if !input.allowance_ok {
                return ApprovalTransitionResultCore {
                    next_state: ApprovalLifecycleCore::Pending,
                    permitted_consumption: false,
                    mutated: false,
                };
            }
            ApprovalTransitionResultCore {
                next_state: ApprovalLifecycleCore::Consumed,
                permitted_consumption: true,
                mutated: true,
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
            total_attempts: 1,
            revisions_used: 1,
            max_attempts_per_work: 5,
            max_revisions_per_work: 3,
            current_rev_local_aborts: 0,
            max_local_aborts_per_revision: 3,
            any_disputed: false,
            any_in_flight: false,
            any_unknown: false,
            any_accepted: false,
            any_dispatched_unverified: false,
            current_rev_not_executed: false,
        }
    }

    #[test]
    fn contradiction_pairs_are_symmetric_and_disputed_is_absorbing() {
        let pairs = [
            (Evidence::LocalAbort, Evidence::Uncertain),
            (
                Evidence::LocalAbort,
                Evidence::ValidResponse {
                    receipt_fp: Some(7),
                },
            ),
            (
                Evidence::LocalAbort,
                Evidence::Accepted {
                    acceptance_id: Some(11),
                    receipt_fp: Some(7),
                    source: AcceptanceSource::OperatorAttestation,
                },
            ),
            (
                Evidence::LocalAbort,
                Evidence::NotExecuted { nonexec_id: 19 },
            ),
            (
                Evidence::ValidResponse {
                    receipt_fp: Some(7),
                },
                Evidence::NotExecuted { nonexec_id: 19 },
            ),
            (
                Evidence::Accepted {
                    acceptance_id: Some(11),
                    receipt_fp: Some(7),
                    source: AcceptanceSource::OperatorAttestation,
                },
                Evidence::NotExecuted { nonexec_id: 19 },
            ),
            (
                Evidence::ValidResponse {
                    receipt_fp: Some(7),
                },
                Evidence::ValidResponse {
                    receipt_fp: Some(8),
                },
            ),
            (
                Evidence::ValidResponse {
                    receipt_fp: Some(7),
                },
                Evidence::ValidResponse { receipt_fp: None },
            ),
            (
                Evidence::Accepted {
                    acceptance_id: Some(11),
                    receipt_fp: Some(7),
                    source: AcceptanceSource::RouteLookup,
                },
                Evidence::Accepted {
                    acceptance_id: Some(12),
                    receipt_fp: Some(7),
                    source: AcceptanceSource::RouteLookup,
                },
            ),
            (
                Evidence::NotExecuted { nonexec_id: 19 },
                Evidence::NotExecuted { nonexec_id: 20 },
            ),
            (
                Evidence::ValidResponse {
                    receipt_fp: Some(7),
                },
                Evidence::Accepted {
                    acceptance_id: Some(11),
                    receipt_fp: Some(8),
                    source: AcceptanceSource::RouteLookup,
                },
            ),
        ];

        for (a, b) in pairs {
            let involves_lookup = matches!(
                a,
                Evidence::Accepted {
                    source: AcceptanceSource::RouteLookup,
                    ..
                }
            ) || matches!(
                b,
                Evidence::Accepted {
                    source: AcceptanceSource::RouteLookup,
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
                assert_eq!(
                    ab,
                    AttemptState::Disputed,
                    "a={a:?}, b={b:?}, allow={allow}"
                );
                assert_eq!(
                    ba,
                    AttemptState::Disputed,
                    "b={b:?}, a={a:?}, allow={allow}"
                );
                for next in [
                    Evidence::LocalAbort,
                    Evidence::Uncertain,
                    Evidence::ValidResponse {
                        receipt_fp: Some(7),
                    },
                    Evidence::Accepted {
                        acceptance_id: Some(11),
                        receipt_fp: Some(7),
                        source: AcceptanceSource::OperatorAttestation,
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
    fn hold_only_route_cannot_auto_strengthen_dispatched_unverified() {
        let s = AttemptState::DispatchedUnverified {
            receipt_fp: Some(42),
        };
        let lookup_ev = Evidence::Accepted {
            acceptance_id: Some(99),
            receipt_fp: Some(42),
            source: AcceptanceSource::RouteLookup,
        };
        assert_eq!(apply_evidence(s, lookup_ev, false), s);
        assert_eq!(
            apply_evidence(s, lookup_ev, true),
            AttemptState::Accepted {
                acceptance_id: Some(99),
                receipt_fp: Some(42)
            }
        );
        let op_ev = Evidence::Accepted {
            acceptance_id: Some(99),
            receipt_fp: Some(42),
            source: AcceptanceSource::OperatorAttestation,
        };
        assert_eq!(
            apply_evidence(s, op_ev, false),
            AttemptState::Accepted {
                acceptance_id: Some(99),
                receipt_fp: Some(42)
            }
        );

        let unattested = apply_evidence(
            AttemptState::Unknown,
            Evidence::Accepted {
                acceptance_id: None,
                receipt_fp: None,
                source: AcceptanceSource::OperatorAttestation,
            },
            true,
        );
        assert_eq!(
            unattested,
            AttemptState::Accepted {
                acceptance_id: None,
                receipt_fp: None,
            }
        );
        assert_eq!(
            apply_evidence(unattested, lookup_ev, true),
            AttemptState::Accepted {
                acceptance_id: Some(99),
                receipt_fp: Some(42),
            }
        );
    }

    #[test]
    fn orphan_scan_only_marks_admitted_and_preserves_aborted_local() {
        assert_eq!(
            apply_orphan_scan(AttemptState::Admitted),
            AttemptState::Unknown
        );
        assert_eq!(
            apply_orphan_scan(AttemptState::AbortedLocal),
            AttemptState::AbortedLocal
        );
        assert_eq!(
            apply_orphan_scan(AttemptState::DispatchedUnverified { receipt_fp: None }),
            AttemptState::DispatchedUnverified { receipt_fp: None }
        );
    }

    #[test]
    fn blocked_capacity_precedes_replacement_and_local_abort_limit() {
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

        let mut rev_cap = base_summary();
        rev_cap.revisions_used = 3;
        rev_cap.current_rev_not_executed = true;
        assert_eq!(
            evaluate_work_disposition(rev_cap),
            WorkDisposition::BlockedCapacity
        );

        let mut final_rev_abort = base_summary();
        final_rev_abort.revisions_used = 3;
        final_rev_abort.current_rev_local_aborts = 1;
        assert_eq!(
            evaluate_work_disposition(final_rev_abort),
            WorkDisposition::Eligible
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_opt_u64() -> Option<u64> {
        if kani::any() { Some(kani::any()) } else { None }
    }

    fn any_state() -> AttemptState {
        match kani::any::<u8>() % 7 {
            0 => AttemptState::Admitted,
            1 => AttemptState::AbortedLocal,
            2 => AttemptState::Unknown,
            3 => AttemptState::DispatchedUnverified {
                receipt_fp: any_opt_u64(),
            },
            4 => AttemptState::Accepted {
                acceptance_id: any_opt_u64(),
                receipt_fp: any_opt_u64(),
            },
            5 => AttemptState::NotExecuted {
                nonexec_id: kani::any(),
            },
            _ => AttemptState::Disputed,
        }
    }

    fn any_source() -> AcceptanceSource {
        if kani::any() {
            AcceptanceSource::OperatorAttestation
        } else {
            AcceptanceSource::RouteLookup
        }
    }

    fn any_evidence() -> Evidence {
        match kani::any::<u8>() % 5 {
            0 => Evidence::LocalAbort,
            1 => Evidence::Uncertain,
            2 => Evidence::ValidResponse {
                receipt_fp: any_opt_u64(),
            },
            3 => Evidence::Accepted {
                acceptance_id: any_opt_u64(),
                receipt_fp: any_opt_u64(),
                source: any_source(),
            },
            _ => Evidence::NotExecuted {
                nonexec_id: kani::any(),
            },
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
        if ev == Evidence::Uncertain {
            match state {
                AttemptState::DispatchedUnverified { .. }
                | AttemptState::Accepted { .. }
                | AttemptState::NotExecuted { .. }
                | AttemptState::Disputed => assert_eq!(next, state),
                AttemptState::AbortedLocal => assert_eq!(next, AttemptState::Disputed),
                AttemptState::Admitted | AttemptState::Unknown => {
                    assert_eq!(next, AttemptState::Unknown)
                }
            }
        }
        if state == AttemptState::AbortedLocal && ev != Evidence::LocalAbort {
            assert_eq!(next, AttemptState::Disputed);
        }

        kani::cover!(state == AttemptState::Disputed && next == AttemptState::Disputed);
        kani::cover!(
            matches!(state, AttemptState::DispatchedUnverified { .. })
                && matches!(next, AttemptState::Accepted { .. })
        );
        kani::cover!(
            matches!(state, AttemptState::DispatchedUnverified { .. })
                && next == AttemptState::Disputed
        );
        kani::cover!(state == AttemptState::AbortedLocal && next == AttemptState::Disputed);
    }

    #[kani::proof]
    fn w_disposition_precedence_and_admission_safety() {
        let s = WorkSummary {
            exists: kani::any(),
            total_attempts: kani::any(),
            revisions_used: kani::any(),
            max_attempts_per_work: kani::any(),
            max_revisions_per_work: kani::any(),
            current_rev_local_aborts: kani::any(),
            max_local_aborts_per_revision: kani::any(),
            any_disputed: kani::any(),
            any_in_flight: kani::any(),
            any_unknown: kani::any(),
            any_accepted: kani::any(),
            any_dispatched_unverified: kani::any(),
            current_rev_not_executed: kani::any(),
        };
        let confirmed: bool = kani::any();
        let disp = evaluate_work_disposition(s);

        if s.any_disputed
            || s.any_in_flight
            || s.any_unknown
            || s.any_accepted
            || s.any_dispatched_unverified
        {
            assert!(!permits_ordinary_admission(disp));
            assert!(!permits_replacement_admission(disp, confirmed));
        }

        if !s.any_disputed
            && !s.any_in_flight
            && !s.any_unknown
            && !s.any_accepted
            && !s.any_dispatched_unverified
            && s.total_attempts >= s.max_attempts_per_work
        {
            assert_eq!(disp, WorkDisposition::BlockedCapacity);
            assert!(!permits_replacement_admission(disp, true));
        }

        if permits_replacement_admission(disp, confirmed) {
            assert!(confirmed);
            assert!(s.current_rev_not_executed);
            assert!(s.total_attempts < s.max_attempts_per_work);
            assert!(s.revisions_used < s.max_revisions_per_work);
        }

        kani::cover!(disp == WorkDisposition::Disputed);
        kani::cover!(disp == WorkDisposition::BlockedCapacity && s.current_rev_not_executed);
        kani::cover!(disp == WorkDisposition::ReplacementRequired);
        kani::cover!(disp == WorkDisposition::LocalAbortLimit);
        kani::cover!(disp == WorkDisposition::Eligible);
        kani::cover!(disp == WorkDisposition::Unseen);
    }

    fn any_state_kind() -> AttemptStateKind {
        match kani::any::<u8>() % 7 {
            0 => AttemptStateKind::Admitted,
            1 => AttemptStateKind::AbortedLocal,
            2 => AttemptStateKind::Unknown,
            3 => AttemptStateKind::DispatchedUnverified,
            4 => AttemptStateKind::Accepted,
            5 => AttemptStateKind::NotExecuted,
            _ => AttemptStateKind::Disputed,
        }
    }

    #[kani::proof]
    fn w_contradiction_symmetry() {
        let a = any_evidence();
        let b = any_evidence();
        let allow: bool = kani::any();
        let ab = apply_evidence(apply_evidence(AttemptState::Admitted, a, allow), b, allow);
        let ba = apply_evidence(apply_evidence(AttemptState::Admitted, b, allow), a, allow);
        assert_eq!(ab == AttemptState::Disputed, ba == AttemptState::Disputed);
        if ab == AttemptState::Disputed {
            assert_eq!(ba, AttemptState::Disputed);
        }

        let fp1: u64 = kani::any();
        let fp2: u64 = kani::any();
        let id1: u64 = kani::any();
        let id2: u64 = kani::any();
        let ne_id: u64 = kani::any();

        let la_u_ab = apply_evidence(
            apply_evidence(AttemptState::Admitted, Evidence::LocalAbort, allow),
            Evidence::Uncertain,
            allow,
        );
        let la_u_ba = apply_evidence(
            apply_evidence(AttemptState::Admitted, Evidence::Uncertain, allow),
            Evidence::LocalAbort,
            allow,
        );
        assert_eq!(la_u_ab, AttemptState::Disputed);
        assert_eq!(la_u_ba, AttemptState::Disputed);

        let vr = Evidence::ValidResponse {
            receipt_fp: Some(fp1),
        };
        let ne = Evidence::NotExecuted { nonexec_id: ne_id };
        assert_eq!(
            apply_evidence(apply_evidence(AttemptState::Admitted, vr, allow), ne, allow),
            AttemptState::Disputed
        );
        assert_eq!(
            apply_evidence(apply_evidence(AttemptState::Admitted, ne, allow), vr, allow),
            AttemptState::Disputed
        );

        let op_acc = Evidence::Accepted {
            acceptance_id: Some(id1),
            receipt_fp: Some(fp1),
            source: AcceptanceSource::OperatorAttestation,
        };
        assert_eq!(
            apply_evidence(
                apply_evidence(AttemptState::Admitted, op_acc, allow),
                ne,
                allow
            ),
            AttemptState::Disputed
        );
        assert_eq!(
            apply_evidence(
                apply_evidence(AttemptState::Admitted, ne, allow),
                op_acc,
                allow
            ),
            AttemptState::Disputed
        );

        if fp1 != fp2 {
            let vr2 = Evidence::ValidResponse {
                receipt_fp: Some(fp2),
            };
            assert_eq!(
                apply_evidence(
                    apply_evidence(AttemptState::Admitted, vr, allow),
                    vr2,
                    allow
                ),
                AttemptState::Disputed
            );
        }
        if id1 != id2 {
            let op_acc2 = Evidence::Accepted {
                acceptance_id: Some(id2),
                receipt_fp: Some(fp1),
                source: AcceptanceSource::OperatorAttestation,
            };
            assert_eq!(
                apply_evidence(
                    apply_evidence(AttemptState::Admitted, op_acc, allow),
                    op_acc2,
                    allow
                ),
                AttemptState::Disputed
            );
        }

        kani::cover!(ab == AttemptState::Disputed);
        kani::cover!(matches!(ab, AttemptState::Accepted { .. }));
    }

    #[kani::proof]
    fn w_orphan_scan_preserves_settled() {
        let state = any_state();
        let next = apply_orphan_scan(state);
        if state == AttemptState::Admitted {
            assert_eq!(next, AttemptState::Unknown);
        } else {
            assert_eq!(next, state);
        }
        kani::cover!(state == AttemptState::Admitted && next == AttemptState::Unknown);
        kani::cover!(state == AttemptState::AbortedLocal && next == AttemptState::AbortedLocal);
    }

    #[kani::proof]
    fn w_lookup_evidence_is_positive_only() {
        let state = any_state();
        let allow: bool = kani::any();
        let lookup_ev = Evidence::Accepted {
            acceptance_id: Some(kani::any()),
            receipt_fp: any_opt_u64(),
            source: AcceptanceSource::RouteLookup,
        };
        let next = apply_evidence(state, lookup_ev, allow);

        assert!(!matches!(
            next,
            AttemptState::AbortedLocal | AttemptState::Admitted
        ));
        if !matches!(state, AttemptState::NotExecuted { .. }) {
            assert!(!matches!(next, AttemptState::NotExecuted { .. }));
        }
        if !allow && !matches!(state, AttemptState::Accepted { .. }) {
            assert!(!matches!(next, AttemptState::Accepted { .. }));
        }
        if allow {
            match state {
                AttemptState::Unknown | AttemptState::Admitted => {
                    assert!(matches!(next, AttemptState::Accepted { .. }));
                }
                AttemptState::NotExecuted { .. } | AttemptState::AbortedLocal => {
                    assert_eq!(next, AttemptState::Disputed);
                }
                AttemptState::Disputed => {
                    assert_eq!(next, AttemptState::Disputed);
                }
                AttemptState::DispatchedUnverified { .. } | AttemptState::Accepted { .. } => {
                    assert!(matches!(
                        next,
                        AttemptState::Accepted { .. } | AttemptState::Disputed
                    ));
                }
            }
        }

        kani::cover!(!allow && state == AttemptState::Unknown && next == AttemptState::Unknown);
        kani::cover!(
            allow
                && state == AttemptState::Unknown
                && matches!(next, AttemptState::Accepted { .. })
        );
        kani::cover!(
            allow
                && matches!(state, AttemptState::NotExecuted { .. })
                && next == AttemptState::Disputed
        );
    }

    #[kani::proof]
    fn w_work_summary_preserves_blocking_evidence() {
        let current_revision: u32 = kani::any();
        let revisions_used: u32 = kani::any();
        let max_attempts: u32 = kani::any();
        let max_revisions: u32 = kani::any();
        let max_aborts: u32 = kani::any();
        let confirmed: bool = kani::any();

        let s0 = empty_work_summary(
            true,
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
                    | AttemptStateKind::Unknown
                    | AttemptStateKind::Accepted
                    | AttemptStateKind::DispatchedUnverified
            )
        };
        let any_blocking = saw_blocking(k1) || saw_blocking(k2) || saw_blocking(k3);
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

        kani::cover!(any_blocking && disp == WorkDisposition::Unknown);
        kani::cover!(any_blocking && disp == WorkDisposition::Accepted);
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
        kani::assume(d_sel < 10);
        let disp = match d_sel {
            0 => WorkDisposition::Disputed,
            1 => WorkDisposition::InFlight,
            2 => WorkDisposition::Unknown,
            3 => WorkDisposition::Accepted,
            4 => WorkDisposition::DispatchedUnverified,
            5 => WorkDisposition::BlockedCapacity,
            6 => WorkDisposition::ReplacementRequired,
            7 => WorkDisposition::LocalAbortLimit,
            8 => WorkDisposition::Unseen,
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

        if !work_exists {
            assert_eq!(dec, PhaseADecisionCore::ProceedToPolicy);
        } else if !caller_matches {
            assert_eq!(dec, PhaseADecisionCore::Unauthorized);
        } else if !route_and_params_match {
            assert_eq!(dec, PhaseADecisionCore::WorkBindingConflict);
        } else {
            match disp {
                WorkDisposition::Accepted | WorkDisposition::DispatchedUnverified => {
                    assert_eq!(dec, PhaseADecisionCore::ReplaySettled);
                }
                WorkDisposition::InFlight
                | WorkDisposition::Unknown
                | WorkDisposition::Disputed
                | WorkDisposition::BlockedCapacity
                | WorkDisposition::ReplacementRequired
                | WorkDisposition::LocalAbortLimit => {
                    assert_eq!(dec, PhaseADecisionCore::ReturnExistingDisposition);
                }
                WorkDisposition::Unseen | WorkDisposition::Eligible => {
                    assert_eq!(dec, PhaseADecisionCore::ProceedToPolicy);
                }
            }
        }
        kani::cover!(dec == PhaseADecisionCore::Unauthorized);
        kani::cover!(dec == PhaseADecisionCore::WorkBindingConflict);
        kani::cover!(dec == PhaseADecisionCore::ReplaySettled && !new_policy_allows);
        kani::cover!(dec == PhaseADecisionCore::ReturnExistingDisposition && !new_policy_allows);
        kani::cover!(dec == PhaseADecisionCore::ProceedToPolicy && work_exists);
    }

    #[kani::proof]
    fn w_approval_state_transitions_and_one_shot_consumption() {
        let s_sel: u8 = kani::any();
        kani::assume(s_sel < 4);
        let state = match s_sel {
            0 => ApprovalLifecycleCore::Pending,
            1 => ApprovalLifecycleCore::Denied,
            2 => ApprovalLifecycleCore::Invalidated,
            _ => ApprovalLifecycleCore::Consumed,
        };
        let a_sel: u8 = kani::any();
        kani::assume(a_sel < 4);
        let action = match a_sel {
            0 => ApprovalActionCore::Approve,
            1 => ApprovalActionCore::Deny,
            2 => ApprovalActionCore::InvalidateDrift,
            _ => ApprovalActionCore::ResumeClockReset,
        };
        let input = ApprovalTransitionInputCore {
            state,
            expired: kani::any(),
            operator_distinct: kani::any(),
            policy_and_digest_match: kani::any(),
            allowance_ok: kani::any(),
            lifecycle_running: kani::any(),
            clock_discontinuity: kani::any(),
            action,
        };
        let res = apply_approval_transition_core(input);

        if res.permitted_consumption {
            assert_eq!(state, ApprovalLifecycleCore::Pending);
            assert_eq!(action, ApprovalActionCore::Approve);
            assert_eq!(res.next_state, ApprovalLifecycleCore::Consumed);
            assert!(!input.expired);
            assert!(input.operator_distinct);
            assert!(input.policy_and_digest_match);
            assert!(input.allowance_ok);
            assert!(input.lifecycle_running);
            assert!(!input.clock_discontinuity);

            let second = apply_approval_transition_core(ApprovalTransitionInputCore {
                state: res.next_state,
                ..input
            });
            assert!(!second.permitted_consumption);
            assert!(!second.mutated);
            assert_eq!(second.next_state, ApprovalLifecycleCore::Consumed);
        }

        if matches!(
            state,
            ApprovalLifecycleCore::Denied
                | ApprovalLifecycleCore::Invalidated
                | ApprovalLifecycleCore::Consumed
        ) {
            assert!(!res.permitted_consumption);
            assert!(!res.mutated);
            assert_eq!(res.next_state, state);
        }

        if action == ApprovalActionCore::Approve
            && state == ApprovalLifecycleCore::Pending
            && !input.expired
            && input.operator_distinct
            && !input.clock_discontinuity
            && input.lifecycle_running
            && !input.policy_and_digest_match
        {
            assert_eq!(res.next_state, ApprovalLifecycleCore::Invalidated);
            assert!(!res.permitted_consumption);
        }

        if action == ApprovalActionCore::Deny
            && state == ApprovalLifecycleCore::Pending
            && !input.expired
            && input.operator_distinct
            && !input.clock_discontinuity
        {
            assert_eq!(res.next_state, ApprovalLifecycleCore::Denied);
            assert!(!res.permitted_consumption);
        }

        if action == ApprovalActionCore::ResumeClockReset && state == ApprovalLifecycleCore::Pending
        {
            assert_eq!(res.next_state, ApprovalLifecycleCore::Invalidated);
        }

        kani::cover!(res.permitted_consumption);
        kani::cover!(
            action == ApprovalActionCore::Deny
                && !input.lifecycle_running
                && res.next_state == ApprovalLifecycleCore::Denied
        );
        kani::cover!(
            action == ApprovalActionCore::Approve
                && res.next_state == ApprovalLifecycleCore::Invalidated
        );
        kani::cover!(
            action == ApprovalActionCore::Approve
                && !input.allowance_ok
                && res.next_state == ApprovalLifecycleCore::Pending
                && !res.mutated
        );
        kani::cover!(
            action == ApprovalActionCore::ResumeClockReset
                && input.expired
                && res.next_state == ApprovalLifecycleCore::Invalidated
        );
    }
}
