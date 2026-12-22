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
}
