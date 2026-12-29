#![forbid(unsafe_code)]

pub type TickMs = u64;

pub const SUSPECT_WINDOW_MS: u64 = 90_000;
pub const BASE_OPEN_SECONDS: u64 = 15;
pub const MAX_OPEN_SECONDS: u64 = 90;
pub const MAX_STAGGER_SECONDS: u8 = 5;
pub const MAX_STRIKES: u8 = 5;
pub const SENT_NEUTRAL_REARM_MS: u64 = 15_000;
pub const DEFAULT_HEADERLESS_429_SECS: u64 = 30;
pub const GITHUB_SECONDARY_COOLDOWN_SECS: u64 = 60;
pub const MAX_RESTRICTION_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivityCategoryCore {
    Identity,
    Read,
    Mutation,
    Lookup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpObservationKindCore {
    Complete2xx,
    Complete402,
    IdentityProbe401,
    Ordinary401OrPermission403,
    RateLimited429Or403,
    ServiceUnavailable502To504,
    OtherCompleteStatus,
    PostDispatchTransportInterruption,
    InterruptedWithRateLimitHeaders,
    OversizedOrUnsupportedEncoding,
    LocalPreDispatchAbort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrafficClassificationCore {
    pub breaker_event: BreakerEvent,
    pub release_probe_if_owned: bool,
    pub probe_was_sent: bool,
    pub persist_restriction: bool,
    pub validate_business_body: bool,
    pub preserve_pending_on_pause: bool,
}

pub const fn classify_http_observation_core(
    kind: HttpObservationKindCore,
) -> TrafficClassificationCore {
    match kind {
        HttpObservationKindCore::Complete2xx => TrafficClassificationCore {
            breaker_event: BreakerEvent::Success,
            release_probe_if_owned: false,
            probe_was_sent: true,
            persist_restriction: false,
            validate_business_body: true,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::Complete402 => TrafficClassificationCore {
            breaker_event: BreakerEvent::Neutral,
            release_probe_if_owned: true,
            probe_was_sent: true,
            persist_restriction: false,
            validate_business_body: true,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::IdentityProbe401 => TrafficClassificationCore {
            breaker_event: BreakerEvent::Neutral,
            release_probe_if_owned: true,
            probe_was_sent: true,
            persist_restriction: false,
            validate_business_body: false,
            preserve_pending_on_pause: true,
        },
        HttpObservationKindCore::Ordinary401OrPermission403
        | HttpObservationKindCore::OtherCompleteStatus => TrafficClassificationCore {
            breaker_event: BreakerEvent::Neutral,
            release_probe_if_owned: true,
            probe_was_sent: true,
            persist_restriction: false,
            validate_business_body: false,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::RateLimited429Or403 => TrafficClassificationCore {
            breaker_event: BreakerEvent::Neutral,
            release_probe_if_owned: true,
            probe_was_sent: true,
            persist_restriction: true,
            validate_business_body: false,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::ServiceUnavailable502To504 => TrafficClassificationCore {
            breaker_event: BreakerEvent::ServiceUnavailable,
            release_probe_if_owned: false,
            probe_was_sent: true,
            persist_restriction: true,
            validate_business_body: false,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::PostDispatchTransportInterruption => TrafficClassificationCore {
            breaker_event: BreakerEvent::Outage,
            release_probe_if_owned: false,
            probe_was_sent: true,
            persist_restriction: false,
            validate_business_body: false,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::InterruptedWithRateLimitHeaders => TrafficClassificationCore {
            breaker_event: BreakerEvent::Outage,
            release_probe_if_owned: false,
            probe_was_sent: true,
            persist_restriction: true,
            validate_business_body: false,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::OversizedOrUnsupportedEncoding => TrafficClassificationCore {
            breaker_event: BreakerEvent::Neutral,
            release_probe_if_owned: true,
            probe_was_sent: true,
            persist_restriction: false,
            validate_business_body: false,
            preserve_pending_on_pause: false,
        },
        HttpObservationKindCore::LocalPreDispatchAbort => TrafficClassificationCore {
            breaker_event: BreakerEvent::Neutral,
            release_probe_if_owned: true,
            probe_was_sent: false,
            persist_restriction: false,
            validate_business_body: false,
            preserve_pending_on_pause: false,
        },
    }
}

pub const fn can_wait_for_continuation_slot(
    next_slot_ms: TickMs,
    now_ms: TickMs,
    request_deadline_ms: TickMs,
    restriction_active: bool,
) -> bool {
    !restriction_active && next_slot_ms >= now_ms && next_slot_ms <= request_deadline_ms
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Suspect,
    Open,
    HalfOpen,
}

impl BreakerState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Suspect => "suspect",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "closed" => Some(Self::Closed),
            "suspect" => Some(Self::Suspect),
            "open" => Some(Self::Open),
            "half_open" => Some(Self::HalfOpen),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerEvent {
    Success,
    Outage,
    ServiceUnavailable,
    Neutral,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breaker {
    pub state: BreakerState,
    pub strikes: u8,
    pub last_failure_ms: Option<TickMs>,
    pub until_ms: TickMs,
    pub owner: Option<u64>,
    pub last_applied_start_seq: u64,
}

impl Breaker {
    pub const fn new() -> Self {
        Self {
            state: BreakerState::Closed,
            strikes: 0,
            last_failure_ms: None,
            until_ms: 0,
            owner: None,
            last_applied_start_seq: 0,
        }
    }
}

impl Default for Breaker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeClaim {
    pub breaker: Breaker,
    pub won: bool,
}

pub const fn open_delay_ms(base_seconds: u64, stagger_seconds: u8) -> u64 {
    let clamped_base = if base_seconds < MAX_OPEN_SECONDS {
        base_seconds
    } else {
        MAX_OPEN_SECONDS
    };
    let avail = MAX_OPEN_SECONDS - clamped_base;
    let max_stagger = if (MAX_STAGGER_SECONDS as u64) < avail {
        MAX_STAGGER_SECONDS as u64
    } else {
        avail
    };
    let st = if (stagger_seconds as u64) < max_stagger {
        stagger_seconds as u64
    } else {
        max_stagger
    };
    clamped_base.saturating_add(st).saturating_mul(1_000)
}

#[allow(clippy::too_many_arguments)]
pub const fn apply_breaker_event(
    breaker: Breaker,
    event: BreakerEvent,
    now_ms: TickMs,
    seq: u64,
    owner_opt: Option<u64>,
    generation_matches: bool,
    open_immediately: bool,
    stagger_seconds: u8,
) -> Breaker {
    if !generation_matches || seq == 0 || seq <= breaker.last_applied_start_seq {
        return breaker;
    }
    if matches!(event, BreakerEvent::Neutral) {
        return breaker;
    }
    if matches!(breaker.state, BreakerState::HalfOpen) {
        match (owner_opt, breaker.owner) {
            (Some(provided), Some(current)) if provided == current => {}
            _ => return breaker,
        }
    }
    match event {
        BreakerEvent::Success => Breaker {
            state: BreakerState::Closed,
            strikes: 0,
            last_failure_ms: None,
            until_ms: 0,
            owner: None,
            last_applied_start_seq: seq,
        },
        BreakerEvent::Outage | BreakerEvent::ServiceUnavailable => match breaker.state {
            BreakerState::Closed | BreakerState::Suspect => {
                let within_window = matches!(breaker.state, BreakerState::Suspect)
                    && match breaker.last_failure_ms {
                        Some(prev) => {
                            prev <= now_ms && now_ms.saturating_sub(prev) < SUSPECT_WINDOW_MS
                        }
                        None => false,
                    };
                if open_immediately || within_window {
                    Breaker {
                        state: BreakerState::Open,
                        strikes: 2,
                        last_failure_ms: Some(now_ms),
                        until_ms: now_ms
                            .saturating_add(open_delay_ms(BASE_OPEN_SECONDS, stagger_seconds)),
                        owner: None,
                        last_applied_start_seq: seq,
                    }
                } else {
                    Breaker {
                        state: BreakerState::Suspect,
                        strikes: 1,
                        last_failure_ms: Some(now_ms),
                        until_ms: 0,
                        owner: None,
                        last_applied_start_seq: seq,
                    }
                }
            }
            BreakerState::Open => Breaker {
                last_applied_start_seq: seq,
                ..breaker
            },
            BreakerState::HalfOpen => {
                let next_strikes = if breaker.strikes < 2 {
                    3
                } else {
                    let inc = breaker.strikes.saturating_add(1);
                    if inc < MAX_STRIKES { inc } else { MAX_STRIKES }
                };
                let shift = (next_strikes - 2) as u32;
                let shifted = BASE_OPEN_SECONDS << shift;
                let base = if shifted < MAX_OPEN_SECONDS {
                    shifted
                } else {
                    MAX_OPEN_SECONDS
                };
                Breaker {
                    state: BreakerState::Open,
                    strikes: next_strikes,
                    last_failure_ms: Some(now_ms),
                    until_ms: now_ms.saturating_add(open_delay_ms(base, stagger_seconds)),
                    owner: None,
                    last_applied_start_seq: seq,
                }
            }
        },
        BreakerEvent::Neutral => breaker,
    }
}

pub const fn claim_probe(
    breaker: Breaker,
    now_ms: TickMs,
    owner: u64,
    safe_probe: bool,
) -> ProbeClaim {
    if safe_probe
        && matches!(breaker.state, BreakerState::Open)
        && breaker.owner.is_none()
        && now_ms >= breaker.until_ms
    {
        ProbeClaim {
            breaker: Breaker {
                state: BreakerState::HalfOpen,
                owner: Some(owner),
                ..breaker
            },
            won: true,
        }
    } else {
        ProbeClaim {
            breaker,
            won: false,
        }
    }
}

pub const fn release_probe(
    breaker: Breaker,
    owner: u64,
    generation_matches: bool,
    sent: bool,
    start_seq: u64,
    now_ms: TickMs,
) -> Breaker {
    let owner_matches = match breaker.owner {
        Some(cur) => cur == owner,
        None => false,
    };
    if !generation_matches || !matches!(breaker.state, BreakerState::HalfOpen) || !owner_matches {
        return breaker;
    }
    let until_ms = if sent {
        now_ms.saturating_add(SENT_NEUTRAL_REARM_MS)
    } else {
        breaker.until_ms
    };
    let next_seq = if sent && start_seq > breaker.last_applied_start_seq {
        start_seq
    } else {
        breaker.last_applied_start_seq
    };
    Breaker {
        state: BreakerState::Open,
        owner: None,
        until_ms,
        last_applied_start_seq: next_seq,
        ..breaker
    }
}

pub const fn apply_oversized_response_breaker(
    breaker: Breaker,
    probe_owner: Option<u64>,
    start_seq: u64,
    now_ms: TickMs,
) -> Breaker {
    match probe_owner {
        Some(owner) => release_probe(breaker, owner, true, true, start_seq, now_ms),
        None => breaker,
    }
}

#[allow(clippy::too_many_arguments)]
pub const fn apply_observation_to_breaker(
    breaker: Breaker,
    kind: HttpObservationKindCore,
    now_ms: TickMs,
    seq: u64,
    probe_owner: Option<u64>,
    generation_matches: bool,
    open_immediately: bool,
    stagger_seconds: u8,
) -> Breaker {
    let cls = classify_http_observation_core(kind);
    if cls.release_probe_if_owned {
        match probe_owner {
            Some(owner) => release_probe(
                breaker,
                owner,
                generation_matches,
                cls.probe_was_sent,
                seq,
                now_ms,
            ),
            None => breaker,
        }
    } else {
        apply_breaker_event(
            breaker,
            cls.breaker_event,
            now_ms,
            seq,
            probe_owner,
            generation_matches,
            open_immediately,
            stagger_seconds,
        )
    }
}

pub const fn effective_restriction_remaining_secs(
    server_not_before_unix: i64,
    now_unix: i64,
    restriction_until_mono_secs: u64,
    now_mono_secs: u64,
) -> u64 {
    let mono_rem_secs = restriction_until_mono_secs.saturating_sub(now_mono_secs);
    let wall_rem_secs = if server_not_before_unix > now_unix {
        server_not_before_unix.saturating_sub(now_unix) as u64
    } else {
        0
    };
    if wall_rem_secs > mono_rem_secs {
        wall_rem_secs
    } else {
        mono_rem_secs
    }
}

pub const fn clamp_restriction_deadline(deadline_unix: i64, now_unix: i64) -> i64 {
    let max_deadline = now_unix.saturating_add(MAX_RESTRICTION_SECS as i64);
    if deadline_unix < max_deadline {
        deadline_unix
    } else {
        max_deadline
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Github403Decision {
    PermissionDenied,
    PrimaryRateLimit(i64),
    SecondaryRateLimit(i64),
}

pub const fn classify_github_403_pure(
    remaining_zero: bool,
    reset_epoch: Option<i64>,
    retry_after: Option<i64>,
    secondary_body_signal: bool,
    now_unix: i64,
) -> Github403Decision {
    if remaining_zero {
        let valid_reset = match reset_epoch {
            Some(r) if r > 0 => Some(r),
            _ => None,
        };
        let base = match (valid_reset, retry_after) {
            (Some(r), Some(ra)) => {
                if r > ra {
                    r
                } else {
                    ra
                }
            }
            (Some(r), None) => r,
            (None, Some(ra)) => ra,
            (None, None) => now_unix.saturating_add(GITHUB_SECONDARY_COOLDOWN_SECS as i64),
        };
        let min_next = now_unix.saturating_add(1);
        let floor = if base > min_next { base } else { min_next };
        return Github403Decision::PrimaryRateLimit(clamp_restriction_deadline(floor, now_unix));
    }
    if let Some(ra) = retry_after {
        let min_next = now_unix.saturating_add(1);
        let floor = if ra > min_next { ra } else { min_next };
        return Github403Decision::SecondaryRateLimit(clamp_restriction_deadline(floor, now_unix));
    }
    if secondary_body_signal {
        let floor = now_unix.saturating_add(GITHUB_SECONDARY_COOLDOWN_SECS as i64);
        return Github403Decision::SecondaryRateLimit(clamp_restriction_deadline(floor, now_unix));
    }
    Github403Decision::PermissionDenied
}

pub const fn classify_429_pure(
    is_github: bool,
    remaining_zero: bool,
    reset_epoch: Option<i64>,
    retry_after: Option<i64>,
    now_unix: i64,
) -> i64 {
    let valid_reset = if is_github && remaining_zero {
        match reset_epoch {
            Some(r) if r > now_unix => Some(r),
            _ => None,
        }
    } else {
        None
    };
    let base = match (valid_reset, retry_after) {
        (Some(r), Some(ra)) => {
            if r > ra {
                r
            } else {
                ra
            }
        }
        (Some(r), None) => r,
        (None, Some(ra)) => ra,
        (None, None) => now_unix.saturating_add(DEFAULT_HEADERLESS_429_SECS as i64),
    };
    let min_next = now_unix.saturating_add(1);
    let floor = if base > min_next { base } else { min_next };
    clamp_restriction_deadline(floor, now_unix)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_state() -> BreakerState {
        match kani::any::<u8>() % 4 {
            0 => BreakerState::Closed,
            1 => BreakerState::Suspect,
            2 => BreakerState::Open,
            _ => BreakerState::HalfOpen,
        }
    }

    fn any_event() -> BreakerEvent {
        match kani::any::<u8>() % 4 {
            0 => BreakerEvent::Success,
            1 => BreakerEvent::Outage,
            2 => BreakerEvent::ServiceUnavailable,
            _ => BreakerEvent::Neutral,
        }
    }

    fn any_obs() -> HttpObservationKindCore {
        match kani::any::<u8>() % 11 {
            0 => HttpObservationKindCore::Complete2xx,
            1 => HttpObservationKindCore::Complete402,
            2 => HttpObservationKindCore::IdentityProbe401,
            3 => HttpObservationKindCore::Ordinary401OrPermission403,
            4 => HttpObservationKindCore::RateLimited429Or403,
            5 => HttpObservationKindCore::ServiceUnavailable502To504,
            6 => HttpObservationKindCore::OtherCompleteStatus,
            7 => HttpObservationKindCore::PostDispatchTransportInterruption,
            8 => HttpObservationKindCore::InterruptedWithRateLimitHeaders,
            9 => HttpObservationKindCore::OversizedOrUnsupportedEncoding,
            _ => HttpObservationKindCore::LocalPreDispatchAbort,
        }
    }

    fn any_breaker() -> Breaker {
        Breaker {
            state: any_state(),
            strikes: kani::any(),
            last_failure_ms: if kani::any() { Some(kani::any()) } else { None },
            until_ms: kani::any(),
            owner: if kani::any() { Some(kani::any()) } else { None },
            last_applied_start_seq: kani::any(),
        }
    }

    #[kani::proof]
    fn t_breaker_bounds_and_safe_probe_only() {
        let b = any_breaker();
        let ev = any_event();
        let now: TickMs = kani::any();
        let seq: u64 = kani::any();
        let owner_opt = if kani::any() { Some(kani::any()) } else { None };
        let gen_ok: bool = kani::any();
        let open_imm: bool = kani::any();
        let stagger: u8 = kani::any();

        let next = apply_breaker_event(b, ev, now, seq, owner_opt, gen_ok, open_imm, stagger);
        if next.state == BreakerState::Open && b.state != BreakerState::Open {
            assert!(next.until_ms >= now.saturating_add(15_000));
            assert!(next.until_ms <= now.saturating_add(90_000));
            assert!(next.owner.is_none());
            assert!(next.strikes >= 2 && next.strikes <= MAX_STRIKES);
        }

        let owner: u64 = kani::any();
        let other: u64 = kani::any();
        let unsafe_claim = claim_probe(b, now, owner, false);
        assert!(!unsafe_claim.won);
        assert_eq!(unsafe_claim.breaker, b);

        let safe_claim = claim_probe(b, now, owner, true);
        if safe_claim.won {
            assert_eq!(safe_claim.breaker.state, BreakerState::HalfOpen);
            assert_eq!(safe_claim.breaker.owner, Some(owner));
            let second = claim_probe(safe_claim.breaker, now, other, true);
            assert!(!second.won);
        }

        kani::cover!(safe_claim.won);
        kani::cover!(next.state == BreakerState::Open && b.state == BreakerState::HalfOpen);
        kani::cover!(next.state == BreakerState::Closed && b.state == BreakerState::HalfOpen);
    }

    #[kani::proof]
    fn t_half_open_ownership_never_leaks_on_any_observation() {
        let owner_id: u64 = kani::any();
        kani::assume(owner_id > 0);
        let strikes: u8 = kani::any();
        kani::assume(strikes <= MAX_STRIKES);
        let until_ms: TickMs = kani::any();
        let now_ms: TickMs = kani::any();
        kani::assume(now_ms < u64::MAX - MAX_OPEN_SECONDS * 1000 - SENT_NEUTRAL_REARM_MS);
        let seq: u64 = kani::any();
        kani::assume(seq > 1);
        let half_open = Breaker {
            state: BreakerState::HalfOpen,
            strikes,
            last_failure_ms: None,
            until_ms,
            owner: Some(owner_id),
            last_applied_start_seq: 1,
        };
        let obs = any_obs();
        let next = apply_observation_to_breaker(
            half_open,
            obs,
            now_ms,
            seq,
            Some(owner_id),
            true,
            false,
            0,
        );
        assert_ne!(next.state, BreakerState::HalfOpen);
        assert!(next.owner.is_none());

        let cls = classify_http_observation_core(obs);
        if matches!(
            obs,
            HttpObservationKindCore::Complete402
                | HttpObservationKindCore::IdentityProbe401
                | HttpObservationKindCore::Ordinary401OrPermission403
                | HttpObservationKindCore::RateLimited429Or403
                | HttpObservationKindCore::OtherCompleteStatus
                | HttpObservationKindCore::OversizedOrUnsupportedEncoding
                | HttpObservationKindCore::LocalPreDispatchAbort
        ) {
            assert_eq!(cls.breaker_event, BreakerEvent::Neutral);
            assert_eq!(next.state, BreakerState::Open);
        }
        if matches!(
            obs,
            HttpObservationKindCore::InterruptedWithRateLimitHeaders
        ) {
            assert!(cls.persist_restriction);
            assert!(!cls.validate_business_body);
        }

        let stale = apply_observation_to_breaker(
            half_open,
            obs,
            now_ms,
            seq,
            Some(owner_id),
            false,
            false,
            0,
        );
        assert_eq!(stale, half_open);

        if cls.release_probe_if_owned && cls.probe_was_sent {
            assert!(next.last_applied_start_seq >= seq);
            let older_seq: u64 = kani::any();
            kani::assume(older_seq > 1 && older_seq < seq);
            let after_delayed_ok = apply_observation_to_breaker(
                next,
                HttpObservationKindCore::Complete2xx,
                now_ms,
                older_seq,
                None,
                true,
                false,
                0,
            );
            assert_eq!(after_delayed_ok.state, BreakerState::Open);
        }

        kani::cover!(
            obs == HttpObservationKindCore::Complete2xx && next.state == BreakerState::Closed
        );
        kani::cover!(
            obs == HttpObservationKindCore::RateLimited429Or403 && next.state == BreakerState::Open
        );
        kani::cover!(
            obs == HttpObservationKindCore::LocalPreDispatchAbort && next.until_ms == until_ms
        );
        kani::cover!(
            obs == HttpObservationKindCore::PostDispatchTransportInterruption
                && next.state == BreakerState::Open
        );
    }

    #[kani::proof]
    fn t_clock_backward_preserves_restriction_floor() {
        let s_nb: i64 = kani::any();
        let now1: i64 = kani::any();
        let now2: i64 = kani::any();
        let until_mono_s: u64 = kani::any();
        let now_mono_s: u64 = kani::any();
        kani::assume(now2 <= now1);

        let r1 = effective_restriction_remaining_secs(s_nb, now1, until_mono_s, now_mono_s);
        let r2 = effective_restriction_remaining_secs(s_nb, now2, until_mono_s, now_mono_s);
        let mono_secs = until_mono_s.saturating_sub(now_mono_s);
        assert!(r1 >= mono_secs);
        assert!(r2 >= mono_secs);
        assert!(r2 >= r1);

        kani::cover!(r2 > r1);
        kani::cover!(r1 == mono_secs && mono_secs > 0);
        kani::cover!(until_mono_s == u64::MAX);
    }

    #[kani::proof]
    fn t_github_403_classification() {
        let rem_zero: bool = kani::any();
        let reset = if kani::any() { Some(kani::any()) } else { None };
        let ra = if kani::any() { Some(kani::any()) } else { None };
        let body_sig: bool = kani::any();
        let now: i64 = kani::any();
        kani::assume(now > 0 && now < i64::MAX - (MAX_RESTRICTION_SECS as i64) - 10);

        let dec = classify_github_403_pure(rem_zero, reset, ra, body_sig, now);
        if !rem_zero && ra.is_none() && !body_sig {
            assert_eq!(dec, Github403Decision::PermissionDenied);
        }
        if rem_zero {
            match dec {
                Github403Decision::PrimaryRateLimit(until) => {
                    assert!(until >= now + 1);
                    assert!(until <= now + (MAX_RESTRICTION_SECS as i64));
                }
                _ => panic!("expected PrimaryRateLimit"),
            }
        }
        kani::cover!(dec == Github403Decision::PermissionDenied);
        kani::cover!(matches!(dec, Github403Decision::PrimaryRateLimit(_)));
        kani::cover!(matches!(dec, Github403Decision::SecondaryRateLimit(_)));
    }

    #[kani::proof]
    fn t_http_429_classification() {
        let is_github: bool = kani::any();
        let rem_zero: bool = kani::any();
        let reset = if kani::any() { Some(kani::any()) } else { None };
        let ra = if kani::any() { Some(kani::any()) } else { None };
        let now: i64 = kani::any();
        kani::assume(now > 0 && now < i64::MAX - (MAX_RESTRICTION_SECS as i64) - 10);

        let until = classify_429_pure(is_github, rem_zero, reset, ra, now);
        assert!(until >= now + 1);
        assert!(until <= now + (MAX_RESTRICTION_SECS as i64));

        kani::cover!(reset.is_none() && ra.is_none());
        kani::cover!(is_github && rem_zero && reset.is_some());
    }

    #[kani::proof]
    fn t_oversized_response_neutral_and_probe_release() {
        let state_sel: u8 = kani::any();
        kani::assume(state_sel < 3);
        let strikes: u8 = kani::any();
        kani::assume(strikes <= MAX_STRIKES);
        let until_ms: TickMs = kani::any();
        let now_ms: TickMs = kani::any();
        kani::assume(now_ms < u64::MAX - SENT_NEUTRAL_REARM_MS - 10);
        let owner_id: u64 = kani::any();
        let state = match state_sel {
            0 => BreakerState::Closed,
            1 => BreakerState::Open,
            _ => BreakerState::HalfOpen,
        };
        let cur_owner = if matches!(state, BreakerState::HalfOpen) {
            Some(owner_id)
        } else {
            None
        };
        let b = Breaker {
            state,
            strikes,
            last_failure_ms: None,
            until_ms,
            owner: cur_owner,
            last_applied_start_seq: 0,
        };
        let probe = if kani::any() { Some(owner_id) } else { None };
        let next = apply_oversized_response_breaker(b, probe, 5, now_ms);
        assert_eq!(next.strikes, b.strikes);
        if matches!(b.state, BreakerState::HalfOpen) && probe == Some(owner_id) {
            assert_eq!(next.state, BreakerState::Open);
            assert!(next.owner.is_none());
            assert_eq!(next.until_ms, now_ms + SENT_NEUTRAL_REARM_MS);
            assert_eq!(next.last_applied_start_seq, 5);
        } else {
            assert_eq!(next, b);
        }
        kani::cover!(matches!(b.state, BreakerState::HalfOpen) && probe == Some(owner_id));
        kani::cover!(matches!(b.state, BreakerState::Closed) && probe.is_none());
    }
}
