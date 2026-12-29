#![forbid(unsafe_code)]

pub use crate::traffic_core::{
    BASE_OPEN_SECONDS, Breaker, BreakerEvent, BreakerState, DEFAULT_HEADERLESS_429_SECS,
    Github403Decision, HttpObservationKindCore, MAX_OPEN_SECONDS, MAX_RESTRICTION_SECS,
    MAX_STAGGER_SECONDS, TickMs, apply_observation_to_breaker, can_wait_for_continuation_slot,
    claim_probe, clamp_restriction_deadline, classify_429_pure, classify_github_403_pure,
    effective_restriction_remaining_secs,
};
#[cfg(test)]
pub use crate::traffic_core::{apply_breaker_event, apply_oversized_response_breaker};
use aws_lc_rs::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

pub const MAX_REQUEST_ACTIVITY_BYTES: usize = 10 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PersistedBreaker {
    pub state: PersistedBreakerState,
    pub strikes: u8,
    pub last_failure_ms: Option<TickMs>,
    pub until_ms: TickMs,
    pub owner: Option<u64>,
    pub last_applied_start_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistedBreakerState {
    Closed,
    Suspect,
    Open,
    HalfOpen,
}

impl From<BreakerState> for PersistedBreakerState {
    fn from(s: BreakerState) -> Self {
        match s {
            BreakerState::Closed => Self::Closed,
            BreakerState::Suspect => Self::Suspect,
            BreakerState::Open => Self::Open,
            BreakerState::HalfOpen => Self::HalfOpen,
        }
    }
}

impl From<PersistedBreakerState> for BreakerState {
    fn from(s: PersistedBreakerState) -> Self {
        match s {
            PersistedBreakerState::Closed => Self::Closed,
            PersistedBreakerState::Suspect => Self::Suspect,
            PersistedBreakerState::Open => Self::Open,
            PersistedBreakerState::HalfOpen => Self::HalfOpen,
        }
    }
}

impl From<Breaker> for PersistedBreaker {
    fn from(b: Breaker) -> Self {
        Self {
            state: b.state.into(),
            strikes: b.strikes,
            last_failure_ms: b.last_failure_ms,
            until_ms: b.until_ms,
            owner: b.owner,
            last_applied_start_seq: b.last_applied_start_seq,
        }
    }
}

impl From<PersistedBreaker> for Breaker {
    fn from(b: PersistedBreaker) -> Self {
        Self {
            state: b.state.into(),
            strikes: b.strikes,
            last_failure_ms: b.last_failure_ms,
            until_ms: b.until_ms,
            owner: b.owner,
            last_applied_start_seq: b.last_applied_start_seq,
        }
    }
}

pub fn serialize_breaker(b: &Breaker) -> Result<String, String> {
    serde_json::to_string(&PersistedBreaker::from(*b)).map_err(|e| format!("breaker json: {e}"))
}

pub fn deserialize_breaker(raw: &str) -> Result<Breaker, String> {
    let p: PersistedBreaker =
        serde_json::from_str(raw).map_err(|e| format!("corrupt breaker_json: {e}"))?;
    Ok(p.into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrafficProfile {
    #[default]
    Default,
    Github,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestrictionObservation {
    pub not_before_unix: i64,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficObservation {
    pub breaker_event: BreakerEvent,
    pub restriction: Option<RestrictionObservation>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct TrafficResponseHeaders {
    pub retry_after: Option<String>,
    pub ratelimit_remaining: Option<String>,
    pub ratelimit_reset: Option<String>,
}

impl std::fmt::Debug for TrafficResponseHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficResponseHeaders")
            .field("has_retry_after", &self.retry_after.is_some())
            .field(
                "has_ratelimit_remaining",
                &self.ratelimit_remaining.is_some(),
            )
            .field("has_ratelimit_reset", &self.ratelimit_reset.is_some())
            .finish()
    }
}

pub fn classify_http_response(
    profile: TrafficProfile,
    status: u16,
    headers: &TrafficResponseHeaders,
    body: &[u8],
    now_unix: i64,
) -> TrafficObservation {
    let retry_after = headers
        .retry_after
        .as_deref()
        .and_then(|v| parse_retry_after(v, now_unix));

    if status == 429 {
        let is_github = profile == TrafficProfile::Github;
        let remaining_zero = is_github
            && headers
                .ratelimit_remaining
                .as_deref()
                .map(|v| v.trim() == "0")
                .unwrap_or(false);
        let reset_epoch = if is_github {
            headers
                .ratelimit_reset
                .as_deref()
                .and_then(|v| v.trim().parse::<i64>().ok())
                .filter(|&ts| ts > 0)
        } else {
            None
        };
        let nb = classify_429_pure(
            is_github,
            remaining_zero,
            reset_epoch,
            retry_after,
            now_unix,
        );
        return TrafficObservation {
            breaker_event: BreakerEvent::Neutral,
            restriction: Some(RestrictionObservation {
                not_before_unix: nb,
                reason: "http_429".into(),
            }),
        };
    }

    if profile == TrafficProfile::Github && status == 403 {
        let remaining_zero = headers
            .ratelimit_remaining
            .as_deref()
            .map(|v| v.trim() == "0")
            .unwrap_or(false);
        let reset_epoch = headers
            .ratelimit_reset
            .as_deref()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&ts| ts > 0);
        let snippet = std::str::from_utf8(&body[..body.len().min(4096)])
            .unwrap_or("")
            .to_ascii_lowercase();
        let secondary_signal = snippet.contains("secondary rate limit")
            || snippet.contains("abuse detection")
            || snippet.contains("api rate limit exceeded");
        let restriction = match classify_github_403_pure(
            remaining_zero,
            reset_epoch,
            retry_after,
            secondary_signal,
            now_unix,
        ) {
            Github403Decision::PermissionDenied => None,
            Github403Decision::PrimaryRateLimit(nb) => Some(RestrictionObservation {
                not_before_unix: nb,
                reason: "github_primary_rate_limit".into(),
            }),
            Github403Decision::SecondaryRateLimit(nb) => Some(RestrictionObservation {
                not_before_unix: nb,
                reason: "github_secondary_rate_limit".into(),
            }),
        };
        return TrafficObservation {
            breaker_event: BreakerEvent::Neutral,
            restriction,
        };
    }

    match status {
        200..=299 => TrafficObservation {
            breaker_event: BreakerEvent::Success,
            restriction: None,
        },
        502 | 504 => TrafficObservation {
            breaker_event: BreakerEvent::Outage,
            restriction: retry_after.map(|nb| RestrictionObservation {
                not_before_unix: clamp_restriction_deadline(nb, now_unix),
                reason: format!("http_{status}_retry_after"),
            }),
        },
        503 => TrafficObservation {
            breaker_event: BreakerEvent::ServiceUnavailable,
            restriction: retry_after.map(|nb| RestrictionObservation {
                not_before_unix: clamp_restriction_deadline(nb, now_unix),
                reason: "http_503_retry_after".into(),
            }),
        },
        _ => TrafficObservation {
            breaker_event: BreakerEvent::Neutral,
            restriction: None,
        },
    }
}

pub fn parse_retry_after(raw: &str, now_unix: i64) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        let clamped = secs.min(MAX_RESTRICTION_SECS) as i64;
        return Some(now_unix.saturating_add(clamped));
    }
    parse_imf_fixdate(trimmed)
}

pub fn parse_imf_fixdate(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month: u32 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u32 = hms[0].parse().ok()?;
    let min: u32 = hms[1].parse().ok()?;
    let sec: u32 = hms[2].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(min) * 60)?
        .checked_add(i64::from(sec.min(59)))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

pub fn deterministic_stagger(authority_uuid: &str, seq: u64, max_stagger: u8) -> u8 {
    if max_stagger == 0 {
        return 0;
    }
    let mut ctx = Context::new(&SHA256);
    ctx.update(authority_uuid.as_bytes());
    ctx.update(&seq.to_le_bytes());
    let hash = ctx.finish();
    let span = u16::from(max_stagger) + 1;
    (u16::from(hash.as_ref()[0]) % span) as u8
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficGateState {
    pub breaker: Breaker,
    pub server_not_before_unix: i64,
    pub restriction_reason: Option<String>,
    pub restriction_until_mono_ms: TickMs,
    pub min_spacing_ms: u64,
    pub last_dispatch_mono_ms: Option<TickMs>,
    pub continuation_reservation: Option<(u64, TickMs)>,
    pub last_wall_unix: i64,
    pub clock_discontinuity: Option<String>,
}

impl TrafficGateState {
    pub fn from_persisted(
        mut breaker: Breaker,
        server_not_before_unix: i64,
        restriction_reason: Option<String>,
        min_spacing_ms: u64,
        now_unix: i64,
        now_mono_ms: TickMs,
    ) -> Self {
        match breaker.state {
            BreakerState::Closed => {
                breaker.last_failure_ms = None;
                breaker.until_ms = 0;
                breaker.owner = None;
            }
            BreakerState::Suspect => {
                breaker.last_failure_ms = Some(now_mono_ms);
                breaker.until_ms = 0;
                breaker.owner = None;
            }
            BreakerState::Open => {
                let rem = breaker
                    .until_ms
                    .saturating_sub(breaker.last_failure_ms.unwrap_or(0))
                    .clamp(BASE_OPEN_SECONDS * 1_000, MAX_OPEN_SECONDS * 1_000);
                breaker.last_failure_ms = Some(now_mono_ms);
                breaker.until_ms = now_mono_ms.saturating_add(rem);
                breaker.owner = None;
            }
            BreakerState::HalfOpen => {
                breaker.state = BreakerState::Open;
                breaker.last_failure_ms = Some(now_mono_ms);
                breaker.until_ms = now_mono_ms.saturating_add(BASE_OPEN_SECONDS * 1_000);
                breaker.owner = None;
            }
        }
        let mut clock_discontinuity = None;
        let remaining_secs = if now_unix <= 0 {
            clock_discontinuity = Some("non_positive_wall_clock_at_startup".into());
            MAX_RESTRICTION_SECS as i64
        } else if server_not_before_unix > now_unix {
            (server_not_before_unix - now_unix).min(MAX_RESTRICTION_SECS as i64)
        } else {
            0
        };
        let restriction_until_mono_ms = if remaining_secs > 0 {
            now_mono_ms.saturating_add((remaining_secs as u64).saturating_mul(1_000))
        } else {
            0
        };
        Self {
            breaker,
            server_not_before_unix,
            restriction_reason,
            restriction_until_mono_ms,
            min_spacing_ms,
            last_dispatch_mono_ms: None,
            continuation_reservation: None,
            last_wall_unix: now_unix,
            clock_discontinuity,
        }
    }

    pub fn observe_clock(&mut self, now_unix: i64, _now_mono_ms: TickMs) {
        if now_unix <= 0 {
            self.clock_discontinuity = Some("non_positive_wall_clock".into());
            return;
        }
        if now_unix < self.last_wall_unix {
            let delta = self.last_wall_unix - now_unix;
            if delta > 5 {
                self.clock_discontinuity = Some(format!("wall_clock_backward_{delta}s"));
            }
        } else {
            self.last_wall_unix = now_unix;
        }
    }

    pub fn record_restriction(
        &mut self,
        obs: &RestrictionObservation,
        now_unix: i64,
        now_mono_ms: TickMs,
    ) {
        self.observe_clock(now_unix, now_mono_ms);
        if obs.not_before_unix > self.server_not_before_unix {
            self.server_not_before_unix = obs.not_before_unix;
            self.restriction_reason = Some(obs.reason.clone());
        }
        let delta_secs = obs.not_before_unix.saturating_sub(now_unix).max(0) as u64;
        let cand_mono = now_mono_ms.saturating_add(delta_secs.saturating_mul(1_000));
        if cand_mono > self.restriction_until_mono_ms {
            self.restriction_until_mono_ms = cand_mono;
        }
        self.continuation_reservation = None;
    }

    pub fn check_pre_wire_mutation_gate(
        &mut self,
        now_unix: i64,
        now_mono_ms: TickMs,
        admitted_slot_ms: TickMs,
    ) -> Option<(u64, String)> {
        self.observe_clock(now_unix, now_mono_ms);
        if now_unix <= 0 {
            return Some((
                DEFAULT_HEADERLESS_429_SECS,
                "clock_discontinuity_invalid_wall_clock".into(),
            ));
        }
        if self.clock_discontinuity.is_some() {
            return Some((DEFAULT_HEADERLESS_429_SECS, "clock_discontinuity".into()));
        }

        let floor_rem_secs = effective_restriction_remaining_secs(
            self.server_not_before_unix,
            now_unix,
            self.restriction_until_mono_ms.div_ceil(1_000),
            now_mono_ms / 1_000,
        );
        if floor_rem_secs > 0 {
            let reason = self
                .restriction_reason
                .clone()
                .unwrap_or_else(|| "server_restriction".into());
            return Some((floor_rem_secs, reason));
        }

        match self.breaker.state {
            BreakerState::Closed | BreakerState::Suspect => {}
            BreakerState::Open => {
                let rem = self
                    .breaker
                    .until_ms
                    .saturating_sub(now_mono_ms)
                    .div_ceil(1_000)
                    .max(1);
                return Some((rem, "circuit_breaker_open".into()));
            }
            BreakerState::HalfOpen => {
                return Some((1, "circuit_breaker_half_open_probe_in_flight".into()));
            }
        }

        if self.min_spacing_ms > 0
            && let Some(last) = self.last_dispatch_mono_ms
            && last > admitted_slot_ms
        {
            let next_ok = last.saturating_add(self.min_spacing_ms);
            if now_mono_ms < next_ok {
                let rem = next_ok.saturating_sub(now_mono_ms).div_ceil(1_000).max(1);
                return Some((rem, "min_spacing".into()));
            }
        }
        None
    }

    pub fn check_dispatch_deferral(
        &mut self,
        is_safe_probe_eligible: bool,
        now_unix: i64,
        now_mono_ms: TickMs,
    ) -> Option<(u64, String)> {
        self.check_dispatch_deferral_with_ticket(
            is_safe_probe_eligible,
            now_unix,
            now_mono_ms,
            None,
        )
    }

    pub fn check_dispatch_deferral_with_ticket(
        &mut self,
        is_safe_probe_eligible: bool,
        now_unix: i64,
        now_mono_ms: TickMs,
        continuation_ticket: Option<u64>,
    ) -> Option<(u64, String)> {
        self.observe_clock(now_unix, now_mono_ms);
        if now_unix <= 0 {
            return Some((
                DEFAULT_HEADERLESS_429_SECS,
                "clock_discontinuity_invalid_wall_clock".into(),
            ));
        }

        let floor_rem_secs = effective_restriction_remaining_secs(
            self.server_not_before_unix,
            now_unix,
            self.restriction_until_mono_ms.div_ceil(1_000),
            now_mono_ms / 1_000,
        );
        if floor_rem_secs > 0 {
            let reason = self
                .restriction_reason
                .clone()
                .unwrap_or_else(|| "server_restriction".into());
            return Some((floor_rem_secs, reason));
        }

        match self.breaker.state {
            BreakerState::Closed | BreakerState::Suspect => {}
            BreakerState::Open => {
                if !is_safe_probe_eligible || now_mono_ms < self.breaker.until_ms {
                    let rem = self
                        .breaker
                        .until_ms
                        .saturating_sub(now_mono_ms)
                        .div_ceil(1_000)
                        .max(1);
                    return Some((rem, "circuit_breaker_open".into()));
                }
            }
            BreakerState::HalfOpen => {
                return Some((1, "circuit_breaker_half_open_probe_in_flight".into()));
            }
        }

        if self.min_spacing_ms > 0 {
            if let Some(last) = self.last_dispatch_mono_ms {
                let next_ok = last.saturating_add(self.min_spacing_ms);
                if now_mono_ms < next_ok {
                    let rem = next_ok.saturating_sub(now_mono_ms).div_ceil(1_000).max(1);
                    return Some((rem, "min_spacing".into()));
                }
            }
            if let Some((res_ticket, slot_ms)) = self.continuation_reservation
                && continuation_ticket != Some(res_ticket)
            {
                let after_reserved = slot_ms.saturating_add(self.min_spacing_ms);
                if now_mono_ms < after_reserved {
                    let rem = after_reserved
                        .saturating_sub(now_mono_ms)
                        .div_ceil(1_000)
                        .max(1);
                    return Some((rem, "min_spacing".into()));
                }
            }
        }

        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum ActivityCategory {
    Identity = 0,
    Read = 1,
    Mutation = 2,
    Lookup = 3,
}

const CATEGORY_NAMES: [&str; 4] = ["identity", "read", "mutation", "lookup"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryCounts {
    pub category: String,
    pub logical: u64,
    pub wire_attempts: u64,
    pub usable: u64,
    pub deferred: u64,
    pub restricted: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestActivitySummary {
    pub started_at_unix: i64,
    pub sampled_at_unix: i64,
    pub breaker_state: PersistedBreakerState,
    pub server_not_before_unix: Option<i64>,
    pub clock_discontinuity: Option<String>,
    pub categories: Vec<CategoryCounts>,
}

#[derive(Clone, Debug)]
pub struct RequestActivity {
    started_at_unix: i64,
    counts: [[u64; 5]; 4],
}

impl RequestActivity {
    pub fn new(started_at_unix: i64) -> Self {
        Self {
            started_at_unix,
            counts: [[0; 5]; 4],
        }
    }

    pub fn record_logical(&mut self, cat: ActivityCategory) {
        self.counts[cat as usize][0] = self.counts[cat as usize][0].saturating_add(1);
    }

    pub fn record_wire_attempt(&mut self, cat: ActivityCategory) {
        self.counts[cat as usize][1] = self.counts[cat as usize][1].saturating_add(1);
    }

    pub fn record_usable(&mut self, cat: ActivityCategory) {
        self.counts[cat as usize][2] = self.counts[cat as usize][2].saturating_add(1);
    }

    pub fn record_deferred(&mut self, cat: ActivityCategory) {
        self.counts[cat as usize][3] = self.counts[cat as usize][3].saturating_add(1);
    }

    pub fn record_restricted(&mut self, cat: ActivityCategory) {
        self.counts[cat as usize][4] = self.counts[cat as usize][4].saturating_add(1);
    }

    pub fn summary(&self, now_unix: i64, gate: &TrafficGateState) -> RequestActivitySummary {
        let categories = CATEGORY_NAMES
            .iter()
            .enumerate()
            .map(|(i, name)| CategoryCounts {
                category: (*name).to_owned(),
                logical: self.counts[i][0],
                wire_attempts: self.counts[i][1],
                usable: self.counts[i][2],
                deferred: self.counts[i][3],
                restricted: self.counts[i][4],
            })
            .collect();
        let summary = RequestActivitySummary {
            started_at_unix: self.started_at_unix,
            sampled_at_unix: now_unix,
            breaker_state: gate.breaker.state.into(),
            server_not_before_unix: (gate.server_not_before_unix > now_unix)
                .then_some(gate.server_not_before_unix),
            clock_discontinuity: gate.clock_discontinuity.clone(),
            categories,
        };
        debug_assert!(
            serde_json::to_vec(&summary)
                .map(|b| b.len() <= MAX_REQUEST_ACTIVITY_BYTES)
                .unwrap_or(false)
        );
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaker_escalates_15s_to_90s_and_restricts_half_open_probe_to_safe_reads() {
        let b0 = Breaker::new();
        let b1 = apply_breaker_event(b0, BreakerEvent::Outage, 1_000, 1, None, true, false, 0);
        assert_eq!(b1.state, BreakerState::Suspect);
        assert_eq!(b1.strikes, 1);

        let b2 = apply_breaker_event(b1, BreakerEvent::Outage, 5_000, 2, None, true, false, 3);
        assert_eq!(b2.state, BreakerState::Open);
        assert_eq!(b2.strikes, 2);
        assert_eq!(b2.until_ms, 5_000 + 18_000);

        assert!(!claim_probe(b2, 30_000, 7, false).won);

        let safe_claim = claim_probe(b2, 30_000, 7, true);
        assert!(safe_claim.won);
        assert_eq!(safe_claim.breaker.state, BreakerState::HalfOpen);
        assert!(!claim_probe(safe_claim.breaker, 30_000, 8, true).won);

        let b3 = apply_breaker_event(
            safe_claim.breaker,
            BreakerEvent::ServiceUnavailable,
            31_000,
            3,
            Some(7),
            true,
            false,
            5,
        );
        assert_eq!(b3.state, BreakerState::Open);
        assert_eq!(b3.strikes, 3);
        assert_eq!(b3.until_ms, 31_000 + 35_000);

        let claim2 = claim_probe(b3, 100_000, 9, true);
        let closed = apply_breaker_event(
            claim2.breaker,
            BreakerEvent::Success,
            101_000,
            4,
            Some(9),
            true,
            false,
            0,
        );
        assert_eq!(closed.state, BreakerState::Closed);
        assert_eq!(closed.strikes, 0);
    }

    #[test]
    fn github_403_distinguishes_rate_limit_from_permission_denied() {
        let now = 1_700_000_000;
        let rl_headers = TrafficResponseHeaders {
            retry_after: None,
            ratelimit_remaining: Some("0".into()),
            ratelimit_reset: Some(format!("{}", now + 120)),
        };
        let rl = classify_http_response(TrafficProfile::Github, 403, &rl_headers, b"{}", now);
        assert_eq!(rl.breaker_event, BreakerEvent::Neutral);
        assert_eq!(rl.restriction.as_ref().unwrap().not_before_unix, now + 120);

        let perm_headers = TrafficResponseHeaders {
            retry_after: None,
            ratelimit_remaining: Some("4999".into()),
            ratelimit_reset: None,
        };
        let perm = classify_http_response(
            TrafficProfile::Github,
            403,
            &perm_headers,
            br#"{"message":"Resource not accessible by integration"}"#,
            now,
        );
        assert_eq!(perm.breaker_event, BreakerEvent::Neutral);
        assert!(perm.restriction.is_none());
    }

    #[test]
    fn imf_fixdate_and_clock_backward_never_shorten_restriction() {
        assert_eq!(
            parse_imf_fixdate("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        let mut gate = TrafficGateState::from_persisted(
            Breaker::new(),
            2_000,
            Some("http_429".into()),
            0,
            1_900,
            10_000,
        );
        let defer = gate.check_dispatch_deferral(false, 1_400, 10_000);
        assert!(defer.is_some());
        assert!(defer.unwrap().0 >= 100);
        assert!(gate.clock_discontinuity.is_some());
    }

    #[test]
    fn request_activity_stays_well_under_10kib() {
        let mut act = RequestActivity::new(1_700_000_000);
        act.record_logical(ActivityCategory::Mutation);
        act.record_wire_attempt(ActivityCategory::Mutation);
        act.record_usable(ActivityCategory::Mutation);
        let gate = TrafficGateState::from_persisted(Breaker::new(), 0, None, 0, 1_700_000_010, 500);
        let bytes = serde_json::to_vec(&act.summary(1_700_000_010, &gate)).unwrap();
        assert!(bytes.len() < MAX_REQUEST_ACTIVITY_BYTES);
    }

    #[test]
    fn restart_rebases_breaker_deadline_and_converts_abandoned_half_open() {
        let first = apply_breaker_event(
            Breaker::new(),
            BreakerEvent::Outage,
            86_400_000,
            1,
            None,
            true,
            false,
            0,
        );
        let open = apply_breaker_event(
            first,
            BreakerEvent::Outage,
            86_401_000,
            2,
            None,
            true,
            false,
            0,
        );
        let restored = deserialize_breaker(&serialize_breaker(&open).unwrap()).unwrap();
        let mut gate = TrafficGateState::from_persisted(restored, 0, None, 0, 1_700_000_000, 0);
        assert_eq!(
            gate.check_dispatch_deferral(true, 1_700_000_091, 91_000),
            None
        );

        let half = claim_probe(open, 86_500_000, 99, true).breaker;
        let restored_half = deserialize_breaker(&serialize_breaker(&half).unwrap()).unwrap();
        let gate_half =
            TrafficGateState::from_persisted(restored_half, 0, None, 0, 1_700_000_000, 0);
        assert_eq!(gate_half.breaker.state, BreakerState::Open);
        assert!(gate_half.breaker.owner.is_none());
        assert_eq!(gate_half.breaker.until_ms, BASE_OPEN_SECONDS * 1_000);
    }

    #[test]
    fn github_403_and_429_take_max_of_reset_and_retry_after() {
        assert_eq!(
            classify_github_403_pure(true, Some(1010), Some(1120), false, 1000),
            Github403Decision::PrimaryRateLimit(1120)
        );
        assert_eq!(
            classify_github_403_pure(true, Some(1200), Some(1120), false, 1000),
            Github403Decision::PrimaryRateLimit(1200)
        );
        let headers = TrafficResponseHeaders {
            retry_after: None,
            ratelimit_remaining: Some("0".into()),
            ratelimit_reset: Some("1120".into()),
        };
        let obs = classify_http_response(TrafficProfile::Github, 429, &headers, b"{}", 1000);
        assert_eq!(obs.restriction.unwrap().not_before_unix, 1120);
        assert_eq!(classify_429_pure(true, true, Some(999), None, 1000), 1030);
    }

    #[test]
    fn pre_wire_mutation_gate_enforces_spacing_and_clock_discontinuity() {
        let mut gate =
            TrafficGateState::from_persisted(Breaker::new(), 0, None, 500, 1_700_000_000, 1_000);
        gate.last_dispatch_mono_ms = Some(1_050);
        let (rem, reason) = gate
            .check_pre_wire_mutation_gate(1_700_000_000, 1_200, 1_000)
            .unwrap();
        assert_eq!(reason, "min_spacing");
        assert!(rem >= 1);
        assert!(
            gate.check_pre_wire_mutation_gate(1_700_000_000, 1_550, 1_000)
                .is_none()
        );

        gate.clock_discontinuity = Some("wall_clock_backward_60s".into());
        let (_crem, clk_reason) = gate
            .check_pre_wire_mutation_gate(1_700_000_000, 2_000, 1_000)
            .unwrap();
        assert!(clk_reason.starts_with("clock_discontinuity"));
    }

    #[test]
    fn github_403_secondary_retry_after_enforces_now_plus_one_floor() {
        assert_eq!(
            classify_github_403_pure(false, None, Some(1000), false, 1000),
            Github403Decision::SecondaryRateLimit(1001)
        );
        assert_eq!(
            classify_github_403_pure(false, None, Some(900), false, 1000),
            Github403Decision::SecondaryRateLimit(1001)
        );
        assert_eq!(
            classify_github_403_pure(false, None, Some(1050), false, 1000),
            Github403Decision::SecondaryRateLimit(1050)
        );
    }
}
