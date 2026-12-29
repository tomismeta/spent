#![forbid(unsafe_code)]

use crate::json_strict::decode_strict_object;
use crate::os::{peer_credentials, poll_fd_ready};
use crate::policy_core::{
    IpcCallKindCore, IpcPrefaceCodeCore, IpcPrefaceDecision, PostSubmitOutcome,
    classify_post_submit_loss, classify_preface_decision,
};
use crate::work::WorkDisposition;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const PROTOCOL_MAGIC: &[u8; 4] = b"SPNT";
const PROTOCOL_VERSION: u8 = 4;
pub const CONTRACT_VERSION: u8 = 1;

pub const DEFAULT_IPC_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_WAIT_SECS: u64 = 30;
pub const MAX_WAIT_SECS: u64 = 120;
pub const MIN_LIST_LIMIT: usize = 1;
pub const MAX_LIST_LIMIT: usize = 200;
pub const MAX_IPC_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_PROTOCOL_FRAME_BYTES: usize = MAX_IPC_REQUEST_BYTES;
pub const MAX_IPC_REPLY_BYTES: usize = 1536 * 1024;
pub const REQUEST_MAGIC: [u8; 4] = *b"SPRQ";
pub const REPLY_MAGIC: [u8; 4] = *b"SPRP";
pub const PREFACE_BYTES: usize = 10;
pub const REQUEST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
pub const UNCERTAIN_DIRECTIVE: &str = "Execution may have occurred. Do not resend the write, change keys, or switch routes/providers.";

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionCode {
    Ready = 0,
    ConnectionLimit = 1,
    ShuttingDown = 2,
    Unauthorized = 3,
    PeerAuthFailed = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerPreface {
    Ready { max_request_bytes: usize },
    Rejected(AdmissionCode),
}

#[derive(Debug)]
pub enum FrameError {
    Timeout,
    Closed,
    InvalidLength { length: usize, limit: usize },
    ProtocolMismatch,
    UnsupportedProtocolVersion { found: u8, expected: u8 },
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("ipc frame deadline exceeded"),
            Self::Closed => f.write_str("ipc connection closed"),
            Self::InvalidLength { length, limit } => {
                write!(f, "ipc frame size {length} out of bounds (1..={limit})")
            }
            Self::ProtocolMismatch => f.write_str("invalid protocol magic"),
            Self::UnsupportedProtocolVersion { found, expected } => {
                write!(
                    f,
                    "unsupported protocol version: expected {expected}, found {found}"
                )
            }
            Self::Io(e) => write!(f, "ipc io error: {e}"),
        }
    }
}

pub fn encode_server_preface(code: AdmissionCode, max_request_bytes: u32) -> [u8; PREFACE_BYTES] {
    let mut out = [0u8; PREFACE_BYTES];
    out[0..4].copy_from_slice(PROTOCOL_MAGIC);
    out[4] = PROTOCOL_VERSION;
    out[5] = code as u8;
    let limit = if code == AdmissionCode::Ready {
        max_request_bytes
    } else {
        0
    };
    out[6..10].copy_from_slice(&limit.to_be_bytes());
    out
}

pub fn decode_server_preface(raw: [u8; PREFACE_BYTES]) -> Result<ServerPreface, FrameError> {
    if raw[0..4] != *PROTOCOL_MAGIC {
        return Err(FrameError::ProtocolMismatch);
    }
    if raw[4] != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedProtocolVersion {
            found: raw[4],
            expected: PROTOCOL_VERSION,
        });
    }
    let limit = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]) as usize;
    let code = match raw[5] {
        0 => AdmissionCode::Ready,
        1 => AdmissionCode::ConnectionLimit,
        2 => AdmissionCode::ShuttingDown,
        3 => AdmissionCode::Unauthorized,
        4 => AdmissionCode::PeerAuthFailed,
        _ => return Err(FrameError::ProtocolMismatch),
    };
    match code {
        AdmissionCode::Ready => {
            if limit == 0 || limit > MAX_IPC_REQUEST_BYTES {
                return Err(FrameError::ProtocolMismatch);
            }
            Ok(ServerPreface::Ready {
                max_request_bytes: limit,
            })
        }
        other => {
            if limit != 0 {
                return Err(FrameError::ProtocolMismatch);
            }
            Ok(ServerPreface::Rejected(other))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextAction {
    Done,
    Inspect,
    RetrySameRequest,
    FixInput,
    OperatorRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentListScope {
    Works,
    UnresolvedWorks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminListScope {
    Works,
    UnresolvedWorks,
    PendingApprovals,
    NeedsAction,
}

#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    Capabilities,
    Call {
        route: String,
        work_key: Option<String>,
        params_json: String,
        wait_secs: u64,
    },
    Withdraw {
        work_key: String,
        approval_ref: String,
    },
    InspectWork {
        work_key: String,
    },
    List {
        route: Option<String>,
        since_unix: Option<i64>,
        limit: Option<usize>,
        cursor: Option<String>,
        scope: AgentListScope,
    },
}

#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminRequest {
    Health,
    InspectWork {
        work_key: String,
        cursor: Option<String>,
    },
    InspectApproval {
        approval_ref: String,
    },
    List {
        route: Option<String>,
        since_unix: Option<i64>,
        limit: Option<usize>,
        cursor: Option<String>,
        scope: AdminListScope,
    },
    Approve {
        approval_ref: String,
        confirm: bool,
        wait_secs: u64,
    },
    Deny {
        approval_ref: String,
        reason: String,
    },
    Pause {
        reason: Option<String>,
    },
    Resume,
    ResolveLookup {
        attempt_ref: String,
    },
    ResolveExecuted {
        attempt_ref: String,
        reason: String,
        execution_id: Option<String>,
        confirm: bool,
    },
    ResolveNotExecuted {
        attempt_ref: String,
        reason: String,
        close: bool,
        confirm: bool,
    },
    ResolveClose {
        attempt_ref: String,
        reason: String,
        confirm: bool,
    },
    ResolveReplace {
        attempt_ref: String,
        params_json: String,
        confirm: bool,
        wait_secs: u64,
    },
}

pub const fn exit_code_for_disposition(disposition: WorkDisposition) -> u8 {
    match disposition {
        WorkDisposition::ExecutionConfirmed | WorkDisposition::HttpSuccessValidated => 0,
        WorkDisposition::InFlight => 2,
        WorkDisposition::HttpRefusalValidated
        | WorkDisposition::NotExecutedClosed
        | WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit => 3,
        WorkDisposition::OutcomeUnknown | WorkDisposition::Disputed => 4,
        WorkDisposition::Unseen | WorkDisposition::Eligible => 0,
    }
}

pub const fn next_action_for_disposition(disposition: WorkDisposition) -> NextAction {
    match disposition {
        WorkDisposition::ExecutionConfirmed
        | WorkDisposition::HttpSuccessValidated
        | WorkDisposition::HttpRefusalValidated
        | WorkDisposition::NotExecutedClosed => NextAction::Done,
        WorkDisposition::InFlight => NextAction::Inspect,
        WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit
        | WorkDisposition::OutcomeUnknown
        | WorkDisposition::Disputed => NextAction::OperatorRequired,
        WorkDisposition::Unseen | WorkDisposition::Eligible => NextAction::RetrySameRequest,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcError {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcResponse {
    pub contract_version: u8,
    pub exit_code: u8,
    pub next: NextAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub fn normalize_traffic_error_code(code: &str) -> &str {
    match code {
        "http_429"
        | "github_primary_rate_limit"
        | "github_secondary_rate_limit"
        | "http_502_retry_after"
        | "http_503_retry_after"
        | "http_504_retry_after"
        | "server_restriction"
        | "traffic_restricted" => "traffic_restricted",
        "circuit_breaker_open"
        | "circuit_breaker_half_open_probe_in_flight"
        | "circuit_breaker_probe_busy" => "circuit_breaker_open",
        "clock_discontinuity_invalid_wall_clock" => "clock_discontinuity",
        other => other,
    }
}

impl IpcResponse {
    pub fn error_code(&self) -> Option<&str> {
        self.error.as_ref().map(|e| e.code.as_str())
    }

    pub fn error_message(&self) -> Option<&str> {
        self.error.as_ref().map(|e| e.message.as_str())
    }

    pub fn ok(data: Value) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 0,
            next: NextAction::Done,
            error: None,
            retry_after: None,
            data: Some(data),
        }
    }

    pub fn ok_with_next(next: NextAction, data: Value) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 0,
            next,
            error: None,
            retry_after: None,
            data: Some(data),
        }
    }

    pub fn local_error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::local_error_with_data(code, message, None)
    }

    pub fn local_error_with_data(
        code: impl Into<String>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 1,
            next: NextAction::FixInput,
            error: Some(IpcError {
                code: code.into(),
                message: message.into(),
            }),
            retry_after: None,
            data,
        }
    }

    pub fn deferred(
        code: impl Into<String>,
        next: NextAction,
        retry_after: Option<u64>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let raw_code = code.into();
        let norm_code = normalize_traffic_error_code(&raw_code).to_owned();
        if norm_code == "clock_discontinuity" {
            return Self::refused(norm_code, message, data);
        }
        let effective_next = match norm_code.as_str() {
            "paused"
            | "unbound"
            | "max_work_keys_reached"
            | "max_unresolved_attempts_reached"
            | "insufficient_free_disk_reserve" => NextAction::OperatorRequired,
            _ => next,
        };
        let effective_ra = if effective_next == NextAction::RetrySameRequest {
            Some(retry_after.unwrap_or(1).max(1))
        } else {
            None
        };
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 2,
            next: effective_next,
            error: Some(IpcError {
                code: norm_code,
                message: message.into(),
            }),
            retry_after: effective_ra,
            data,
        }
    }

    pub fn pending(
        code: impl Into<String>,
        retry_after: u64,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let raw_code = code.into();
        let norm_code = normalize_traffic_error_code(&raw_code).to_owned();
        if norm_code == "clock_discontinuity" {
            return Self::refused(norm_code, message, data);
        }
        let (next, ra) = match norm_code.as_str() {
            "in_flight" | "reconciliation_in_progress" | "approval_pending" | "aborted_local" => {
                (NextAction::Inspect, None)
            }
            "paused"
            | "unbound"
            | "max_work_keys_reached"
            | "max_unresolved_attempts_reached"
            | "insufficient_free_disk_reserve" => (NextAction::OperatorRequired, None),
            _ => (NextAction::RetrySameRequest, Some(retry_after.max(1))),
        };
        Self::deferred(norm_code, next, ra, message, data)
    }

    pub fn refused(
        code: impl Into<String>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let code_s = code.into();
        let next = match code_s.as_str() {
            "approval_denied" | "approval_withdrawn" | "upstream_refused" | "work_closed" => {
                NextAction::Done
            }
            "invalid_request"
            | "unknown_route"
            | "frame_too_large"
            | "response_too_large"
            | "not_found"
            | "work_binding_conflict"
            | "approval_not_found" => NextAction::FixInput,
            "live_sender_active"
            | "reconciliation_in_progress"
            | "approval_expired"
            | "approval_invalidated"
            | "approval_consumed"
            | "withdraw_refused" => NextAction::Inspect,
            _ => NextAction::OperatorRequired,
        };
        Self::refused_with_next(code_s, next, message, data)
    }

    pub fn refused_with_next(
        code: impl Into<String>,
        next: NextAction,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 3,
            next,
            error: Some(IpcError {
                code: code.into(),
                message: message.into(),
            }),
            retry_after: None,
            data,
        }
    }

    pub fn uncertain(
        code: impl Into<String>,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let code_s = code.into();
        let raw_msg = message.into();
        let full_msg = if raw_msg.contains(UNCERTAIN_DIRECTIVE) {
            raw_msg
        } else if raw_msg.trim().is_empty() {
            UNCERTAIN_DIRECTIVE.to_owned()
        } else {
            format!("{raw_msg} {UNCERTAIN_DIRECTIVE}")
        };
        let next = if matches!(
            code_s.as_str(),
            "uncertain_after_submission" | "admin_reply_lost"
        ) {
            NextAction::Inspect
        } else {
            NextAction::OperatorRequired
        };
        Self {
            contract_version: CONTRACT_VERSION,
            exit_code: 4,
            next,
            error: Some(IpcError {
                code: code_s,
                message: full_msg,
            }),
            retry_after: None,
            data,
        }
    }
}

struct NonBlockingGuard<'a>(&'a mut UnixStream);

impl<'a> NonBlockingGuard<'a> {
    fn enter(stream: &'a mut UnixStream) -> Result<Self, FrameError> {
        stream.set_nonblocking(true).map_err(FrameError::Io)?;
        Ok(Self(stream))
    }
}

impl Drop for NonBlockingGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.set_nonblocking(false);
    }
}

pub(crate) fn read_exact_nb(
    stream: &mut UnixStream,
    dst: &mut [u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    let mut offset = 0;
    while offset < dst.len() {
        match stream.read(&mut dst[offset..]) {
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => {
                offset += n;
                if offset < dst.len() && Instant::now() >= deadline {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(FrameError::Timeout);
                };
                if rem.is_zero() {
                    return Err(FrameError::Timeout);
                }
                let rem_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                if !poll_fd_ready(stream.as_fd(), false, rem_ms).map_err(FrameError::Io)?
                    && Instant::now() >= deadline
                {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(())
}

pub(crate) fn write_all_nb(
    stream: &mut UnixStream,
    src: &[u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    let mut offset = 0;
    while offset < src.len() {
        match stream.write(&src[offset..]) {
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => {
                offset += n;
                if offset < src.len() && Instant::now() >= deadline {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(FrameError::Timeout);
                };
                if rem.is_zero() {
                    return Err(FrameError::Timeout);
                }
                let rem_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                if !poll_fd_ready(stream.as_fd(), true, rem_ms).map_err(FrameError::Io)?
                    && Instant::now() >= deadline
                {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(())
}

pub fn read_exact_until(
    stream: &mut UnixStream,
    dst: &mut [u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    read_exact_nb(nb.0, dst, deadline)
}

#[cfg(test)]
pub fn write_all_until(
    stream: &mut UnixStream,
    src: &[u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    write_all_nb(nb.0, src, deadline)
}

pub(crate) fn read_preface_nb(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<ServerPreface, FrameError> {
    let mut raw = [0u8; PREFACE_BYTES];
    read_exact_nb(stream, &mut raw, deadline)?;
    decode_server_preface(raw)
}

pub fn read_preface(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<ServerPreface, FrameError> {
    let mut raw = [0u8; PREFACE_BYTES];
    read_exact_until(stream, &mut raw, deadline)?;
    decode_server_preface(raw)
}

fn read_tagged_frame_nb(
    stream: &mut UnixStream,
    expected_magic: [u8; 4],
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    let mut stack = [0u8; 4096];
    let first_n = loop {
        match stream.read(&mut stack) {
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(FrameError::Timeout);
                };
                if rem.is_zero() {
                    return Err(FrameError::Timeout);
                }
                let rem_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                if !poll_fd_ready(stream.as_fd(), false, rem_ms).map_err(FrameError::Io)?
                    && Instant::now() >= deadline
                {
                    return Err(FrameError::Timeout);
                }
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    };

    let mut head = [0u8; 8];
    let have_body = if first_n >= 8 {
        head.copy_from_slice(&stack[..8]);
        first_n - 8
    } else {
        head[..first_n].copy_from_slice(&stack[..first_n]);
        read_exact_nb(stream, &mut head[first_n..], deadline)?;
        0
    };

    if head[0..4] != expected_magic {
        return Err(FrameError::ProtocolMismatch);
    }
    let len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if len == 0 || len > max_bytes {
        return Err(FrameError::InvalidLength {
            length: len,
            limit: max_bytes,
        });
    }
    if have_body >= len {
        return Ok(stack[8..8 + len].to_vec());
    }
    let mut buf = vec![0u8; len];
    if have_body > 0 {
        buf[..have_body].copy_from_slice(&stack[8..8 + have_body]);
    }
    read_exact_nb(stream, &mut buf[have_body..], deadline)?;
    Ok(buf)
}

fn write_tagged_frame_nb(
    stream: &mut UnixStream,
    magic: [u8; 4],
    payload: &[u8],
    max_bytes: usize,
    deadline: Instant,
) -> Result<(), FrameError> {
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(FrameError::InvalidLength {
            length: payload.len(),
            limit: max_bytes,
        });
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| FrameError::InvalidLength {
            length: payload.len(),
            limit: max_bytes,
        })?
        .to_be_bytes();
    let mut framed = Vec::with_capacity(8 + payload.len());
    framed.extend_from_slice(&magic);
    framed.extend_from_slice(&len);
    framed.extend_from_slice(payload);
    write_all_nb(stream, &framed, deadline)
}

pub(crate) fn read_request_frame_nb(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    read_tagged_frame_nb(stream, REQUEST_MAGIC, max_bytes, deadline)
}

pub(crate) fn write_request_frame_nb(
    stream: &mut UnixStream,
    payload: &[u8],
    max_bytes: usize,
    deadline: Instant,
) -> Result<(), FrameError> {
    write_tagged_frame_nb(stream, REQUEST_MAGIC, payload, max_bytes, deadline)
}

pub(crate) fn read_reply_frame_nb(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    read_tagged_frame_nb(stream, REPLY_MAGIC, max_bytes, deadline)
}

#[cfg(test)]
pub fn read_request_frame(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    read_request_frame_nb(nb.0, max_bytes, deadline)
}

pub fn write_request_frame(
    stream: &mut UnixStream,
    payload: &[u8],
    max_bytes: usize,
    deadline: Instant,
) -> Result<(), FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    write_request_frame_nb(nb.0, payload, max_bytes, deadline)
}

pub fn read_frame_until(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    read_reply_frame_nb(nb.0, max_bytes, deadline)
}

pub fn read_frame(stream: &mut UnixStream, max_bytes: usize) -> Result<Vec<u8>, String> {
    read_frame_until(
        stream,
        max_bytes,
        Instant::now() + Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS),
    )
    .map_err(|e| e.to_string())
}

struct CappedWriter {
    buf: Vec<u8>,
    cap: usize,
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.cap {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "ipc reply exceeded ceiling",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_bounded_with_prefix(
    resp: &IpcResponse,
    cap: usize,
    prefix_len: usize,
) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(prefix_len + cap.min(4096));
    buf.resize(prefix_len, 0);
    let mut writer = CappedWriter {
        buf,
        cap: prefix_len.saturating_add(cap),
    };
    serde_json::to_writer(&mut writer, resp).ok()?;
    Some(writer.buf)
}

fn serialize_bounded(resp: &IpcResponse, cap: usize) -> Option<Vec<u8>> {
    serialize_bounded_with_prefix(resp, cap, 0)
}

pub(crate) fn encode_reply_framed_bounded(resp: &IpcResponse, max_reply_bytes: usize) -> Vec<u8> {
    let mut framed = if let Some(buf) = serialize_bounded_with_prefix(resp, max_reply_bytes, 8) {
        buf
    } else {
        let fallback = build_overflow_fallback(resp);
        if let Some(buf) = serialize_bounded_with_prefix(&fallback, max_reply_bytes, 8) {
            buf
        } else {
            let payload = encode_reply_bounded(resp, max_reply_bytes);
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&REPLY_MAGIC);
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&payload);
            return out;
        }
    };
    let payload_len = (framed.len() - 8) as u32;
    framed[0..4].copy_from_slice(&REPLY_MAGIC);
    framed[4..8].copy_from_slice(&payload_len.to_be_bytes());
    framed
}

pub fn encode_reply_bounded(resp: &IpcResponse, max_reply_bytes: usize) -> Vec<u8> {
    if let Some(bytes) = serialize_bounded(resp, max_reply_bytes) {
        return bytes;
    }

    let fallback = build_overflow_fallback(resp);
    if let Some(bytes) = serialize_bounded(&fallback, max_reply_bytes) {
        return bytes;
    }

    let is_oversize_read =
        resp.exit_code == 0 && resp.data.as_ref().and_then(|d| d.get("body")).is_some();
    let minimal = if is_oversize_read {
        IpcResponse::refused(
            "response_too_large",
            "serialized read response exceeded IPC reply limit",
            None,
        )
    } else {
        let mut recovery = serde_json::Map::new();
        if let Some(Value::Object(map)) = &resp.data {
            for k in [
                "work_key",
                "approval_ref",
                "attempt_ref",
                "revision",
                "disposition",
                "replayed",
            ] {
                if let Some(v) = map.get(k) {
                    recovery.insert(k.into(), v.clone());
                }
            }
        }
        recovery.insert("data_omitted".into(), Value::Bool(true));
        recovery.insert("omission_reason".into(), json!("ipc_reply_limit"));
        IpcResponse {
            contract_version: CONTRACT_VERSION,
            exit_code: resp.exit_code,
            next: resp.next,
            error: resp.error.as_ref().map(|e| IpcError {
                code: e.code.clone(),
                message: e.message.chars().take(128).collect(),
            }),
            retry_after: resp.retry_after,
            data: Some(Value::Object(recovery)),
        }
    };
    serialize_bounded(&minimal, max_reply_bytes).unwrap_or_else(|| {
        let next_s = match resp.next {
            NextAction::Done => "done",
            NextAction::Inspect => "inspect",
            NextAction::RetrySameRequest => "retry_same_request",
            NextAction::FixInput => "fix_input",
            NextAction::OperatorRequired => "operator_required",
        };
        let retry_field = if resp.next == NextAction::RetrySameRequest {
            format!(",\"retry_after\":{}", resp.retry_after.unwrap_or(1).max(1))
        } else {
            String::new()
        };
        if is_oversize_read {
            br#"{"contract_version":1,"exit_code":3,"next":"fix_input","error":{"code":"response_too_large","message":"reply exceeded IPC limit"}}"#.to_vec()
        } else if resp.exit_code == 0 {
            format!(
                "{{\"contract_version\":1,\"exit_code\":0,\"next\":\"{next_s}\"{retry_field},\"data\":{{\"data_omitted\":true,\"omission_reason\":\"ipc_reply_limit\"}}}}"
            )
            .into_bytes()
        } else {
            let code = resp
                .error_code()
                .filter(|c| c.len() <= 48 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .unwrap_or("response_too_large");
            format!(
                "{{\"contract_version\":1,\"exit_code\":{},\"next\":\"{next_s}\"{retry_field},\"error\":{{\"code\":\"{code}\",\"message\":\"reply exceeded IPC limit\"}},\"data\":{{\"data_omitted\":true,\"omission_reason\":\"ipc_reply_limit\"}}}}",
                resp.exit_code.min(4)
            )
            .into_bytes()
        }
    })
}

fn build_overflow_fallback(resp: &IpcResponse) -> IpcResponse {
    if resp.exit_code == 0
        && let Some(data) = &resp.data
    {
        if data.get("body").is_some() {
            let http_status = data.get("http_status").cloned();
            return IpcResponse::refused(
                "response_too_large",
                "serialized read response exceeded IPC reply limit",
                http_status.map(|s| json!({ "http_status": s })),
            );
        }
        if data.get("approval_ref").is_some() && data.get("state").is_some() {
            let mut out = serde_json::Map::new();
            for key in [
                "approval_ref",
                "state",
                "work_key",
                "route",
                "caller_uid",
                "revision",
                "created_at_unix",
                "expires_at_unix",
            ] {
                if let Some(v) = data.get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            if let Some(att) = data.get("attempt").and_then(Value::as_object) {
                let mut narrow = serde_json::Map::new();
                for k in [
                    "attempt_ref",
                    "state",
                    "disposition",
                    "execution_id",
                    "execution_source",
                ] {
                    if let Some(v) = att.get(k) {
                        narrow.insert(k.into(), v.clone());
                    }
                }
                if att.get("receipt").is_some_and(|r| !r.is_null()) {
                    narrow.insert("receipt_omitted".into(), Value::Bool(true));
                }
                out.insert("attempt".into(), Value::Object(narrow));
            }
            out.insert("fields_omitted".into(), Value::Bool(true));
            out.insert("omission_reason".into(), json!("ipc_reply_limit"));
            return IpcResponse {
                contract_version: CONTRACT_VERSION,
                exit_code: 0,
                next: resp.next,
                error: None,
                retry_after: None,
                data: Some(Value::Object(out)),
            };
        }
        if data.get("work_key").is_some() && data.get("attempt_ref").is_some() {
            let mut out = serde_json::Map::new();
            for key in [
                "work_key",
                "attempt_ref",
                "revision",
                "disposition",
                "execution_id",
                "execution_source",
                "replayed",
                "approval_ref",
            ] {
                if let Some(v) = data.get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            out.insert("receipt_omitted".into(), Value::Bool(true));
            out.insert("omission_reason".into(), json!("ipc_reply_limit"));
            return IpcResponse {
                contract_version: CONTRACT_VERSION,
                exit_code: 0,
                next: resp.next,
                error: None,
                retry_after: None,
                data: Some(Value::Object(out)),
            };
        }
        if let Some(att) = data.get("attempt").and_then(Value::as_object) {
            let mut narrow = att.clone();
            narrow.remove("receipt");
            narrow.remove("evidence");
            return IpcResponse {
                contract_version: CONTRACT_VERSION,
                exit_code: 0,
                next: resp.next,
                error: None,
                retry_after: None,
                data: Some(json!({
                    "attempt": narrow,
                    "receipt_omitted": true,
                    "omission_reason": "ipc_reply_limit",
                })),
            };
        }
        if let Some(work) = data.get("work").and_then(Value::as_object) {
            let attempts_arr = work.get("attempts").and_then(Value::as_array);
            let attempt_refs: Vec<Value> = attempts_arr
                .map(|arr| {
                    arr.iter()
                        .filter_map(|a| a.get("attempt_ref").cloned())
                        .collect()
                })
                .unwrap_or_default();
            let latest_attempt = attempts_arr.and_then(|arr| arr.last()).map(|last| {
                let mut m = serde_json::Map::new();
                for k in [
                    "attempt_ref",
                    "revision",
                    "state",
                    "execution_id",
                    "execution_source",
                ] {
                    if let Some(v) = last.get(k) {
                        m.insert(k.into(), v.clone());
                    }
                }
                if last.get("receipt").is_some_and(|r| !r.is_null()) {
                    m.insert("receipt_omitted".into(), Value::Bool(true));
                }
                Value::Object(m)
            });
            let mut summary = serde_json::Map::new();
            for k in [
                "work_key",
                "route",
                "revision",
                "disposition",
                "next",
                "caller_uid",
                "has_more_evidence",
            ] {
                if let Some(v) = work.get(k) {
                    summary.insert(k.into(), v.clone());
                }
            }
            summary.insert("attempt_refs".into(), Value::Array(attempt_refs));
            if let Some(latest) = latest_attempt {
                summary.insert("latest_attempt".into(), latest);
            }
            let mut outer = serde_json::Map::new();
            if let Some(wk) = data.get("work_key") {
                outer.insert("work_key".into(), wk.clone());
            }
            outer.insert("work".into(), Value::Object(summary));
            if let Some(ap) = data.get("approval") {
                outer.insert("approval".into(), ap.clone());
            }
            outer.insert("fields_omitted".into(), Value::Bool(true));
            outer.insert("omission_reason".into(), json!("ipc_reply_limit"));
            return IpcResponse {
                contract_version: CONTRACT_VERSION,
                exit_code: 0,
                next: resp.next,
                error: None,
                retry_after: None,
                data: Some(Value::Object(outer)),
            };
        }
        if data.get("items").is_some() {
            let mut outer = serde_json::Map::new();
            outer.insert("items_omitted".into(), Value::Bool(true));
            outer.insert("omission_reason".into(), json!("ipc_reply_limit"));
            if let Some(auth) = data.get("authority") {
                outer.insert("authority".into(), auth.clone());
            }
            return IpcResponse::refused(
                "response_too_large",
                "list response exceeded IPC reply limit; retry with a smaller --limit",
                Some(Value::Object(outer)),
            );
        }
    }

    let mut recovery = serde_json::Map::new();
    if let Some(Value::Object(map)) = &resp.data {
        for k in [
            "work_key",
            "approval_ref",
            "attempt_ref",
            "revision",
            "disposition",
            "replayed",
        ] {
            if let Some(v) = map.get(k) {
                recovery.insert(k.into(), v.clone());
            }
        }
    }
    recovery.insert("data_omitted".into(), Value::Bool(true));
    recovery.insert("omission_reason".into(), json!("ipc_reply_limit"));
    IpcResponse {
        contract_version: CONTRACT_VERSION,
        exit_code: resp.exit_code,
        next: resp.next,
        error: resp.error.clone(),
        retry_after: resp.retry_after,
        data: Some(Value::Object(recovery)),
    }
}

fn check_exact_keys(
    obj: &serde_json::Map<String, Value>,
    required: &[&str],
    allowed: &[&str],
) -> Result<(), String> {
    for &req in required {
        if !obj.contains_key(req) {
            return Err(format!("missing required IPC request field '{req}'"));
        }
    }
    for key in obj.keys() {
        if key != "op" && !allowed.contains(&key.as_str()) {
            return Err(format!("unknown IPC request field '{key}'"));
        }
    }
    Ok(())
}

pub fn decode_agent_request(raw: &[u8]) -> Result<AgentRequest, String> {
    let val = decode_strict_object(raw, None).map_err(|e| format!("bad agent JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "bad agent JSON: expected object".to_owned())?;
    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "bad agent JSON: missing string 'op'".to_owned())?;
    match op {
        "capabilities" => check_exact_keys(obj, &[], &[])?,
        "call" => check_exact_keys(
            obj,
            &["route", "work_key", "params_json", "wait_secs"],
            &["route", "work_key", "params_json", "wait_secs"],
        )?,
        "withdraw" => check_exact_keys(
            obj,
            &["work_key", "approval_ref"],
            &["work_key", "approval_ref"],
        )?,
        "inspect_work" => check_exact_keys(obj, &["work_key"], &["work_key"])?,
        "list" => check_exact_keys(
            obj,
            &["route", "since_unix", "limit", "cursor", "scope"],
            &["route", "since_unix", "limit", "cursor", "scope"],
        )?,
        other => return Err(format!("unknown agent op '{other}'")),
    }
    let req: AgentRequest =
        serde_json::from_value(val).map_err(|e| format!("bad agent JSON: {e}"))?;
    if let AgentRequest::Call { wait_secs, .. } = &req
        && *wait_secs > MAX_WAIT_SECS
    {
        return Err(format!(
            "wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"
        ));
    }
    Ok(req)
}

pub fn decode_admin_request(raw: &[u8]) -> Result<AdminRequest, String> {
    let val = decode_strict_object(raw, None).map_err(|e| format!("bad admin JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "bad admin JSON: expected object".to_owned())?;
    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "bad admin JSON: missing string 'op'".to_owned())?;
    match op {
        "health" | "resume" => check_exact_keys(obj, &[], &[])?,
        "inspect_work" => check_exact_keys(obj, &["work_key", "cursor"], &["work_key", "cursor"])?,
        "inspect_approval" => check_exact_keys(obj, &["approval_ref"], &["approval_ref"])?,
        "list" => check_exact_keys(
            obj,
            &["route", "since_unix", "limit", "cursor", "scope"],
            &["route", "since_unix", "limit", "cursor", "scope"],
        )?,
        "approve" => check_exact_keys(
            obj,
            &["approval_ref", "confirm", "wait_secs"],
            &["approval_ref", "confirm", "wait_secs"],
        )?,
        "deny" => check_exact_keys(
            obj,
            &["approval_ref", "reason"],
            &["approval_ref", "reason"],
        )?,
        "pause" => check_exact_keys(obj, &["reason"], &["reason"])?,
        "resolve_lookup" => check_exact_keys(obj, &["attempt_ref"], &["attempt_ref"])?,
        "resolve_executed" => check_exact_keys(
            obj,
            &["attempt_ref", "reason", "execution_id", "confirm"],
            &["attempt_ref", "reason", "execution_id", "confirm"],
        )?,
        "resolve_not_executed" => check_exact_keys(
            obj,
            &["attempt_ref", "reason", "close", "confirm"],
            &["attempt_ref", "reason", "close", "confirm"],
        )?,
        "resolve_close" => check_exact_keys(
            obj,
            &["attempt_ref", "reason", "confirm"],
            &["attempt_ref", "reason", "confirm"],
        )?,
        "resolve_replace" => check_exact_keys(
            obj,
            &["attempt_ref", "params_json", "confirm", "wait_secs"],
            &["attempt_ref", "params_json", "confirm", "wait_secs"],
        )?,
        other => return Err(format!("unknown admin op '{other}'")),
    }
    let req: AdminRequest =
        serde_json::from_value(val).map_err(|e| format!("bad admin JSON: {e}"))?;
    match &req {
        AdminRequest::Approve { wait_secs, .. }
        | AdminRequest::ResolveReplace { wait_secs, .. }
            if *wait_secs > MAX_WAIT_SECS =>
        {
            return Err(format!(
                "wait_secs {wait_secs} exceeds maximum {MAX_WAIT_SECS}"
            ));
        }
        _ => {}
    }
    Ok(req)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcCallKind {
    ReadOnly,
    AdminStateChange,
    WriteSubmission,
}

#[derive(Debug)]
pub enum ClientCallError {
    DaemonUnavailable(String),
    PermissionDenied(String),
    InvalidAuthorityPath(String),
    PreSubmission(String),
    ProtocolError(String),
    AdminReplyLost(String),
    PostSubmissionUncertain(String),
}

fn classify_connect_error(e: io::Error, socket_path: &Path) -> ClientCallError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => ClientCallError::PermissionDenied(format!(
            "permission denied connecting to {}: {e}",
            socket_path.display()
        )),
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::NotFound
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::TimedOut
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::Interrupted
        | io::ErrorKind::OutOfMemory => ClientCallError::DaemonUnavailable(format!(
            "daemon unavailable at {}: {e}",
            socket_path.display()
        )),
        _ => match e.raw_os_error() {
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::EAGAIN) => {
                ClientCallError::DaemonUnavailable(format!(
                    "transient OS resource error connecting to {}: {e}",
                    socket_path.display()
                ))
            }
            _ => ClientCallError::InvalidAuthorityPath(format!(
                "invalid authority socket {}: {e}",
                socket_path.display()
            )),
        },
    }
}

pub fn send_ipc_request<Req: Serialize>(
    socket_path: &Path,
    req: &Req,
    max_request_bytes: usize,
    read_timeout: Duration,
    call_kind: IpcCallKind,
) -> Result<IpcResponse, ClientCallError> {
    let client_limit = max_request_bytes.min(MAX_IPC_REQUEST_BYTES);
    let payload = serde_json::to_vec(req)
        .map_err(|e| ClientCallError::PreSubmission(format!("encode request: {e}")))?;
    if payload.len() > client_limit {
        return Err(ClientCallError::PreSubmission(format!(
            "request exceeds max frame size {client_limit}"
        )));
    }

    let sock_meta = std::fs::symlink_metadata(socket_path).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => ClientCallError::PermissionDenied(format!(
            "permission denied accessing {}: {e}",
            socket_path.display()
        )),
        io::ErrorKind::NotFound => ClientCallError::DaemonUnavailable(format!(
            "daemon unavailable at {}: {e}",
            socket_path.display()
        )),
        _ => ClientCallError::InvalidAuthorityPath(format!(
            "invalid socket path {}: {e}",
            socket_path.display()
        )),
    })?;
    if !sock_meta.file_type().is_socket() {
        return Err(ClientCallError::InvalidAuthorityPath(format!(
            "path {} is not a Unix domain socket",
            socket_path.display()
        )));
    }
    let sock_owner_uid = sock_meta.uid();

    let mut stream =
        UnixStream::connect(socket_path).map_err(|e| classify_connect_error(e, socket_path))?;
    let (peer_uid, _) = peer_credentials(&stream).map_err(|e| {
        ClientCallError::InvalidAuthorityPath(format!("cannot verify daemon peer credentials: {e}"))
    })?;
    if peer_uid != sock_owner_uid {
        return Err(ClientCallError::InvalidAuthorityPath(
            "daemon peer UID does not match socket owner UID".into(),
        ));
    }
    stream.set_nonblocking(true).map_err(|e| {
        ClientCallError::PreSubmission(format!("failed to configure IPC socket: {e}"))
    })?;

    let preface_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
    let preface_res = read_preface_nb(&mut stream, preface_deadline);
    let preface_core = match &preface_res {
        Ok(ServerPreface::Ready { .. }) => IpcPrefaceCodeCore::Ready,
        Ok(ServerPreface::Rejected(AdmissionCode::ConnectionLimit)) => {
            IpcPrefaceCodeCore::ConnectionLimit
        }
        Ok(ServerPreface::Rejected(AdmissionCode::ShuttingDown)) => {
            IpcPrefaceCodeCore::ShuttingDown
        }
        Ok(ServerPreface::Rejected(AdmissionCode::Unauthorized)) => {
            IpcPrefaceCodeCore::Unauthorized
        }
        Ok(ServerPreface::Rejected(AdmissionCode::PeerAuthFailed)) => {
            IpcPrefaceCodeCore::PeerAuthFailed
        }
        Ok(ServerPreface::Rejected(AdmissionCode::Ready))
        | Err(FrameError::ProtocolMismatch)
        | Err(FrameError::UnsupportedProtocolVersion { .. }) => {
            IpcPrefaceCodeCore::InvalidOrMismatch
        }
        Err(_) => IpcPrefaceCodeCore::TransportClosed,
    };
    let advertised_limit = match (classify_preface_decision(preface_core), preface_res) {
        (IpcPrefaceDecision::ProceedToSubmit, Ok(ServerPreface::Ready { max_request_bytes })) => {
            max_request_bytes
        }
        (
            IpcPrefaceDecision::RetryableExit2,
            Ok(ServerPreface::Rejected(AdmissionCode::ConnectionLimit)),
        ) => {
            return Ok(IpcResponse::deferred(
                "connection_limit",
                NextAction::RetrySameRequest,
                Some(1),
                "No request submitted. Daemon connection limit reached; retry the same request.",
                None,
            ));
        }
        (
            IpcPrefaceDecision::RetryableExit2,
            Ok(ServerPreface::Rejected(AdmissionCode::ShuttingDown)),
        ) => {
            return Ok(IpcResponse::deferred(
                "shutting_down",
                NextAction::RetrySameRequest,
                Some(1),
                "No request submitted. Daemon is shutting down; retry after restart.",
                None,
            ));
        }
        (IpcPrefaceDecision::RetryableExit2, Err(e)) => {
            return Err(ClientCallError::DaemonUnavailable(format!(
                "daemon closed connection before admission preface: {e}"
            )));
        }
        (
            IpcPrefaceDecision::RefusedExit3,
            Ok(ServerPreface::Rejected(AdmissionCode::Unauthorized)),
        ) => {
            return Ok(IpcResponse::refused(
                "unauthorized",
                "peer UID/GID not authorized",
                None,
            ));
        }
        (
            IpcPrefaceDecision::RefusedExit3,
            Ok(ServerPreface::Rejected(AdmissionCode::PeerAuthFailed)),
        ) => {
            return Ok(IpcResponse::refused(
                "peer_auth_failed",
                "daemon could not verify peer credentials",
                None,
            ));
        }
        (_, Err(e)) => return Err(ClientCallError::ProtocolError(e.to_string())),
        _ => {
            return Err(ClientCallError::ProtocolError(
                "invalid protocol magic".into(),
            ));
        }
    };

    let effective_limit = advertised_limit.min(client_limit);
    if payload.len() > effective_limit {
        return Ok(IpcResponse::refused(
            "frame_too_large",
            format!(
                "request size {} exceeds daemon limit {}",
                payload.len(),
                effective_limit
            ),
            None,
        ));
    }

    let kind_core = match call_kind {
        IpcCallKind::ReadOnly => IpcCallKindCore::ReadOnly,
        IpcCallKind::AdminStateChange => IpcCallKindCore::AdminStateChange,
        IpcCallKind::WriteSubmission => IpcCallKindCore::WriteSubmission,
    };
    let classify_post_send =
        |detail: String| match (call_kind, classify_post_submit_loss(kind_core)) {
            (_, PostSubmitOutcome::RetryableExit2) => ClientCallError::DaemonUnavailable(detail),
            (IpcCallKind::AdminStateChange, PostSubmitOutcome::UncertainExit4) => {
                ClientCallError::AdminReplyLost(detail)
            }
            (_, PostSubmitOutcome::UncertainExit4) => {
                ClientCallError::PostSubmissionUncertain(detail)
            }
        };

    let write_deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
    if let Err(e) = write_request_frame_nb(&mut stream, &payload, effective_limit, write_deadline) {
        return Err(classify_post_send(format!(
            "connection lost while submitting request: {e}"
        )));
    }

    let reply_deadline = Instant::now() + read_timeout;
    let raw_resp = read_reply_frame_nb(&mut stream, MAX_IPC_REPLY_BYTES, reply_deadline)
        .map_err(|e| classify_post_send(format!("lost daemon reply after submission: {e}")))?;

    let val = decode_strict_object(&raw_resp, None)
        .map_err(|e| classify_post_send(format!("corrupt daemon reply after submission: {e}")))?;
    let resp: IpcResponse = serde_json::from_value(val)
        .map_err(|e| classify_post_send(format!("corrupt daemon reply after submission: {e}")))?;
    if let Err(reason) = validate_ipc_response_envelope(&resp) {
        return Err(classify_post_send(reason));
    }
    Ok(resp)
}

pub fn validate_ipc_response_envelope(resp: &IpcResponse) -> Result<(), String> {
    if resp.contract_version != CONTRACT_VERSION {
        return Err(format!(
            "unsupported daemon contract_version {}",
            resp.contract_version
        ));
    }
    if resp.exit_code > 4 {
        return Err(format!("invalid daemon exit_code {}", resp.exit_code));
    }
    if resp.exit_code == 0 {
        if resp.error.is_some() {
            return Err("invalid daemon reply: exit_code 0 must omit error".into());
        }
    } else {
        let Some(ref err) = resp.error else {
            return Err(format!(
                "invalid daemon reply: exit_code {} requires error",
                resp.exit_code
            ));
        };
        if err.code.is_empty() {
            return Err("invalid daemon reply: empty error.code".into());
        }
    }
    if resp.retry_after == Some(0) {
        return Err("invalid daemon reply: retry_after must be >= 1 when present".into());
    }
    if resp.next != NextAction::RetrySameRequest && resp.retry_after.is_some() {
        return Err(
            "invalid daemon reply: retry_after only allowed with retry_same_request".into(),
        );
    }
    match resp.exit_code {
        0 => {
            if resp.next == NextAction::FixInput {
                return Err("invalid daemon reply: exit_code 0 cannot return fix_input".into());
            }
        }
        1 => {
            if resp.next != NextAction::FixInput || resp.retry_after.is_some() {
                return Err("invalid daemon reply: exit_code 1 contract mismatch".into());
            }
        }
        2 => {
            if resp.next == NextAction::RetrySameRequest {
                if resp.retry_after.is_none_or(|s| s < 1) {
                    return Err(
                        "invalid daemon reply: retry_same_request requires retry_after >= 1".into(),
                    );
                }
            } else if resp.retry_after.is_some() {
                return Err(
                    "invalid daemon reply: non-retry exit_code 2 must omit retry_after".into(),
                );
            }
        }
        3 => {
            if resp.next == NextAction::RetrySameRequest || resp.retry_after.is_some() {
                return Err("invalid daemon reply: exit_code 3 contract mismatch".into());
            }
        }
        4 if !matches!(
            resp.next,
            NextAction::Inspect | NextAction::OperatorRequired
        ) || resp.retry_after.is_some() =>
        {
            return Err("invalid daemon reply: exit_code 4 contract mismatch".into());
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disposition_exit_code_table_is_exact() {
        let cases = [
            (WorkDisposition::Unseen, 0),
            (WorkDisposition::Eligible, 0),
            (WorkDisposition::ExecutionConfirmed, 0),
            (WorkDisposition::HttpSuccessValidated, 0),
            (WorkDisposition::InFlight, 2),
            (WorkDisposition::HttpRefusalValidated, 3),
            (WorkDisposition::NotExecutedClosed, 3),
            (WorkDisposition::BlockedCapacity, 3),
            (WorkDisposition::ReplacementRequired, 3),
            (WorkDisposition::LocalAbortLimit, 3),
            (WorkDisposition::OutcomeUnknown, 4),
            (WorkDisposition::Disputed, 4),
        ];
        for (disp, expected) in cases {
            assert_eq!(exit_code_for_disposition(disp), expected, "{disp:?}");
        }
    }

    #[test]
    fn ipc_rejects_unknown_and_missing_request_fields() {
        assert!(decode_agent_request(br#"{"op":"capabilities","extra":true}"#).is_err());
        assert!(decode_agent_request(br#"{"op":"capabilities","op":"capabilities"}"#).is_err());
        assert!(decode_agent_request(br#"{"op":"capabilities"}"#).is_ok());
        assert!(decode_agent_request(br#"{"op":"inspect","work_key":"k"}"#).is_err());
        assert!(decode_agent_request(br#"{"op":"inspect_work","work_key":"k"}"#).is_ok());
        assert!(decode_admin_request(br#"{"op":"health","extra":1}"#).is_err());
        assert!(decode_admin_request(br#"{"op":"health"}"#).is_ok());
        assert!(decode_admin_request(br#"{"op":"resolve_retry","attempt_ref":"a"}"#).is_err());
    }

    #[test]
    fn preface_encoding_decoding_and_bounded_reply_fallbacks() {
        let ready = encode_server_preface(AdmissionCode::Ready, 262_144);
        assert_eq!(
            decode_server_preface(ready).unwrap(),
            ServerPreface::Ready {
                max_request_bytes: 262_144
            }
        );
        for code in [
            AdmissionCode::ConnectionLimit,
            AdmissionCode::ShuttingDown,
            AdmissionCode::Unauthorized,
            AdmissionCode::PeerAuthFailed,
        ] {
            let enc = encode_server_preface(code, 999);
            assert_eq!(
                decode_server_preface(enc).unwrap(),
                ServerPreface::Rejected(code)
            );
        }
        assert!(matches!(
            decode_server_preface(*b"BAD!\x04\x00\x00\x00\x10\x00"),
            Err(FrameError::ProtocolMismatch)
        ));
        let ver_err = decode_server_preface(*b"SPNT\x03\x00\x00\x00\x10\x00").unwrap_err();
        assert!(matches!(
            ver_err,
            FrameError::UnsupportedProtocolVersion {
                found: 3,
                expected: 4
            }
        ));
        assert_eq!(
            ver_err.to_string(),
            "unsupported protocol version: expected 4, found 3"
        );
        assert!(matches!(
            decode_server_preface(*b"SPNT\x04\x00\x00\x00\x00\x00"),
            Err(FrameError::ProtocolMismatch)
        ));
        assert!(matches!(
            decode_server_preface(*b"SPNT\x04\x01\x00\x00\x00\x01"),
            Err(FrameError::ProtocolMismatch)
        ));

        let big_settled = IpcResponse::ok(json!({
            "work_key": "wk-big",
            "attempt_ref": "att-big",
            "revision": 1,
            "disposition": "http_success_validated",
            "execution_id": "ext-1234",
            "execution_source": "route_lookup",
            "replayed": true,
            "receipt": { "blob": "X".repeat(20_000) }
        }));
        let enc_mut = encode_reply_bounded(&big_settled, 4096);
        assert!(enc_mut.len() <= 4096);
        let raw_mut: Value = serde_json::from_slice(&enc_mut).unwrap();
        assert_eq!(raw_mut["contract_version"], json!(1));
        assert!(raw_mut.get("ok").is_none());
        assert!(raw_mut.get("status").is_none());
        assert!(raw_mut.get("replayed").is_none());
        let dec_mut: IpcResponse = serde_json::from_slice(&enc_mut).unwrap();
        assert_eq!(dec_mut.exit_code, 0);
        let md = dec_mut.data.unwrap();
        assert_eq!(md["work_key"], "wk-big");
        assert_eq!(md["replayed"], true);
        assert_eq!(md["execution_id"], "ext-1234");
        assert_eq!(md["receipt_omitted"], true);
        assert_eq!(md["omission_reason"], "ipc_reply_limit");
        assert!(md.get("receipt").is_none());

        let big_read = IpcResponse::ok(json!({
            "http_status": 200,
            "body": { "blob": "Y".repeat(20_000) }
        }));
        let enc_read = encode_reply_bounded(&big_read, 4096);
        assert!(enc_read.len() <= 4096);
        let dec_read: IpcResponse = serde_json::from_slice(&enc_read).unwrap();
        assert_eq!(dec_read.exit_code, 3);
        assert_eq!(dec_read.error_code(), Some("response_too_large"));
        assert_eq!(dec_read.next, NextAction::FixInput);
        assert_eq!(dec_read.data.unwrap()["http_status"], 200);
    }

    #[test]
    fn absolute_frame_deadline_rejects_slowloris_trickle() {
        let (mut server_end, mut client_end) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(&REQUEST_MAGIC);
            hdr[4..8].copy_from_slice(&32u32.to_be_bytes());
            let _ = client_end.write_all(&hdr);
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(40));
                if client_end.write_all(b"a").is_err() {
                    break;
                }
            }
        });
        let res = read_request_frame(
            &mut server_end,
            4096,
            Instant::now() + Duration::from_millis(120),
        );
        assert!(matches!(res, Err(FrameError::Timeout)));
        drop(server_end);
        let _ = writer.join();
    }

    #[test]
    fn write_all_until_enforces_absolute_deadline_and_inspect_fallback_preserves_latest_attempt() {
        let (mut writer_end, _stalled_reader) = UnixStream::pair().unwrap();
        let big = vec![0x42u8; 4 * 1024 * 1024];
        let t0 = Instant::now();
        let wr = write_all_until(&mut writer_end, &big, t0 + Duration::from_millis(100));
        assert!(matches!(wr, Err(FrameError::Timeout)));
        assert!(t0.elapsed() < Duration::from_millis(600));

        let big_inspect = IpcResponse::ok_with_next(
            NextAction::Done,
            json!({
                "work_key": "wk-insp-1",
                "approval": null,
                "work": {
                    "work_key": "wk-insp-1",
                    "route": "create_issue",
                    "revision": 2,
                    "caller_uid": 501,
                    "disposition": "execution_confirmed",
                    "next": "done",
                    "next_cursor": "cur-ev-1",
                    "has_more_evidence": true,
                    "attempts": [
                        { "attempt_ref": "att-a", "revision": 0, "state": "not_executed", "receipt": { "blob": "Z".repeat(20_000) } },
                        { "attempt_ref": "att-b", "revision": 2, "state": "execution_confirmed", "execution_id": "exec-9", "execution_source": "operator_attestation", "receipt": { "id": 9 } }
                    ]
                }
            }),
        );
        let enc = encode_reply_bounded(&big_inspect, 1024);
        assert!(enc.len() <= 1024);
        let dec: IpcResponse = serde_json::from_slice(&enc).unwrap();
        assert_eq!(dec.exit_code, 0);
        let d = dec.data.unwrap();
        assert_eq!(d["fields_omitted"], true);
        assert_eq!(d["work_key"], "wk-insp-1");
        assert!(d.get("next_cursor").is_none());
        assert!(d["work"].get("next_cursor").is_none());
        assert_eq!(d["work"]["work_key"], "wk-insp-1");
        assert_eq!(d["work"]["attempt_refs"], json!(["att-a", "att-b"]));
        assert_eq!(d["work"]["latest_attempt"]["attempt_ref"], "att-b");
        assert_eq!(d["work"]["latest_attempt"]["state"], "execution_confirmed");
        assert_eq!(d["work"]["latest_attempt"]["execution_id"], "exec-9");
        assert_eq!(d["work"]["latest_attempt"]["receipt_omitted"], true);
    }

    #[test]
    fn list_scope_ipc_enforces_strict_decoding() {
        let ordinary = AgentRequest::List {
            route: Some("create_issue".into()),
            since_unix: None,
            limit: Some(25),
            cursor: None,
            scope: AgentListScope::Works,
        };
        let bytes = serde_json::to_vec(&ordinary).unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["scope"], json!("works"));
        assert!(matches!(
            decode_agent_request(&bytes).unwrap(),
            AgentRequest::List {
                scope: AgentListScope::Works,
                limit: Some(25),
                ..
            }
        ));

        assert!(
            decode_agent_request(
                br#"{"op":"list","route":"create_issue","since_unix":null,"limit":25,"cursor":null}"#
            )
            .is_err()
        );
        assert!(
            decode_agent_request(
                br#"{"op":"list","route":null,"since_unix":null,"limit":25,"cursor":null,"unresolved":true}"#
            )
            .is_err()
        );
        assert!(matches!(
            decode_agent_request(br#"{"op":"withdraw","work_key":"wk-1","approval_ref":"apr-1"}"#)
                .unwrap(),
            AgentRequest::Withdraw { .. }
        ));

        let admin_list = AdminRequest::List {
            route: Some("create_issue".into()),
            since_unix: Some(200),
            limit: Some(50),
            cursor: Some("cur1".into()),
            scope: AdminListScope::NeedsAction,
        };
        let admin_bytes = serde_json::to_vec(&admin_list).unwrap();
        assert!(matches!(
            decode_admin_request(&admin_bytes).unwrap(),
            AdminRequest::List {
                scope: AdminListScope::NeedsAction,
                since_unix: Some(200),
                limit: Some(50),
                ..
            }
        ));
        assert!(
            decode_admin_request(
                br#"{"op":"list","route":null,"since_unix":null,"limit":20,"cursor":null}"#
            )
            .is_err()
        );
        assert!(
            decode_admin_request(
                br#"{"op":"resolve_accepted","attempt_ref":"a","reason":"r","acceptance_id":null,"confirm":true}"#
            )
            .is_err()
        );
        assert!(matches!(
            decode_admin_request(
                br#"{"op":"resolve_executed","attempt_ref":"a","reason":"r","execution_id":"e1","confirm":true}"#
            )
            .unwrap(),
            AdminRequest::ResolveExecuted { .. }
        ));
        assert!(matches!(
            decode_admin_request(
                br#"{"op":"resolve_close","attempt_ref":"a","reason":"r","confirm":true}"#
            )
            .unwrap(),
            AdminRequest::ResolveClose { .. }
        ));
    }

    #[test]
    fn nonblocking_framing_handles_chunked_writes_oversize_magic_and_timeout() {
        use std::io::Write;
        use std::thread;

        let small_payload = br#"{"op":"capabilities"}"#.to_vec();
        let large_payload = vec![b'A'; 8192];

        for (chunk_size, expected) in [(3usize, &small_payload), (64usize, &large_payload)] {
            let (mut server_s, mut client_s) = UnixStream::pair().unwrap();
            server_s.set_nonblocking(true).unwrap();
            let payload_c = expected.clone();
            let writer = thread::spawn(move || {
                let mut frame = Vec::with_capacity(8 + payload_c.len());
                frame.extend_from_slice(&REQUEST_MAGIC);
                frame.extend_from_slice(&(payload_c.len() as u32).to_be_bytes());
                frame.extend_from_slice(&payload_c);
                for (idx, chunk) in frame.chunks(chunk_size).enumerate() {
                    client_s.write_all(chunk).unwrap();
                    if idx % 8 == 0 {
                        thread::yield_now();
                    }
                }
                client_s
            });
            let got = read_request_frame_nb(
                &mut server_s,
                16_384,
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap();
            assert_eq!(&got, expected);
            let _ = writer.join().unwrap();
        }

        let (mut server_s, mut client_s) = UnixStream::pair().unwrap();
        server_s.set_nonblocking(true).unwrap();
        client_s.write_all(b"SPQ2\x00\x00\x00\x02{}").unwrap();
        assert!(matches!(
            read_request_frame_nb(&mut server_s, 1024, Instant::now() + Duration::from_secs(2)),
            Err(FrameError::ProtocolMismatch)
        ));

        let (mut server_s, mut client_s) = UnixStream::pair().unwrap();
        server_s.set_nonblocking(true).unwrap();
        let mut too_big = Vec::new();
        too_big.extend_from_slice(&REQUEST_MAGIC);
        too_big.extend_from_slice(&(2048u32).to_be_bytes());
        client_s.write_all(&too_big).unwrap();
        let err_big =
            read_request_frame_nb(&mut server_s, 1024, Instant::now() + Duration::from_secs(2));
        assert!(matches!(
            err_big,
            Err(FrameError::InvalidLength {
                length: 2048,
                limit: 1024
            })
        ));

        let (mut server_s, mut client_s) = UnixStream::pair().unwrap();
        let big_reply = IpcResponse::ok(json!({ "blob": "B".repeat(6000) }));
        let framed = encode_reply_framed_bounded(&big_reply, MAX_IPC_REPLY_BYTES);
        assert_eq!(&framed[0..4], &REPLY_MAGIC);
        let reply_sender = thread::spawn(move || {
            for (idx, chunk) in framed.chunks(64).enumerate() {
                server_s.write_all(chunk).unwrap();
                if idx % 8 == 0 {
                    thread::yield_now();
                }
            }
            server_s
        });
        client_s.set_nonblocking(true).unwrap();
        let raw_reply = read_reply_frame_nb(
            &mut client_s,
            MAX_IPC_REPLY_BYTES,
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        let decoded: IpcResponse = serde_json::from_slice(&raw_reply).unwrap();
        assert_eq!(decoded.exit_code, 0);
        assert_eq!(decoded.data.unwrap()["blob"].as_str().unwrap().len(), 6000);
        let _server_s = reply_sender.join().unwrap();

        let t0 = Instant::now();
        let timed_out = read_reply_frame_nb(&mut client_s, 1024, t0 + Duration::from_millis(80));
        assert!(matches!(timed_out, Err(FrameError::Timeout)));
        assert!(t0.elapsed() < Duration::from_millis(500));

        assert!(matches!(
            decode_admin_request(br#"{"op":"inspect_approval","approval_ref":"apr-1"}"#).unwrap(),
            AdminRequest::InspectApproval { .. }
        ));
        assert!(matches!(
            decode_admin_request(
                br#"{"op":"approve","approval_ref":"apr-1","confirm":true,"wait_secs":0}"#
            )
            .unwrap(),
            AdminRequest::Approve {
                confirm: true,
                wait_secs: 0,
                ..
            }
        ));
        assert!(matches!(
            decode_admin_request(br#"{"op":"deny","approval_ref":"apr-1","reason":"no"}"#).unwrap(),
            AdminRequest::Deny { .. }
        ));

        let rich_reply = IpcResponse::ok(json!({
            "receipt": { "float": 1.5, "sci": 1e300, "big": u64::MAX, "nested": { "a": [1, 2, 3] } }
        }));
        let raw_rich = serde_json::to_vec(&rich_reply).unwrap();
        let val = decode_strict_object(&raw_rich, None).unwrap();
        let parsed_rich: IpcResponse = serde_json::from_value(val).unwrap();
        assert_eq!(parsed_rich.exit_code, 0);
    }

    #[test]
    fn ipc_envelope_validation_wait_bounds_and_overflow_fallback() {
        assert!(validate_ipc_response_envelope(&IpcResponse::ok(json!({"ok": true}))).is_ok());
        assert!(
            validate_ipc_response_envelope(&IpcResponse::deferred(
                "paused",
                NextAction::OperatorRequired,
                None,
                "paused",
                None,
            ))
            .is_ok()
        );
        let clock_pend = IpcResponse::pending(
            "clock_discontinuity_invalid_wall_clock",
            10,
            "wall clock stepped backward",
            None,
        );
        assert_eq!(clock_pend.exit_code, 3);
        assert_eq!(clock_pend.next, NextAction::OperatorRequired);
        assert_eq!(clock_pend.retry_after, None);
        assert!(validate_ipc_response_envelope(&clock_pend).is_ok());

        let paused_def = IpcResponse::pending("paused", 5, "paused", None);
        assert_eq!(paused_def.exit_code, 2);
        assert_eq!(paused_def.next, NextAction::OperatorRequired);
        assert_eq!(paused_def.retry_after, None);

        let zero_retry = IpcResponse::pending("upstream_restricted", 0, "wait", None);
        assert_eq!(zero_retry.exit_code, 2);
        assert_eq!(zero_retry.next, NextAction::RetrySameRequest);
        assert_eq!(zero_retry.retry_after, Some(1));
        assert!(validate_ipc_response_envelope(&zero_retry).is_ok());

        let paused_direct = IpcResponse::deferred(
            "paused",
            NextAction::RetrySameRequest,
            Some(5),
            "paused",
            None,
        );
        assert_eq!(paused_direct.exit_code, 2);
        assert_eq!(paused_direct.next, NextAction::OperatorRequired);
        assert_eq!(paused_direct.retry_after, None);

        let bad_exit0_ra = IpcResponse {
            contract_version: CONTRACT_VERSION,
            exit_code: 0,
            next: NextAction::RetrySameRequest,
            error: None,
            retry_after: Some(0),
            data: None,
        };
        assert!(validate_ipc_response_envelope(&bad_exit0_ra).is_err());

        let tiny_retry = IpcResponse::pending(
            "upstream_restricted",
            7,
            "temporarily restricted",
            Some(json!({ "work_key": "wk-r", "blob": "R".repeat(4096) })),
        );
        let tiny_enc = encode_reply_bounded(&tiny_retry, 190);
        let tiny_dec: IpcResponse = serde_json::from_slice(&tiny_enc).unwrap();
        assert_eq!(tiny_dec.exit_code, 2);
        assert_eq!(tiny_dec.next, NextAction::RetrySameRequest);
        assert_eq!(tiny_dec.retry_after, Some(7));
        assert!(validate_ipc_response_envelope(&tiny_dec).is_ok());

        let bad_exit4 = IpcResponse {
            contract_version: CONTRACT_VERSION,
            exit_code: 4,
            next: NextAction::RetrySameRequest,
            error: Some(IpcError {
                code: "outcome_unknown".into(),
                message: "unknown".into(),
            }),
            retry_after: Some(5),
            data: None,
        };
        assert!(validate_ipc_response_envelope(&bad_exit4).is_err());

        let bad_exit2 = IpcResponse {
            contract_version: CONTRACT_VERSION,
            exit_code: 2,
            next: NextAction::RetrySameRequest,
            error: Some(IpcError {
                code: "upstream_restricted".into(),
                message: "wait".into(),
            }),
            retry_after: Some(0),
            data: None,
        };
        assert!(validate_ipc_response_envelope(&bad_exit2).is_err());

        assert!(
            decode_agent_request(
                br#"{"op":"call","route":"pay","work_key":"wk-1","params_json":"{}","wait_secs":121}"#
            )
            .is_err()
        );
        assert!(
            decode_admin_request(
                br#"{"op":"approve","approval_ref":"apr-1","confirm":true,"wait_secs":121}"#
            )
            .is_err()
        );
        assert!(
            decode_admin_request(
                br#"{"op":"resolve_replace","attempt_ref":"att-1","params_json":"{}","confirm":true,"wait_secs":121}"#
            )
            .is_err()
        );

        let big_list = IpcResponse::ok(json!({
            "items": [{ "work_key": "wk-1", "blob": "X".repeat(20_000) }],
            "has_more": true,
            "next_cursor": "cur-skip-bad",
            "authority": { "lifecycle_state": "running" }
        }));
        let list_enc = encode_reply_bounded(&big_list, 512);
        let list_dec: IpcResponse = serde_json::from_slice(&list_enc).unwrap();
        assert_eq!(list_dec.exit_code, 3);
        assert_eq!(list_dec.error_code(), Some("response_too_large"));
        assert!(list_dec.data.as_ref().unwrap().get("next_cursor").is_none());

        let big_uncertain = IpcResponse::uncertain(
            "outcome_unknown",
            "uncertain",
            Some(json!({
                "work_key": "wk-u",
                "attempt_ref": "att-u",
                "next_cursor": "cur-never",
                "blob": "Y".repeat(20_000)
            })),
        );
        let unc_enc = encode_reply_bounded(&big_uncertain, 512);
        let unc_dec: IpcResponse = serde_json::from_slice(&unc_enc).unwrap();
        assert_eq!(unc_dec.exit_code, 4);
        assert_eq!(unc_dec.next, NextAction::OperatorRequired);
        assert_eq!(unc_dec.data.as_ref().unwrap()["work_key"], "wk-u");
        assert!(unc_dec.data.as_ref().unwrap().get("next_cursor").is_none());

        let intr = classify_connect_error(
            std::io::Error::new(std::io::ErrorKind::Interrupted, "eintr"),
            Path::new("/tmp/agent.sock"),
        );
        assert!(matches!(intr, ClientCallError::DaemonUnavailable(_)));
        let eagain = classify_connect_error(
            std::io::Error::new(std::io::ErrorKind::WouldBlock, "eagain"),
            Path::new("/tmp/agent.sock"),
        );
        assert!(matches!(eagain, ClientCallError::DaemonUnavailable(_)));
    }
}
