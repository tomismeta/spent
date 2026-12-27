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
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const PROTOCOL_MAGIC: &[u8; 4] = b"SPNT";
const PROTOCOL_VERSION: u8 = 3;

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
    InspectWork {
        work_key: String,
    },
    List {
        route: Option<String>,
        since_unix: Option<i64>,
        limit: Option<usize>,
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
    },
    InspectApproval {
        approval_ref: String,
    },
    List {
        route: Option<String>,
        since_unix: Option<i64>,
        limit: Option<usize>,
        scope: AdminListScope,
    },
    Approve {
        approval_ref: String,
        confirm: bool,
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
    ResolveAccepted {
        attempt_ref: String,
        reason: String,
        acceptance_id: Option<String>,
        confirm: bool,
    },
    ResolveNotExecuted {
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
        WorkDisposition::Accepted | WorkDisposition::DispatchedUnverified => 0,
        WorkDisposition::InFlight => 2,
        WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit => 3,
        WorkDisposition::Unknown | WorkDisposition::Disputed => 4,
        WorkDisposition::Unseen | WorkDisposition::Eligible => 0,
    }
}

pub const fn next_action_for_disposition(disposition: WorkDisposition) -> NextAction {
    match disposition {
        WorkDisposition::Accepted | WorkDisposition::DispatchedUnverified => NextAction::Done,
        WorkDisposition::InFlight => NextAction::Inspect,
        WorkDisposition::BlockedCapacity
        | WorkDisposition::ReplacementRequired
        | WorkDisposition::LocalAbortLimit
        | WorkDisposition::Unknown
        | WorkDisposition::Disputed => NextAction::OperatorRequired,
        WorkDisposition::Unseen | WorkDisposition::Eligible => NextAction::RetrySameRequest,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcResponse {
    pub exit_code: u8,
    pub ok: bool,
    pub status: String,
    pub next: NextAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replayed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl IpcResponse {
    pub fn ok(status: impl Into<String>, data: Value) -> Self {
        Self {
            exit_code: 0,
            ok: true,
            status: status.into(),
            next: NextAction::Done,
            replayed: None,
            retry_after: None,
            directive: None,
            error: None,
            data: Some(data),
        }
    }

    pub fn ok_with_next(status: impl Into<String>, next: NextAction, data: Value) -> Self {
        Self {
            exit_code: 0,
            ok: true,
            status: status.into(),
            next,
            replayed: None,
            retry_after: None,
            directive: None,
            error: None,
            data: Some(data),
        }
    }

    pub fn replayed_ok(status: impl Into<String>, data: Value) -> Self {
        Self {
            exit_code: 0,
            ok: true,
            status: status.into(),
            next: NextAction::Done,
            replayed: Some(true),
            retry_after: None,
            directive: None,
            error: None,
            data: Some(data),
        }
    }

    pub fn local_error(status: impl Into<String>, error: impl Into<String>) -> Self {
        Self::local_error_with_data(status, error, None)
    }

    pub fn local_error_with_data(
        status: impl Into<String>,
        error: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            exit_code: 1,
            ok: false,
            status: status.into(),
            next: NextAction::FixInput,
            replayed: None,
            retry_after: None,
            directive: None,
            error: Some(error.into()),
            data,
        }
    }

    pub fn deferred(
        status: impl Into<String>,
        next: NextAction,
        retry_after: Option<u64>,
        directive: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            exit_code: 2,
            ok: false,
            status: status.into(),
            next,
            replayed: None,
            retry_after,
            directive: Some(directive.into()),
            error: None,
            data,
        }
    }

    pub fn pending(
        status: impl Into<String>,
        retry_after: u64,
        directive: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let status_s = status.into();
        let next = if matches!(
            status_s.as_str(),
            "in_flight" | "reconciliation_in_progress" | "approval_pending"
        ) {
            NextAction::Inspect
        } else {
            NextAction::RetrySameRequest
        };
        Self::deferred(status_s, next, Some(retry_after), directive, data)
    }

    pub fn refused(
        status: impl Into<String>,
        error: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        let status_s = status.into();
        let next = match status_s.as_str() {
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
            | "approval_consumed" => NextAction::Inspect,
            _ => NextAction::OperatorRequired,
        };
        Self {
            exit_code: 3,
            ok: false,
            status: status_s,
            next,
            replayed: None,
            retry_after: None,
            directive: None,
            error: Some(error.into()),
            data,
        }
    }

    pub fn uncertain(
        status: impl Into<String>,
        error: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            exit_code: 4,
            ok: false,
            status: status.into(),
            next: NextAction::OperatorRequired,
            replayed: None,
            retry_after: None,
            directive: Some(UNCERTAIN_DIRECTIVE.into()),
            error: Some(error.into()),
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

pub fn write_frame_until(
    stream: &mut UnixStream,
    payload: &[u8],
    max_bytes: usize,
    deadline: Instant,
) -> Result<(), FrameError> {
    if Instant::now() >= deadline {
        return Err(FrameError::Timeout);
    }
    let nb = NonBlockingGuard::enter(stream)?;
    write_tagged_frame_nb(nb.0, REPLY_MAGIC, payload, max_bytes, deadline)
}

pub fn read_frame(stream: &mut UnixStream, max_bytes: usize) -> Result<Vec<u8>, String> {
    read_frame_until(
        stream,
        max_bytes,
        Instant::now() + Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS),
    )
    .map_err(|e| e.to_string())
}

pub fn write_frame(
    stream: &mut UnixStream,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), String> {
    write_frame_until(
        stream,
        payload,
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

    let minimal = IpcResponse {
        exit_code: if resp.exit_code == 0 {
            if resp.data.as_ref().and_then(|d| d.get("body")).is_some() {
                3
            } else {
                0
            }
        } else {
            resp.exit_code
        },
        ok: resp.exit_code == 0 && resp.data.as_ref().and_then(|d| d.get("body")).is_none(),
        status: if resp.exit_code == 0 && resp.data.as_ref().and_then(|d| d.get("body")).is_some() {
            "response_too_large".into()
        } else {
            resp.status.clone()
        },
        next: if resp.exit_code == 0 && resp.data.as_ref().and_then(|d| d.get("body")).is_some() {
            NextAction::FixInput
        } else {
            resp.next
        },
        replayed: resp.replayed,
        retry_after: resp.retry_after,
        directive: resp.directive.clone(),
        error: resp.error.clone(),
        data: Some(json!({
            "data_omitted": true,
            "omission_reason": "ipc_reply_limit",
        })),
    };
    serialize_bounded(&minimal, max_reply_bytes).unwrap_or_else(|| {
        br#"{"exit_code":3,"ok":false,"status":"response_too_large","next":"fix_input"}"#.to_vec()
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
                for k in ["attempt_ref", "state", "disposition", "acceptance_id"] {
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
                exit_code: 0,
                ok: true,
                status: resp.status.clone(),
                next: resp.next,
                replayed: resp.replayed,
                retry_after: None,
                directive: None,
                error: None,
                data: Some(Value::Object(out)),
            };
        }
        if data.get("work_key").is_some() && data.get("attempt_ref").is_some() {
            let mut out = json!({
                "work_key": data.get("work_key"),
                "attempt_ref": data.get("attempt_ref"),
                "revision": data.get("revision"),
                "disposition": data.get("disposition"),
                "acceptance_id": data.get("acceptance_id"),
                "receipt_omitted": true,
                "omission_reason": "ipc_reply_limit",
            });
            if let Some(aref) = data.get("approval_ref") {
                out["approval_ref"] = aref.clone();
            }
            return IpcResponse {
                exit_code: 0,
                ok: true,
                status: resp.status.clone(),
                next: resp.next,
                replayed: resp.replayed,
                retry_after: None,
                directive: None,
                error: None,
                data: Some(out),
            };
        }
        if let Some(att) = data.get("attempt").and_then(Value::as_object) {
            let mut narrow = att.clone();
            narrow.remove("receipt");
            narrow.remove("evidence");
            return IpcResponse {
                exit_code: 0,
                ok: true,
                status: resp.status.clone(),
                next: resp.next,
                replayed: resp.replayed,
                retry_after: None,
                directive: None,
                error: None,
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
                for k in ["attempt_ref", "revision", "state", "acceptance_id"] {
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
            summary.insert(
                "work_key".into(),
                work.get("work_key").cloned().unwrap_or(Value::Null),
            );
            summary.insert(
                "route".into(),
                work.get("route").cloned().unwrap_or(Value::Null),
            );
            summary.insert(
                "revision".into(),
                work.get("revision").cloned().unwrap_or(Value::Null),
            );
            summary.insert(
                "disposition".into(),
                work.get("disposition").cloned().unwrap_or(Value::Null),
            );
            summary.insert(
                "next".into(),
                work.get("next").cloned().unwrap_or(Value::Null),
            );
            if let Some(uid) = work.get("caller_uid") {
                summary.insert("caller_uid".into(), uid.clone());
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
                exit_code: 0,
                ok: true,
                status: resp.status.clone(),
                next: resp.next,
                replayed: resp.replayed,
                retry_after: None,
                directive: None,
                error: None,
                data: Some(Value::Object(outer)),
            };
        }
    }

    IpcResponse {
        exit_code: resp.exit_code,
        ok: resp.ok,
        status: resp.status.clone(),
        next: resp.next,
        replayed: resp.replayed,
        retry_after: resp.retry_after,
        directive: resp.directive.clone(),
        error: resp.error.clone(),
        data: Some(json!({
            "data_omitted": true,
            "omission_reason": "ipc_reply_limit",
        })),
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
        "inspect_work" => check_exact_keys(obj, &["work_key"], &["work_key"])?,
        "list" => check_exact_keys(
            obj,
            &["route", "since_unix", "limit", "scope"],
            &["route", "since_unix", "limit", "scope"],
        )?,
        other => return Err(format!("unknown agent op '{other}'")),
    }
    serde_json::from_value(val).map_err(|e| format!("bad agent JSON: {e}"))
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
        "inspect_work" => check_exact_keys(obj, &["work_key"], &["work_key"])?,
        "inspect_approval" => check_exact_keys(obj, &["approval_ref"], &["approval_ref"])?,
        "list" => check_exact_keys(
            obj,
            &["route", "since_unix", "limit", "scope"],
            &["route", "since_unix", "limit", "scope"],
        )?,
        "approve" => check_exact_keys(
            obj,
            &["approval_ref", "confirm"],
            &["approval_ref", "confirm"],
        )?,
        "deny" => check_exact_keys(
            obj,
            &["approval_ref", "reason"],
            &["approval_ref", "reason"],
        )?,
        "pause" => check_exact_keys(obj, &["reason"], &["reason"])?,
        "resolve_lookup" => check_exact_keys(obj, &["attempt_ref"], &["attempt_ref"])?,
        "resolve_accepted" => check_exact_keys(
            obj,
            &["attempt_ref", "reason", "acceptance_id", "confirm"],
            &["attempt_ref", "reason", "acceptance_id", "confirm"],
        )?,
        "resolve_not_executed" => check_exact_keys(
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
    serde_json::from_value(val).map_err(|e| format!("bad admin JSON: {e}"))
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
    PreSubmission(String),
    ProtocolError(String),
    AdminReplyLost(String),
    PostSubmissionUncertain(String),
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

    let sock_owner_uid = std::fs::symlink_metadata(socket_path)
        .map_err(|e| {
            ClientCallError::DaemonUnavailable(format!(
                "daemon unavailable at {}: {e}",
                socket_path.display()
            ))
        })?
        .uid();

    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        ClientCallError::DaemonUnavailable(format!(
            "daemon unavailable at {}: {e}",
            socket_path.display()
        ))
    })?;
    let (peer_uid, _) = peer_credentials(&stream).map_err(|e| {
        ClientCallError::PreSubmission(format!("cannot verify daemon peer credentials: {e}"))
    })?;
    if peer_uid != sock_owner_uid {
        return Err(ClientCallError::PreSubmission(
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
    serde_json::from_value(val)
        .map_err(|e| classify_post_send(format!("corrupt daemon reply after submission: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disposition_exit_code_table_is_exact() {
        let cases = [
            (WorkDisposition::Unseen, 0),
            (WorkDisposition::Eligible, 0),
            (WorkDisposition::Accepted, 0),
            (WorkDisposition::DispatchedUnverified, 0),
            (WorkDisposition::InFlight, 2),
            (WorkDisposition::BlockedCapacity, 3),
            (WorkDisposition::ReplacementRequired, 3),
            (WorkDisposition::LocalAbortLimit, 3),
            (WorkDisposition::Unknown, 4),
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
            decode_server_preface(*b"BAD!\x03\x00\x00\x00\x10\x00"),
            Err(FrameError::ProtocolMismatch)
        ));
        let ver_err = decode_server_preface(*b"SPNT\x02\x00\x00\x00\x10\x00").unwrap_err();
        assert!(matches!(
            ver_err,
            FrameError::UnsupportedProtocolVersion {
                found: 2,
                expected: 3
            }
        ));
        assert_eq!(
            ver_err.to_string(),
            "unsupported protocol version: expected 3, found 2"
        );
        assert!(matches!(
            decode_server_preface(*b"SPNT\x03\x00\x00\x00\x00\x00"),
            Err(FrameError::ProtocolMismatch)
        ));
        assert!(matches!(
            decode_server_preface(*b"SPNT\x03\x01\x00\x00\x00\x01"),
            Err(FrameError::ProtocolMismatch)
        ));

        let big_settled = IpcResponse::replayed_ok(
            "dispatched_unverified",
            json!({
                "work_key": "wk-big",
                "attempt_ref": "att-big",
                "revision": 1,
                "disposition": "dispatched_unverified",
                "acceptance_id": "receipt_fp:1234",
                "receipt": { "blob": "X".repeat(20_000) }
            }),
        );
        let enc_mut = encode_reply_bounded(&big_settled, 4096);
        assert!(enc_mut.len() <= 4096);
        let dec_mut: IpcResponse = serde_json::from_slice(&enc_mut).unwrap();
        assert_eq!(dec_mut.exit_code, 0);
        assert!(dec_mut.ok);
        assert_eq!(dec_mut.replayed, Some(true));
        let md = dec_mut.data.unwrap();
        assert_eq!(md["work_key"], "wk-big");
        assert_eq!(md["receipt_omitted"], true);
        assert_eq!(md["omission_reason"], "ipc_reply_limit");
        assert!(md.get("receipt").is_none());

        let big_read = IpcResponse::ok(
            "ok",
            json!({
                "http_status": 200,
                "body": { "blob": "Y".repeat(20_000) }
            }),
        );
        let enc_read = encode_reply_bounded(&big_read, 4096);
        assert!(enc_read.len() <= 4096);
        let dec_read: IpcResponse = serde_json::from_slice(&enc_read).unwrap();
        assert_eq!(dec_read.exit_code, 3);
        assert_eq!(dec_read.status, "response_too_large");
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
            "ok",
            NextAction::Done,
            json!({
                "work_key": "wk-insp-1",
                "approval": null,
                "work": {
                    "work_key": "wk-insp-1",
                    "route": "create_issue",
                    "revision": 2,
                    "caller_uid": 501,
                    "disposition": "accepted",
                    "next": "done",
                    "attempts": [
                        { "attempt_ref": "att-a", "revision": 0, "state": "not_executed", "receipt": { "blob": "Z".repeat(20_000) } },
                        { "attempt_ref": "att-b", "revision": 2, "state": "accepted", "acceptance_id": "acc-9", "receipt": { "id": 9 } }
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
        assert_eq!(d["work"]["work_key"], "wk-insp-1");
        assert_eq!(d["work"]["attempt_refs"], json!(["att-a", "att-b"]));
        assert_eq!(d["work"]["latest_attempt"]["attempt_ref"], "att-b");
        assert_eq!(d["work"]["latest_attempt"]["state"], "accepted");
        assert_eq!(d["work"]["latest_attempt"]["acceptance_id"], "acc-9");
        assert_eq!(d["work"]["latest_attempt"]["receipt_omitted"], true);
    }

    #[test]
    fn list_scope_ipc_enforces_strict_decoding() {
        let ordinary = AgentRequest::List {
            route: Some("create_issue".into()),
            since_unix: None,
            limit: Some(25),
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
                br#"{"op":"list","route":"create_issue","since_unix":null,"limit":25}"#
            )
            .is_err()
        );
        assert!(
            decode_agent_request(
                br#"{"op":"list","route":null,"since_unix":null,"limit":25,"unresolved":true}"#
            )
            .is_err()
        );

        let admin_list = AdminRequest::List {
            route: Some("create_issue".into()),
            since_unix: Some(200),
            limit: Some(50),
            scope: AdminListScope::UnresolvedWorks,
        };
        let admin_bytes = serde_json::to_vec(&admin_list).unwrap();
        assert!(matches!(
            decode_admin_request(&admin_bytes).unwrap(),
            AdminRequest::List {
                scope: AdminListScope::UnresolvedWorks,
                since_unix: Some(200),
                limit: Some(50),
                ..
            }
        ));
        assert!(
            decode_admin_request(br#"{"op":"list","route":null,"since_unix":null,"limit":20}"#)
                .is_err()
        );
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
        let big_reply = IpcResponse::ok("ok", json!({ "blob": "B".repeat(6000) }));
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
            decode_admin_request(br#"{"op":"approve","approval_ref":"apr-1","confirm":true}"#)
                .unwrap(),
            AdminRequest::Approve { confirm: true, .. }
        ));
        assert!(matches!(
            decode_admin_request(br#"{"op":"deny","approval_ref":"apr-1","reason":"no"}"#).unwrap(),
            AdminRequest::Deny { .. }
        ));

        let rich_reply = IpcResponse::ok(
            "dispatched_unverified",
            json!({ "receipt": { "float": 1.5, "sci": 1e300, "big": u64::MAX, "nested": { "a": [1, 2, 3] } } }),
        );
        let raw_rich = serde_json::to_vec(&rich_reply).unwrap();
        let val = decode_strict_object(&raw_rich, None).unwrap();
        let parsed_rich: IpcResponse = serde_json::from_value(val).unwrap();
        assert_eq!(parsed_rich.exit_code, 0);
    }
}
