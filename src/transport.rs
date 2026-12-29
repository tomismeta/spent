#![forbid(unsafe_code)]

use crate::binding::LoadedCredential;
pub use crate::ip_guard::{DestinationPolicy, addr_allowed, parse_destination_policy};
use crate::route::RFC3986_UNRESERVED_ENCODE_SET;
use crate::traffic::TrafficResponseHeaders;
use bytes::Bytes;
use percent_encoding::percent_encode;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::io::{Read, Write};
use std::mem;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};
use ureq::config::Config;
use ureq::http::header::{CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, HeaderName, HeaderValue};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::time::Duration as UreqDuration;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, NextTimeout, RustlsConnector, ShutdownHandle,
    Transport,
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

const STAGE_PRE_HTTP: u8 = 0;
const STAGE_HTTP_DISPATCH: u8 = 1;
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 32;
const TRANSPORT_INITIAL_INPUT_BYTES: usize = 4 * 1024;
const TRANSPORT_INITIAL_OUTPUT_BYTES: usize = 4 * 1024;
const TRANSPORT_INPUT_BUFFER_BYTES: usize = MAX_RESPONSE_HEADER_BYTES + 4096;
const TRANSPORT_OUTPUT_BUFFER_BYTES: usize = 36 * 1024;
const MAX_REQUEST_LINE_BYTES: usize = TRANSPORT_OUTPUT_BUFFER_BYTES - 256;
const MAX_REUSABLE_BUF_BYTES: usize = 16 * 1024;
const MIN_TMP_BUFFER_BYTES: usize = 10 * 1024;

pub type PreWireGateFn = Box<dyn FnOnce() -> Result<(), String>>;

struct ActiveSendState {
    stage: Cell<u8>,
    deadline: Cell<Option<Instant>>,
    min_output_bytes: Cell<usize>,
    pre_wire_gate: RefCell<Option<PreWireGateFn>>,
    pre_wire_abort_reason: RefCell<Option<String>>,
}

thread_local! {
    static ACTIVE_SEND: ActiveSendState = const {
        ActiveSendState {
            stage: Cell::new(STAGE_PRE_HTTP),
            deadline: Cell::new(None),
            min_output_bytes: Cell::new(TRANSPORT_INITIAL_OUTPUT_BYTES),
            pre_wire_gate: RefCell::new(None),
            pre_wire_abort_reason: RefCell::new(None),
        }
    };
    static TRANSPORT_BUF_CACHE: RefCell<Option<(Vec<u8>, Vec<u8>)>> = const { RefCell::new(None) };
}

struct SendScopeGuard {
    prev_stage: u8,
    prev_deadline: Option<Instant>,
    prev_min_output_bytes: usize,
    prev_pre_wire_gate: Option<PreWireGateFn>,
    prev_pre_wire_abort_reason: Option<String>,
}

impl SendScopeGuard {
    fn enter(
        deadline: Instant,
        min_output_bytes: usize,
        pre_wire_gate: Option<PreWireGateFn>,
    ) -> Self {
        ACTIVE_SEND.with(|s| {
            let prev_stage = s.stage.replace(STAGE_PRE_HTTP);
            let prev_deadline = s.deadline.replace(Some(deadline));
            let prev_min_output_bytes = s.min_output_bytes.replace(min_output_bytes);
            let prev_pre_wire_gate =
                mem::replace(&mut *s.pre_wire_gate.borrow_mut(), pre_wire_gate);
            let prev_pre_wire_abort_reason = s.pre_wire_abort_reason.borrow_mut().take();
            Self {
                prev_stage,
                prev_deadline,
                prev_min_output_bytes,
                prev_pre_wire_gate,
                prev_pre_wire_abort_reason,
            }
        })
    }

    fn stage(&self) -> u8 {
        ACTIVE_SEND.with(|s| s.stage.get())
    }

    fn take_pre_wire_abort_reason(&self) -> Option<String> {
        ACTIVE_SEND.with(|s| s.pre_wire_abort_reason.borrow_mut().take())
    }
}

impl Drop for SendScopeGuard {
    fn drop(&mut self) {
        let _ = ACTIVE_SEND.try_with(|s| {
            s.stage.set(self.prev_stage);
            s.deadline.set(self.prev_deadline);
            s.min_output_bytes.set(self.prev_min_output_bytes);
            *s.pre_wire_gate.borrow_mut() = self.prev_pre_wire_gate.take();
            *s.pre_wire_abort_reason.borrow_mut() = self.prev_pre_wire_abort_reason.take();
        });
    }
}

fn current_send_deadline(fallback: Option<Instant>) -> Instant {
    ACTIVE_SEND
        .with(|s| s.deadline.get())
        .or(fallback)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(10))
}

fn current_send_min_output_bytes() -> usize {
    ACTIVE_SEND.with(|s| s.min_output_bytes.get())
}

struct ReusableBuffers {
    input: Vec<u8>,
    output: Vec<u8>,
    max_input_size: usize,
    filled: usize,
    consumed: usize,
    progress: bool,
    input_dirty: usize,
    input_append_pending: bool,
    output_dirty: bool,
    tmp_dirty: bool,
}

impl ReusableBuffers {
    fn checkout(max_input_size: usize, output_size: usize) -> Self {
        let init_input = max_input_size.clamp(1, TRANSPORT_INITIAL_INPUT_BYTES);
        let output_size = output_size.max(TRANSPORT_INITIAL_OUTPUT_BYTES);
        let (mut input, mut output) = TRANSPORT_BUF_CACHE
            .try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut slot| slot.take()))
            .ok()
            .flatten()
            .unwrap_or_default();
        if input.len() < init_input {
            input.resize(init_input, 0);
        }
        if output.len() < output_size {
            output = vec![0u8; output_size];
        }
        Self {
            input,
            output,
            max_input_size: max_input_size.max(init_input),
            filled: 0,
            consumed: 0,
            progress: false,
            input_dirty: 0,
            input_append_pending: false,
            output_dirty: false,
            tmp_dirty: false,
        }
    }

    fn maybe_shift(&mut self) {
        if self.consumed == 0 {
            return;
        }
        if self.consumed == self.filled {
            self.consumed = 0;
            self.filled = 0;
        } else if self.filled > self.input.len() / 2 {
            self.input.copy_within(self.consumed..self.filled, 0);
            self.filled -= self.consumed;
            self.consumed = 0;
        }
    }

    fn grow_input_zeroizing(&mut self, new_len: usize) {
        let live = self.filled.saturating_sub(self.consumed);
        let mut next = vec![0u8; new_len];
        next[..live].copy_from_slice(&self.input[self.consumed..self.filled]);
        if self.tmp_dirty || self.input_append_pending {
            self.input.zeroize();
        } else if self.input_dirty > 0 {
            let end = self.input_dirty.min(self.input.len());
            self.input[..end].zeroize();
        }
        self.input = next;
        self.consumed = 0;
        self.filled = live;
        self.input_dirty = live;
        self.tmp_dirty = false;
        self.input_append_pending = false;
    }
}

impl Drop for ReusableBuffers {
    fn drop(&mut self) {
        if self.output_dirty {
            self.output.zeroize();
        }
        if self.tmp_dirty || self.input_append_pending {
            self.input.zeroize();
        } else if self.input_dirty > 0 {
            let end = self.input_dirty.min(self.input.len());
            self.input[..end].zeroize();
        }
        if self.input.capacity() <= MAX_REUSABLE_BUF_BYTES
            && self.output.capacity() <= MAX_REUSABLE_BUF_BYTES
        {
            let input = mem::take(&mut self.input);
            let output = mem::take(&mut self.output);
            let _ = TRANSPORT_BUF_CACHE.try_with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut()
                    && slot.is_none()
                {
                    *slot = Some((input, output));
                }
            });
        }
    }
}

impl Buffers for ReusableBuffers {
    fn output(&mut self) -> &mut [u8] {
        self.output_dirty = true;
        &mut self.output
    }

    fn input(&self) -> &[u8] {
        &self.input[self.consumed..self.filled]
    }

    fn input_append_buf(&mut self) -> &mut [u8] {
        self.maybe_shift();
        if self.filled == self.input.len() && self.input.len() < self.max_input_size {
            let next_len = self
                .input
                .len()
                .saturating_mul(2)
                .clamp(TRANSPORT_INITIAL_INPUT_BYTES, self.max_input_size);
            self.grow_input_zeroizing(next_len);
        }
        self.input_append_pending = true;
        &mut self.input[self.filled..]
    }

    fn input_appended(&mut self, amount: usize) {
        self.filled += amount;
        assert!(self.filled <= self.input.len());
        self.input_dirty = self.input_dirty.max(self.filled);
        self.input_append_pending = false;
    }

    fn input_consume(&mut self, amount: usize) {
        self.progress = amount > 0;
        self.consumed += amount;
        assert!(self.consumed <= self.filled);
    }

    fn tmp_and_output(&mut self) -> (&mut [u8], &mut [u8]) {
        self.maybe_shift();
        let avail = self.input.len().saturating_sub(self.filled);
        if avail < MIN_TMP_BUFFER_BYTES {
            let needed = MIN_TMP_BUFFER_BYTES - avail;
            let new_len = self.input.len().saturating_add(needed);
            assert!(new_len <= 100 * 1024 * 1024);
            self.grow_input_zeroizing(new_len);
        }
        self.tmp_dirty = true;
        self.output_dirty = true;
        (&mut self.input[self.filled..], &mut self.output)
    }

    fn can_use_input(&self) -> bool {
        self.consumed < self.filled && self.progress
    }
}

static ACTIVE_DNS_LOOKUPS: AtomicUsize = AtomicUsize::new(0);

struct DnsSlotGuard(&'static AtomicUsize);

impl DnsSlotGuard {
    fn try_acquire(counter: &'static AtomicUsize, limit: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(counter)),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for DnsSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Debug)]
struct GuardedResolver {
    policy: DestinationPolicy,
    fallback_deadline: Option<Instant>,
}

impl GuardedResolver {
    fn resolve_with_budget(
        &self,
        raw_host: &str,
        port: u16,
        cap: Option<Duration>,
    ) -> Result<Vec<SocketAddr>, ureq::Error> {
        self.resolve_with_counter(
            raw_host,
            port,
            cap,
            &ACTIVE_DNS_LOOKUPS,
            MAX_CONCURRENT_DNS_LOOKUPS,
            |host, port| {
                (host, port)
                    .to_socket_addrs()
                    .map(|it| it.take(16).collect::<Vec<_>>())
            },
        )
    }

    fn resolve_with_counter<F>(
        &self,
        raw_host: &str,
        port: u16,
        cap: Option<Duration>,
        counter: &'static AtomicUsize,
        limit: usize,
        lookup_fn: F,
    ) -> Result<Vec<SocketAddr>, ureq::Error>
    where
        F: FnOnce(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
    {
        let deadline = current_send_deadline(self.fallback_deadline);
        let rem = deadline.saturating_duration_since(Instant::now());
        let rem = match cap {
            Some(t) => rem.min(t),
            None => rem,
        };
        if rem.is_zero() {
            return Err(ureq::Error::Timeout(ureq::Timeout::Resolve));
        }

        if let Ok(ip) = raw_host.parse::<IpAddr>() {
            Ok(vec![SocketAddr::new(ip, port)])
        } else {
            let permit = DnsSlotGuard::try_acquire(counter, limit).ok_or_else(|| {
                ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "dns_resolver_saturated",
                ))
            })?;
            let host_owned = raw_host.to_owned();
            let (tx, rx) = mpsc::sync_channel(1);
            std::thread::Builder::new()
                .name("spent-dns".into())
                .spawn(move || {
                    let _permit = permit;
                    let res = lookup_fn(host_owned.as_str(), port);
                    drop(_permit);
                    let _ = tx.send(res);
                })
                .map_err(ureq::Error::Io)?;
            let recv_rem = deadline.saturating_duration_since(Instant::now());
            let recv_rem = match cap {
                Some(t) => recv_rem.min(t),
                None => recv_rem,
            };
            if recv_rem.is_zero() {
                return Err(ureq::Error::Timeout(ureq::Timeout::Resolve));
            }
            match rx.recv_timeout(recv_rem) {
                Ok(Ok(addrs)) => Ok(addrs),
                Ok(Err(_)) => Err(ureq::Error::HostNotFound),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    Err(ureq::Error::Timeout(ureq::Timeout::Resolve))
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(ureq::Error::HostNotFound),
            }
        }
    }
}

impl Resolver for GuardedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().ok_or(ureq::Error::HostNotFound)?;
        let port = uri.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("http") {
                80
            } else {
                443
            }
        });
        let raw_host = host.trim_start_matches('[').trim_end_matches(']');
        let resolved = self.resolve_with_budget(raw_host, port, timeout_std(timeout))?;

        let mut out = self.empty();
        for addr in resolved {
            if !addr_allowed(&self.policy, addr) {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "destination_blocked",
                )));
            }
            if out.len() < 16 {
                out.push(addr);
            }
        }
        if out.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

struct GuardedTcpConnector {
    policy: DestinationPolicy,
}

impl fmt::Debug for GuardedTcpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedTcpConnector")
            .field("policy", &self.policy)
            .finish()
    }
}

struct StreamShutdown(Arc<TcpStream>);

impl ShutdownHandle for StreamShutdown {
    fn shutdown(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

struct GuardedTcpTransport {
    stream: Arc<TcpStream>,
    buffers: ReusableBuffers,
    _shutdown: Arc<StreamShutdown>,
}

impl fmt::Debug for GuardedTcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedTcpTransport").finish()
    }
}

fn timeout_std(timeout: NextTimeout) -> Option<Duration> {
    match timeout.after {
        UreqDuration::Exact(d) => Some(d.max(Duration::from_millis(1))),
        UreqDuration::NotHappening => None,
    }
}

impl Transport for GuardedTcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let dur = timeout_std(timeout);
        self.stream
            .set_write_timeout(dur)
            .map_err(ureq::Error::Io)?;
        let out = &self.buffers.output()[..amount];
        let mut s = &*self.stream;
        s.write_all(out).map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                ureq::Error::Timeout(timeout.reason)
            } else {
                ureq::Error::Io(e)
            }
        })
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let dur = timeout_std(timeout);
        self.stream.set_read_timeout(dur).map_err(ureq::Error::Io)?;
        let buf = self.buffers.input_append_buf();
        let mut s = &*self.stream;
        loop {
            match s.read(buf) {
                Ok(n) => {
                    self.buffers.input_appended(n);
                    return Ok(n > 0);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(e) => return Err(ureq::Error::Io(e)),
            }
        }
    }

    fn is_open(&mut self) -> bool {
        self.stream.peer_addr().is_ok()
    }
}

impl<In: Transport> Connector<In> for GuardedTcpConnector {
    type Out = Either<In, GuardedTcpTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(t) = chained {
            return Ok(Some(Either::A(t)));
        }
        let deadline = current_send_deadline(None);
        let mut last_err = None;
        for &addr in details.addrs.iter() {
            let rem = deadline.saturating_duration_since(Instant::now());
            let connect_timeout = match details.timeout.after {
                UreqDuration::Exact(d) => rem.min(d),
                UreqDuration::NotHappening => rem.min(Duration::from_secs(10)),
            };
            if connect_timeout.is_zero() {
                return Err(ureq::Error::Timeout(ureq::Timeout::Connect));
            }
            if !addr_allowed(&self.policy, addr) {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "destination_blocked",
                )));
            }
            match TcpStream::connect_timeout(&addr, connect_timeout) {
                Ok(stream) => {
                    let peer = stream.peer_addr().map_err(ureq::Error::Io)?;
                    if !addr_allowed(&self.policy, peer) {
                        return Err(ureq::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "destination_blocked",
                        )));
                    }
                    let _ = stream.set_nodelay(true);
                    let stream = Arc::new(stream);
                    let shutdown = Arc::new(StreamShutdown(Arc::clone(&stream)));
                    let weak: std::sync::Weak<dyn ShutdownHandle> = Arc::downgrade(&shutdown) as _;
                    (details.register_shutdown)(weak)?;
                    let buffers = ReusableBuffers::checkout(
                        details.config.input_buffer_size(),
                        current_send_min_output_bytes().min(details.config.output_buffer_size()),
                    );
                    return Ok(Some(Either::B(GuardedTcpTransport {
                        stream,
                        buffers,
                        _shutdown: shutdown,
                    })));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err
            .map(ureq::Error::Io)
            .unwrap_or(ureq::Error::ConnectionFailed))
    }
}

struct StageMarkConnector;

impl fmt::Debug for StageMarkConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StageMarkConnector").finish()
    }
}

impl<In: Transport> Connector<In> for StageMarkConnector {
    type Out = In;

    fn connect(
        &self,
        _details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(t) = chained {
            let gate = ACTIVE_SEND.with(|s| s.pre_wire_gate.borrow_mut().take());
            if let Some(gate_fn) = gate
                && let Err(reason) = gate_fn()
            {
                ACTIVE_SEND.with(|s| {
                    *s.pre_wire_abort_reason.borrow_mut() = Some(reason);
                });
                drop(t);
                return Err(ureq::Error::Io(std::io::Error::other(
                    "pre_wire_gate_aborted",
                )));
            }
            ACTIVE_SEND.with(|s| s.stage.set(STAGE_HTTP_DISPATCH));
            Ok(Some(t))
        } else {
            Ok(None)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportFault {
    DnsFailure,
    DestinationBlocked,
    ConnectTimeout,
    TlsFailure,
    InvalidHeader,
    UnsupportedMethod,
    PreDispatchIo,
    ResponseInterrupted,
    ResponseTooLarge,
    UnsupportedContentEncoding,
    ConnectionLost,
}

impl TransportFault {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsFailure => "dns_failure",
            Self::DestinationBlocked => "destination_blocked",
            Self::ConnectTimeout => "connect_timeout",
            Self::TlsFailure => "tls_failure",
            Self::InvalidHeader => "invalid_header",
            Self::UnsupportedMethod => "unsupported_method",
            Self::PreDispatchIo => "pre_dispatch_io",
            Self::ResponseInterrupted => "response_interrupted",
            Self::ResponseTooLarge => "response_too_large",
            Self::UnsupportedContentEncoding => "unsupported_content_encoding",
            Self::ConnectionLost => "connection_lost",
        }
    }
}

impl fmt::Display for TransportFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub struct HttpRequestSpec<'a> {
    pub method: &'a str,
    pub base_url: &'a str,
    pub resolved_path: &'a str,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Option<&'a [u8]>,
    pub credential: Option<&'a LoadedCredential>,
    pub is_mutation: bool,
    pub timeout_ms: u64,
}

impl fmt::Debug for HttpRequestSpec<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequestSpec")
            .field("method", &self.method)
            .field("body_bytes", &self.body.map_or(0, |b| b.len()))
            .field("authenticated", &self.credential.is_some())
            .field("mutation", &self.is_mutation)
            .finish()
    }
}

struct WireUri(ureq::http::Uri);

impl fmt::Debug for WireUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireUri(<redacted>)")
    }
}

fn build_wire_uri(req: &HttpRequestSpec<'_>) -> Result<WireUri, TransportFault> {
    if let Some((qname, qsecret)) = req.credential.and_then(LoadedCredential::query_param) {
        let cap = req.base_url.len()
            + req.resolved_path.len()
            + 2
            + qname.len()
            + qsecret.len().saturating_mul(3);
        let mut buf = Zeroizing::new(Vec::with_capacity(cap));
        buf.extend_from_slice(req.base_url.as_bytes());
        buf.extend_from_slice(req.resolved_path.as_bytes());
        buf.push(if req.resolved_path.contains('?') {
            b'&'
        } else {
            b'?'
        });
        buf.extend_from_slice(qname.as_bytes());
        buf.push(b'=');
        for chunk in percent_encode(qsecret, RFC3986_UNRESERVED_ENCODE_SET) {
            buf.extend_from_slice(chunk.as_bytes());
        }
        let uri = ureq::http::Uri::from_maybe_shared(Bytes::from_owner(buf))
            .map_err(|_| TransportFault::InvalidHeader)?;
        Ok(WireUri(uri))
    } else {
        let mut buf = Vec::with_capacity(req.base_url.len() + req.resolved_path.len());
        buf.extend_from_slice(req.base_url.as_bytes());
        buf.extend_from_slice(req.resolved_path.as_bytes());
        let uri = ureq::http::Uri::from_maybe_shared(Bytes::from(buf))
            .map_err(|_| TransportFault::InvalidHeader)?;
        Ok(WireUri(uri))
    }
}

pub struct ObservedResponse {
    pub status: u16,
    pub traffic_headers: TrafficResponseHeaders,
    pub body: Vec<u8>,
}

impl fmt::Debug for ObservedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedResponse")
            .field("status", &self.status)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

pub enum TransportResult {
    Response(ObservedResponse),
    PartialResponse {
        status: u16,
        traffic_headers: TrafficResponseHeaders,
        fault: TransportFault,
    },
    LocalAbort(TransportFault),
    Uncertain(TransportFault),
}

impl fmt::Debug for TransportResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response(r) => f.debug_tuple("Response").field(r).finish(),
            Self::PartialResponse { status, fault, .. } => f
                .debug_struct("PartialResponse")
                .field("status", status)
                .field("fault", fault)
                .finish(),
            Self::LocalAbort(fault) => f.debug_tuple("LocalAbort").field(fault).finish(),
            Self::Uncertain(fault) => f.debug_tuple("Uncertain").field(fault).finish(),
        }
    }
}

pub(crate) fn shared_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

fn extract_traffic_headers(headers: &ureq::http::HeaderMap) -> TrafficResponseHeaders {
    let first_str = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    TrafficResponseHeaders {
        retry_after: first_str("retry-after"),
        ratelimit_remaining: first_str("x-ratelimit-remaining"),
        ratelimit_reset: first_str("x-ratelimit-reset"),
    }
}

fn has_unsupported_content_encoding(headers: &ureq::http::HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().any(|val| {
        let Ok(raw) = val.to_str() else {
            return true;
        };
        raw.split(',').any(|part| {
            let token = part.trim();
            !token.is_empty() && !token.eq_ignore_ascii_case("identity")
        })
    })
}

fn classify_ureq_fault(err: &ureq::Error, pre_dispatch: bool) -> TransportFault {
    match err {
        ureq::Error::HostNotFound => TransportFault::DnsFailure,
        ureq::Error::Timeout(_) => {
            if pre_dispatch {
                TransportFault::ConnectTimeout
            } else {
                TransportFault::ConnectionLost
            }
        }
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => TransportFault::TlsFailure,
        ureq::Error::LargeResponseHeader(_, _) => TransportFault::ResponseTooLarge,
        ureq::Error::BadUri(_) | ureq::Error::Http(_) => {
            if pre_dispatch {
                TransportFault::InvalidHeader
            } else {
                TransportFault::ConnectionLost
            }
        }
        ureq::Error::Io(io_err) => {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                TransportFault::DestinationBlocked
            } else if pre_dispatch {
                TransportFault::PreDispatchIo
            } else {
                TransportFault::ConnectionLost
            }
        }
        _ => {
            if pre_dispatch {
                TransportFault::PreDispatchIo
            } else {
                TransportFault::ConnectionLost
            }
        }
    }
}

pub(crate) struct SharedHttpTransport {
    agent: ureq::Agent,
    default_timeout_ms: u64,
}

fn apply_request_options<B>(
    mut builder: ureq::RequestBuilder<B>,
    headers: &[(HeaderName, HeaderValue)],
    auth_header: Option<(HeaderName, HeaderValue)>,
    custom_timeout: Option<Duration>,
) -> ureq::RequestBuilder<B> {
    if let Some(timeout) = custom_timeout {
        builder = builder
            .config()
            .timeout_global(Some(timeout))
            .timeout_connect(Some(timeout.min(Duration::from_secs(10))))
            .timeout_send_request(Some(timeout))
            .timeout_recv_response(Some(timeout))
            .timeout_recv_body(Some(timeout))
            .build();
    }
    let mut has_connection = false;
    for (k, v) in headers {
        if k == CONNECTION {
            has_connection = true;
        }
        builder = builder.header(k.clone(), v.clone());
    }
    if !has_connection {
        builder = builder.header(CONNECTION, HeaderValue::from_static("close"));
    }
    if let Some((k, v)) = auth_header {
        builder = builder.header(k, v);
    }
    builder
}

impl SharedHttpTransport {
    pub(crate) fn new(policy: &DestinationPolicy, default_timeout_ms: u64) -> Self {
        let default_timeout_ms = default_timeout_ms.max(100);
        let timeout = Duration::from_millis(default_timeout_ms);
        let provider = shared_crypto_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::WebPki)
            .unversioned_rustls_crypto_provider(provider)
            .build();

        let config = Config::builder()
            .https_only(matches!(policy, DestinationPolicy::DirectPublicHttps))
            .http_status_as_error(false)
            .accept_encoding("identity")
            .proxy(None)
            .max_redirects(0)
            .max_response_header_size(MAX_RESPONSE_HEADER_BYTES)
            .input_buffer_size(TRANSPORT_INPUT_BUFFER_BYTES)
            .output_buffer_size(TRANSPORT_OUTPUT_BUFFER_BYTES)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .tls_config(tls)
            .timeout_global(Some(timeout))
            .timeout_connect(Some(timeout.min(Duration::from_secs(10))))
            .timeout_send_request(Some(timeout))
            .timeout_recv_response(Some(timeout))
            .timeout_recv_body(Some(timeout))
            .build();

        let connector = GuardedTcpConnector {
            policy: policy.clone(),
        }
        .chain(RustlsConnector::default())
        .chain(StageMarkConnector);
        let resolver = GuardedResolver {
            policy: policy.clone(),
            fallback_deadline: None,
        };
        let agent = ureq::Agent::with_parts(config, connector, resolver);
        Self {
            agent,
            default_timeout_ms,
        }
    }

    pub(crate) fn execute_single_send(&self, req: &HttpRequestSpec<'_>) -> TransportResult {
        self.execute_single_send_gated(req, None).0
    }

    pub(crate) fn execute_single_send_gated(
        &self,
        req: &HttpRequestSpec<'_>,
        pre_wire_gate: Option<PreWireGateFn>,
    ) -> (TransportResult, Option<String>) {
        let wire_uri = match build_wire_uri(req) {
            Ok(u) => u,
            Err(fault) => return (TransportResult::LocalAbort(fault), None),
        };
        let auth_header = req
            .credential
            .and_then(LoadedCredential::authentication_header);
        let mut max_line_len = req
            .method
            .len()
            .saturating_add(
                wire_uri
                    .0
                    .path_and_query()
                    .map_or(1, |pq| pq.as_str().len()),
            )
            .saturating_add(12);
        for (k, v) in &req.headers {
            max_line_len = max_line_len.max(
                k.as_str()
                    .len()
                    .saturating_add(v.as_bytes().len())
                    .saturating_add(4),
            );
        }
        if let Some((k, v)) = &auth_header {
            max_line_len = max_line_len.max(
                k.as_str()
                    .len()
                    .saturating_add(v.as_bytes().len())
                    .saturating_add(4),
            );
        }
        if max_line_len > MAX_REQUEST_LINE_BYTES {
            return (
                TransportResult::LocalAbort(TransportFault::InvalidHeader),
                None,
            );
        }
        let min_output_bytes = if max_line_len > TRANSPORT_INITIAL_OUTPUT_BYTES - 512 {
            TRANSPORT_OUTPUT_BUFFER_BYTES
        } else {
            TRANSPORT_INITIAL_OUTPUT_BYTES
        };

        let timeout_ms = req.timeout_ms.max(100);
        let timeout = Duration::from_millis(timeout_ms);
        let custom_timeout = (timeout_ms != self.default_timeout_ms).then_some(timeout);
        let scope =
            SendScopeGuard::enter(Instant::now() + timeout, min_output_bytes, pre_wire_gate);

        let result = match req.method {
            "GET" => apply_request_options(
                self.agent.get(wire_uri.0),
                &req.headers,
                auth_header,
                custom_timeout,
            )
            .call(),
            "HEAD" => apply_request_options(
                self.agent.head(wire_uri.0),
                &req.headers,
                auth_header,
                custom_timeout,
            )
            .call(),
            "POST" => {
                let r = apply_request_options(
                    self.agent.post(wire_uri.0),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                match req.body {
                    Some(body) => r.send(body),
                    None => r.send_empty(),
                }
            }
            "PUT" => {
                let r = apply_request_options(
                    self.agent.put(wire_uri.0),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                match req.body {
                    Some(body) => r.send(body),
                    None => r.send_empty(),
                }
            }
            "PATCH" => {
                let r = apply_request_options(
                    self.agent.patch(wire_uri.0),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                match req.body {
                    Some(body) => r.send(body),
                    None => r.send_empty(),
                }
            }
            "DELETE" => {
                let r = apply_request_options(
                    self.agent.delete(wire_uri.0),
                    &req.headers,
                    auth_header,
                    custom_timeout,
                );
                if let Some(body) = req.body.filter(|b| !b.is_empty()) {
                    r.force_send_body().send(body)
                } else {
                    r.call()
                }
            }
            _ => {
                return (
                    TransportResult::LocalAbort(TransportFault::UnsupportedMethod),
                    None,
                );
            }
        };

        match result {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let traffic_headers = extract_traffic_headers(resp.headers());
                if has_unsupported_content_encoding(resp.headers()) {
                    return (
                        TransportResult::PartialResponse {
                            status,
                            traffic_headers,
                            fault: TransportFault::UnsupportedContentEncoding,
                        },
                        None,
                    );
                }
                let hint = resp
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .map_or(0, |n| n.min(64 * 1024));
                let mut body = Vec::with_capacity(hint);
                let mut reader = resp
                    .into_body()
                    .into_reader()
                    .take((MAX_RESPONSE_BODY_BYTES + 1) as u64);
                let tr = match reader.read_to_end(&mut body) {
                    Ok(_) if body.len() > MAX_RESPONSE_BODY_BYTES => {
                        TransportResult::PartialResponse {
                            status,
                            traffic_headers,
                            fault: TransportFault::ResponseTooLarge,
                        }
                    }
                    Ok(_) => TransportResult::Response(ObservedResponse {
                        status,
                        traffic_headers,
                        body,
                    }),
                    Err(_) => TransportResult::PartialResponse {
                        status,
                        traffic_headers,
                        fault: TransportFault::ResponseInterrupted,
                    },
                };
                (tr, None)
            }
            Err(err) => {
                let pre_dispatch = scope.stage() == STAGE_PRE_HTTP;
                if pre_dispatch && let Some(reason) = scope.take_pre_wire_abort_reason() {
                    return (
                        TransportResult::LocalAbort(TransportFault::PreDispatchIo),
                        Some(reason),
                    );
                }
                let fault = classify_ureq_fault(&err, pre_dispatch);
                if pre_dispatch {
                    (TransportResult::LocalAbort(fault), None)
                } else {
                    (TransportResult::Uncertain(fault), None)
                }
            }
        }
    }
}

#[cfg(test)]
pub fn execute_single_send(
    policy: &DestinationPolicy,
    req: &HttpRequestSpec<'_>,
) -> TransportResult {
    SharedHttpTransport::new(policy, req.timeout_ms).execute_single_send(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_guard::is_public_ip;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn public_ip_guard_blocks_all_private_and_mapped_ranges() {
        for raw in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_public_ip(ip), "expected blocked: {raw}");
        }
        for raw in ["1.1.1.1", "8.8.8.8", "140.82.114.6", "2606:4700:4700::1111"] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_public_ip(ip), "expected allowed: {raw}");
        }
    }

    #[test]
    fn direct_policy_blocks_loopback_pre_dispatch_and_redacts_debug() {
        let mut sensitive = HeaderValue::from_static("Bearer SENTINEL_SECRET_VALUE");
        sensitive.set_sensitive(true);
        let base_url = format!("https://{}:9", Ipv4Addr::LOCALHOST);
        let body = br#"{"secret":"SENTINEL_BODY"}"#;
        let req = HttpRequestSpec {
            method: "POST",
            base_url: &base_url,
            resolved_path: "/secret-path",
            headers: vec![(HeaderName::from_static("authorization"), sensitive)],
            body: Some(body),
            credential: None,
            is_mutation: true,
            timeout_ms: 2_000,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SENTINEL_SECRET_VALUE"));
        assert!(!dbg.contains("SENTINEL_BODY"));
        assert!(!dbg.contains("secret-path"));
        let wire = build_wire_uri(&req).unwrap();
        assert_eq!(format!("{wire:?}"), "WireUri(<redacted>)");
        match execute_single_send(&DestinationPolicy::DirectPublicHttps, &req) {
            TransportResult::LocalAbort(TransportFault::DestinationBlocked) => {}
            other => panic!("expected DestinationBlocked LocalAbort, got {other:?}"),
        }
    }

    #[test]
    fn tls_provider_negotiates_x25519mlkem768_and_falls_back_to_x25519() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{
            ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig,
            ServerConnection,
        };

        const TEST_CA_DER: &[u8] = &[
            48, 130, 1, 53, 48, 129, 232, 160, 3, 2, 1, 2, 2, 20, 67, 45, 35, 26, 24, 234, 63, 85,
            213, 239, 143, 67, 134, 154, 240, 36, 191, 196, 201, 173, 48, 5, 6, 3, 43, 101, 112,
            48, 24, 49, 22, 48, 20, 6, 3, 85, 4, 3, 12, 13, 115, 112, 101, 110, 116, 45, 116, 101,
            115, 116, 45, 99, 97, 48, 32, 23, 13, 50, 48, 48, 49, 48, 49, 48, 48, 48, 48, 48, 48,
            90, 24, 15, 50, 49, 50, 48, 48, 49, 48, 49, 48, 48, 48, 48, 48, 48, 90, 48, 24, 49, 22,
            48, 20, 6, 3, 85, 4, 3, 12, 13, 115, 112, 101, 110, 116, 45, 116, 101, 115, 116, 45,
            99, 97, 48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0, 191, 216, 27, 91, 177, 17, 116, 3,
            94, 148, 44, 219, 184, 65, 185, 143, 71, 238, 151, 23, 109, 222, 223, 202, 202, 176,
            75, 45, 168, 88, 43, 7, 163, 66, 48, 64, 48, 29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 173,
            168, 218, 50, 111, 227, 240, 217, 161, 4, 165, 51, 181, 247, 106, 19, 170, 167, 187,
            56, 48, 15, 6, 3, 85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 14, 6, 3, 85, 29,
            15, 1, 1, 255, 4, 4, 3, 2, 2, 4, 48, 5, 6, 3, 43, 101, 112, 3, 65, 0, 238, 87, 52, 252,
            51, 119, 40, 54, 158, 228, 90, 202, 30, 64, 69, 181, 60, 208, 218, 50, 76, 138, 93, 78,
            235, 173, 173, 189, 225, 218, 126, 90, 118, 66, 186, 253, 193, 48, 231, 179, 131, 203,
            78, 226, 245, 6, 158, 130, 132, 219, 246, 62, 39, 64, 89, 196, 88, 236, 72, 216, 162,
            216, 187, 0,
        ];
        const TEST_LEAF_DER: &[u8] = &[
            48, 130, 1, 58, 48, 129, 237, 160, 3, 2, 1, 2, 2, 20, 57, 58, 125, 126, 188, 129, 223,
            118, 201, 82, 173, 81, 135, 211, 60, 162, 26, 1, 195, 95, 48, 5, 6, 3, 43, 101, 112,
            48, 24, 49, 22, 48, 20, 6, 3, 85, 4, 3, 12, 13, 115, 112, 101, 110, 116, 45, 116, 101,
            115, 116, 45, 99, 97, 48, 32, 23, 13, 50, 48, 48, 49, 48, 49, 48, 48, 48, 48, 48, 48,
            90, 24, 15, 50, 49, 50, 48, 48, 49, 48, 49, 48, 48, 48, 48, 48, 48, 90, 48, 20, 49, 18,
            48, 16, 6, 3, 85, 4, 3, 12, 9, 108, 111, 99, 97, 108, 104, 111, 115, 116, 48, 42, 48,
            5, 6, 3, 43, 101, 112, 3, 33, 0, 122, 112, 123, 96, 150, 58, 87, 7, 179, 82, 41, 116,
            156, 67, 42, 216, 91, 25, 14, 131, 232, 89, 90, 25, 103, 8, 117, 255, 115, 151, 99, 3,
            163, 75, 48, 73, 48, 12, 6, 3, 85, 29, 19, 1, 1, 255, 4, 2, 48, 0, 48, 14, 6, 3, 85,
            29, 15, 1, 1, 255, 4, 4, 3, 2, 7, 128, 48, 19, 6, 3, 85, 29, 37, 4, 12, 48, 10, 6, 8,
            43, 6, 1, 5, 5, 7, 3, 1, 48, 20, 6, 3, 85, 29, 17, 4, 13, 48, 11, 130, 9, 108, 111, 99,
            97, 108, 104, 111, 115, 116, 48, 5, 6, 3, 43, 101, 112, 3, 65, 0, 132, 171, 72, 72, 87,
            160, 225, 149, 51, 148, 123, 84, 35, 9, 32, 150, 45, 189, 53, 85, 130, 38, 134, 53, 65,
            191, 231, 195, 36, 13, 244, 139, 66, 2, 188, 41, 100, 140, 251, 72, 153, 145, 43, 60,
            167, 201, 96, 194, 51, 168, 0, 181, 98, 68, 86, 168, 135, 230, 171, 54, 143, 125, 95,
            0,
        ];
        const TEST_KEY_DER: &[u8] = &[
            48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32, 182, 38, 194, 163, 133, 251,
            62, 99, 190, 71, 237, 3, 38, 62, 122, 215, 75, 212, 32, 210, 194, 2, 90, 158, 26, 178,
            111, 100, 4, 21, 96, 50,
        ];

        let client_provider = shared_crypto_provider();
        assert_eq!(
            client_provider.kx_groups[0].name(),
            NamedGroup::X25519MLKEM768
        );

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(TEST_CA_DER))
            .expect("valid test CA");
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&client_provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let run_handshake = |server_provider: Arc<rustls::crypto::CryptoProvider>| -> NamedGroup {
            let server_cfg = Arc::new(
                ServerConfig::builder_with_provider(server_provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![CertificateDer::from(TEST_LEAF_DER)],
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER)),
                    )
                    .unwrap(),
            );
            let mut client = ClientConnection::new(
                Arc::clone(&client_cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(server_cfg).unwrap();

            let mut buf = Vec::new();
            for _ in 0..16 {
                buf.clear();
                let _ = client.write_tls(&mut buf);
                if !buf.is_empty() {
                    let mut slice = buf.as_slice();
                    server.read_tls(&mut slice).unwrap();
                    server.process_new_packets().unwrap();
                }
                buf.clear();
                let _ = server.write_tls(&mut buf);
                if !buf.is_empty() {
                    let mut slice = buf.as_slice();
                    client.read_tls(&mut slice).unwrap();
                    client.process_new_packets().unwrap();
                }
                if !client.is_handshaking() && !server.is_handshaking() {
                    break;
                }
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
            server.negotiated_key_exchange_group().unwrap().name()
        };

        let pq_group = run_handshake(shared_crypto_provider());
        assert_eq!(pq_group, NamedGroup::X25519MLKEM768);

        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider
            .kx_groups
            .retain(|g| g.name() == NamedGroup::X25519);
        let classical_group = run_handshake(Arc::new(classical_provider));
        assert_eq!(classical_group, NamedGroup::X25519);
    }

    #[test]
    fn resolver_and_connect_respect_shared_end_to_end_deadline() {
        let resolver = GuardedResolver {
            policy: DestinationPolicy::DirectPublicHttps,
            fallback_deadline: Some(Instant::now() - Duration::from_millis(10)),
        };
        let res = resolver.resolve_with_budget("api.example.com", 443, None);
        assert!(matches!(
            res,
            Err(ureq::Error::Timeout(ureq::Timeout::Resolve))
        ));

        let live_resolver = GuardedResolver {
            policy: DestinationPolicy::DirectPublicHttps,
            fallback_deadline: Some(Instant::now() + Duration::from_millis(200)),
        };
        let ip_addrs = live_resolver
            .resolve_with_budget("1.1.1.1", 443, Some(Duration::ZERO))
            .unwrap_err();
        assert!(matches!(
            ip_addrs,
            ureq::Error::Timeout(ureq::Timeout::Resolve)
        ));
        let ok_addrs = live_resolver
            .resolve_with_budget("1.1.1.1", 443, None)
            .unwrap();
        assert_eq!(ok_addrs.len(), 1);

        let t0 = Instant::now();
        let req = HttpRequestSpec {
            method: "GET",
            base_url: "https://192.0.2.1",
            resolved_path: "/timeout",
            headers: vec![],
            body: None,
            credential: None,
            is_mutation: false,
            timeout_ms: 100,
        };
        let out = execute_single_send(&DestinationPolicy::DirectPublicHttps, &req);
        assert!(matches!(
            out,
            TransportResult::LocalAbort(TransportFault::DestinationBlocked)
        ));
        assert!(t0.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn dns_resolver_slot_cap_holds_until_worker_exit_and_bypasses_literal_ips() {
        static TEST_DNS_ACTIVE: AtomicUsize = AtomicUsize::new(0);
        TEST_DNS_ACTIVE.store(0, Ordering::Release);

        let (tx_in1, rx_in1) = mpsc::sync_channel(1);
        let (tx_rel1, rx_rel1) = mpsc::sync_channel(1);
        let (tx_in2, rx_in2) = mpsc::sync_channel(1);
        let (tx_rel2, rx_rel2) = mpsc::sync_channel(1);

        let r1 = GuardedResolver {
            policy: DestinationPolicy::DirectPublicHttps,
            fallback_deadline: Some(Instant::now() + Duration::from_millis(60)),
        };
        let err1 = r1
            .resolve_with_counter(
                "slow1.invalid",
                443,
                None,
                &TEST_DNS_ACTIVE,
                2,
                move |_, _| {
                    let _ = tx_in1.send(());
                    let _ = rx_rel1.recv_timeout(Duration::from_secs(5));
                    Ok(vec![])
                },
            )
            .unwrap_err();
        assert!(matches!(err1, ureq::Error::Timeout(ureq::Timeout::Resolve)));
        rx_in1.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(TEST_DNS_ACTIVE.load(Ordering::Acquire), 1);

        let r2 = GuardedResolver {
            policy: DestinationPolicy::DirectPublicHttps,
            fallback_deadline: Some(Instant::now() + Duration::from_millis(60)),
        };
        let err2 = r2
            .resolve_with_counter(
                "slow2.invalid",
                443,
                None,
                &TEST_DNS_ACTIVE,
                2,
                move |_, _| {
                    let _ = tx_in2.send(());
                    let _ = rx_rel2.recv_timeout(Duration::from_secs(5));
                    Ok(vec![])
                },
            )
            .unwrap_err();
        assert!(matches!(err2, ureq::Error::Timeout(ureq::Timeout::Resolve)));
        rx_in2.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(TEST_DNS_ACTIVE.load(Ordering::Acquire), 2);

        let r3 = GuardedResolver {
            policy: DestinationPolicy::DirectPublicHttps,
            fallback_deadline: Some(Instant::now() + Duration::from_secs(2)),
        };
        let sat = r3
            .resolve_with_counter("slow3.invalid", 443, None, &TEST_DNS_ACTIVE, 2, |_, _| {
                panic!("saturated lookup must not spawn")
            })
            .unwrap_err();
        assert!(matches!(sat, ureq::Error::Io(_)));
        assert_eq!(
            classify_ureq_fault(&sat, true),
            TransportFault::PreDispatchIo
        );
        assert_eq!(TEST_DNS_ACTIVE.load(Ordering::Acquire), 2);

        let ip_ok = r3
            .resolve_with_counter("1.1.1.1", 443, None, &TEST_DNS_ACTIVE, 2, |_, _| {
                panic!("literal IP must bypass DNS slot")
            })
            .unwrap();
        assert_eq!(ip_ok.len(), 1);

        let _ = tx_rel1.send(());
        let _ = tx_rel2.send(());
        let dl = Instant::now() + Duration::from_secs(2);
        while TEST_DNS_ACTIVE.load(Ordering::Acquire) != 0 && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(TEST_DNS_ACTIVE.load(Ordering::Acquire), 0);

        let recovered = r3
            .resolve_with_counter("ok.invalid", 443, None, &TEST_DNS_ACTIVE, 2, |_, port| {
                Ok(vec![SocketAddr::new(IpAddr::from([1, 1, 1, 1]), port)])
            })
            .unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(TEST_DNS_ACTIVE.load(Ordering::Acquire), 0);
    }

    #[test]
    fn shared_transport_enforces_connection_close_stage_isolation_and_limits() {
        use std::net::TcpListener;
        use std::sync::Barrier;
        use std::sync::atomic::AtomicBool;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_c = Arc::clone(&accepted);
        let saw_close = Arc::new(AtomicUsize::new(0));
        let saw_close_c = Arc::clone(&saw_close);
        let saw_identity = Arc::new(AtomicUsize::new(0));
        let saw_identity_c = Arc::clone(&saw_identity);

        let srv = thread::spawn(move || {
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        accepted_c.fetch_add(1, Ordering::AcqRel);
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let lower = req.to_ascii_lowercase();
                        if lower.contains("connection: close") {
                            saw_close_c.fetch_add(1, Ordering::AcqRel);
                        }
                        if lower.contains("accept-encoding: identity") {
                            saw_identity_c.fetch_add(1, Ordering::AcqRel);
                        }
                        let line = req.lines().next().unwrap_or("");
                        if line.contains("/drop") {
                            drop(s);
                            continue;
                        }
                        if line.contains("/gzip-body") {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789";
                            let _ = s.write_all(resp.as_bytes());
                            continue;
                        }
                        if line.contains("/multi-ce") {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Encoding: identity, BR\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                            let _ = s.write_all(resp.as_bytes());
                            continue;
                        }
                        if line.contains("/bad-ce") {
                            let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Encoding: \xff\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                            let _ = s.write_all(resp);
                            continue;
                        }
                        if line.contains("/identity-ce") {
                            let body = r#"{"ok":true}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: IDENTITY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes());
                            continue;
                        }
                        if line.contains("/big-header") {
                            let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                            for i in 0..20 {
                                resp.push_str(&format!("X-Pad-{i:02}: {}\r\n", "a".repeat(2000)));
                            }
                            resp.push_str("Content-Length: 2\r\nConnection: close\r\n\r\nok");
                            let _ = s.write_all(resp.as_bytes());
                            continue;
                        }
                        if line.contains("/medium-body") {
                            let body = vec![b'm'; 80 * 1024];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(&body);
                            continue;
                        }
                        if line.contains("/oversize-body") {
                            let body = vec![b'x'; MAX_RESPONSE_BODY_BYTES + 128];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(&body);
                            continue;
                        }
                        let body = r#"{"ok":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let policy = DestinationPolicy::LoopbackRelay(addr);
        let shared = Arc::new(SharedHttpTransport::new(&policy, 2_000));
        let base_url = format!("http://{addr}");

        for i in 0..6 {
            let method = if i % 2 == 0 { "GET" } else { "POST" };
            let req = HttpRequestSpec {
                method,
                base_url: &base_url,
                resolved_path: "/ok",
                headers: vec![],
                body: (method == "POST").then_some(b"{}" as &[u8]),
                credential: None,
                is_mutation: method == "POST",
                timeout_ms: 2_000,
            };
            match shared.execute_single_send(&req) {
                TransportResult::Response(r) => {
                    assert_eq!(r.status, 200);
                    assert_eq!(r.body, br#"{"ok":true}"#);
                }
                other => panic!("expected ok response, got {other:?}"),
            }
        }
        assert_eq!(accepted.load(Ordering::Acquire), 6);
        assert_eq!(saw_close.load(Ordering::Acquire), 6);
        assert_eq!(saw_identity.load(Ordering::Acquire), 6);

        let barrier = Arc::new(Barrier::new(2));
        let s1 = Arc::clone(&shared);
        let b1 = Arc::clone(&barrier);
        let t_blocked = thread::spawn(move || {
            b1.wait();
            let req = HttpRequestSpec {
                method: "GET",
                base_url: "http://10.0.0.1:80",
                resolved_path: "/blocked",
                headers: vec![],
                body: None,
                credential: None,
                is_mutation: false,
                timeout_ms: 2_000,
            };
            s1.execute_single_send(&req)
        });

        let s2 = Arc::clone(&shared);
        let b2 = Arc::clone(&barrier);
        let base2 = base_url.clone();
        let t_dropped = thread::spawn(move || {
            b2.wait();
            let req = HttpRequestSpec {
                method: "POST",
                base_url: &base2,
                resolved_path: "/drop",
                headers: vec![],
                body: Some(b"{}"),
                credential: None,
                is_mutation: true,
                timeout_ms: 2_000,
            };
            s2.execute_single_send(&req)
        });

        assert!(matches!(
            t_blocked.join().unwrap(),
            TransportResult::LocalAbort(TransportFault::DestinationBlocked)
        ));
        assert!(matches!(
            t_dropped.join().unwrap(),
            TransportResult::Uncertain(TransportFault::ConnectionLost)
        ));

        let big_hdr_req = HttpRequestSpec {
            method: "GET",
            base_url: &base_url,
            resolved_path: "/big-header",
            headers: vec![],
            body: None,
            credential: None,
            is_mutation: false,
            timeout_ms: 2_000,
        };
        assert!(matches!(
            shared.execute_single_send(&big_hdr_req),
            TransportResult::Uncertain(TransportFault::ResponseTooLarge)
        ));

        let med_req = HttpRequestSpec {
            method: "GET",
            base_url: &base_url,
            resolved_path: "/medium-body",
            headers: vec![],
            body: None,
            credential: None,
            is_mutation: false,
            timeout_ms: 2_000,
        };
        match shared.execute_single_send(&med_req) {
            TransportResult::Response(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(r.body.len(), 80 * 1024);
                assert!(r.body.iter().all(|&b| b == b'm'));
            }
            other => panic!("expected 80 KiB response, got {other:?}"),
        }

        let over_req = HttpRequestSpec {
            method: "GET",
            base_url: &base_url,
            resolved_path: "/oversize-body",
            headers: vec![],
            body: None,
            credential: None,
            is_mutation: false,
            timeout_ms: 2_000,
        };
        assert!(matches!(
            shared.execute_single_send(&over_req),
            TransportResult::PartialResponse {
                status: 200,
                fault: TransportFault::ResponseTooLarge,
                ..
            }
        ));

        let large_hdr_val = HeaderValue::from_str(&"h".repeat(40 * 1024)).unwrap();
        let accepted_before_oversize_hdr = accepted.load(Ordering::Acquire);
        let oversize_hdr_req = HttpRequestSpec {
            method: "POST",
            base_url: &base_url,
            resolved_path: "/ok",
            headers: vec![(HeaderName::from_static("x-oversize"), large_hdr_val)],
            body: Some(b"{}"),
            credential: None,
            is_mutation: true,
            timeout_ms: 2_000,
        };
        assert!(matches!(
            shared.execute_single_send(&oversize_hdr_req),
            TransportResult::LocalAbort(TransportFault::InvalidHeader)
        ));
        assert_eq!(
            accepted.load(Ordering::Acquire),
            accepted_before_oversize_hdr
        );

        let large_query_path = format!("/ok?q={}", "%3D".repeat(7000));
        let large_query_req = HttpRequestSpec {
            method: "GET",
            base_url: &base_url,
            resolved_path: &large_query_path,
            headers: vec![],
            body: None,
            credential: None,
            is_mutation: false,
            timeout_ms: 2_000,
        };
        assert!(matches!(
            shared.execute_single_send(&large_query_req),
            TransportResult::Response(r) if r.status == 200
        ));

        for ce_path in ["/gzip-body", "/multi-ce", "/bad-ce"] {
            let ce_req = HttpRequestSpec {
                method: "GET",
                base_url: &base_url,
                resolved_path: ce_path,
                headers: vec![],
                body: None,
                credential: None,
                is_mutation: false,
                timeout_ms: 2_000,
            };
            assert!(
                matches!(
                    shared.execute_single_send(&ce_req),
                    TransportResult::PartialResponse {
                        status: 200,
                        fault: TransportFault::UnsupportedContentEncoding,
                        ..
                    }
                ),
                "expected unsupported_content_encoding for {ce_path}"
            );
        }

        let identity_req = HttpRequestSpec {
            method: "GET",
            base_url: &base_url,
            resolved_path: "/identity-ce",
            headers: vec![],
            body: None,
            credential: None,
            is_mutation: false,
            timeout_ms: 2_000,
        };
        assert!(matches!(
            shared.execute_single_send(&identity_req),
            TransportResult::Response(r) if r.status == 200 && r.body == br#"{"ok":true}"#
        ));

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn post_connect_pre_wire_gate_aborts_before_http_byte_zero() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let rx_clone = Arc::clone(&received_bytes);
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf) {
                    rx_clone.fetch_add(n, Ordering::AcqRel);
                }
            }
        });

        let base_url = format!("http://{addr}");
        let policy = DestinationPolicy::LoopbackRelay(addr);
        let shared = SharedHttpTransport::new(&policy, 2_000);
        let req = HttpRequestSpec {
            method: "POST",
            base_url: &base_url,
            resolved_path: "/charge",
            headers: vec![],
            body: Some(br#"{"amount":100}"#),
            credential: None,
            is_mutation: true,
            timeout_ms: 2_000,
        };
        let gate: PreWireGateFn = Box::new(|| Err("pre_send_lifecycle_paused".to_owned()));
        let (res, reason) = shared.execute_single_send_gated(&req, Some(gate));
        assert!(matches!(
            res,
            TransportResult::LocalAbort(TransportFault::PreDispatchIo)
        ));
        assert_eq!(reason.as_deref(), Some("pre_send_lifecycle_paused"));
        srv.join().unwrap();
        assert_eq!(received_bytes.load(Ordering::Acquire), 0);
    }
}
