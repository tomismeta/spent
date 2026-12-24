#![forbid(unsafe_code)]

use crate::binding::{CredentialSourceKind, validate_credential_basename};
use crate::json_strict::{
    SecretGuard, canonical_json, decode_strict_object, fingerprint_u64, json_pointer, sha256_hex,
    sha256_hex_parts,
};
use crate::os::openat_nofollow_rdonly_nonblock;
use crate::policy_core::{
    AuthSchemeCore, AuthSelectionDecision, BodyEncodingCore, select_auth_transport,
};
use crate::traffic::TrafficProfile;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use ureq::http::Uri;
use ureq::http::header::{HeaderName, HeaderValue};

pub const TARGET_SCHEMA_VERSION: u32 = 1;
pub const MAX_STATIC_NESTING_DEPTH: usize = 4;
pub const MAX_TARGET_CONFIG_BYTES: usize = 1024 * 1024;

pub fn read_target_config_from_dir(root_dir: &File) -> Result<String, String> {
    let file = openat_nofollow_rdonly_nonblock(root_dir, OsStr::new("target.toml"))
        .map_err(|e| format!("cannot open target.toml: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| format!("cannot stat target.toml: {e}"))?
        .is_file()
    {
        return Err("target.toml must be a regular file".into());
    }
    let mut buf = Vec::new();
    file.take(MAX_TARGET_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read target.toml: {e}"))?;
    if buf.len() > MAX_TARGET_CONFIG_BYTES {
        return Err(format!(
            "target.toml exceeds {MAX_TARGET_CONFIG_BYTES} bytes"
        ));
    }
    String::from_utf8(buf).map_err(|_| "target.toml must be valid UTF-8".to_owned())
}

pub(crate) const RFC3986_UNRESERVED_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub schema: u32,
    pub target: TargetSection,
    pub routes: BTreeMap<String, RouteConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSection {
    pub origin: String,
    #[serde(default)]
    pub traffic: TrafficProfile,
    pub identity_path: Option<String>,
    pub identity_pointer: Option<String>,
    pub loopback_relay: Option<String>,
    pub operator_uid: Option<u32>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: TargetLimits,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScheme {
    #[default]
    Header,
    Basic,
    QueryParam,
}

impl AuthScheme {
    pub const fn to_core(self) -> AuthSchemeCore {
        match self {
            Self::Header => AuthSchemeCore::Header,
            Self::Basic => AuthSchemeCore::Basic,
            Self::QueryParam => AuthSchemeCore::QueryParam,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationMode {
    #[default]
    Pause,
    VerifyOnChange,
}

impl RotationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::VerifyOnChange => "verify_on_change",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub scheme: AuthScheme,
    pub header: Option<String>,
    pub prefix: Option<String>,
    pub credential_file: Option<String>,
    pub systemd_credential: Option<String>,
    pub query_param_name: Option<String>,
    #[serde(default)]
    pub allow_query_secret: bool,
    #[serde(default)]
    pub rotation_mode: RotationMode,
}

#[derive(Clone, Copy, Debug)]
pub struct CredentialTransportProjection {
    pub credential_source: &'static str,
    pub credential_transport: &'static str,
    pub rotation_mode: &'static str,
    pub credential_transport_note: Option<&'static str>,
}

impl AuthConfig {
    pub fn has_credential_source(&self) -> bool {
        self.credential_file.is_some() || self.systemd_credential.is_some()
    }

    pub fn effective_header(&self) -> Option<&str> {
        match self.scheme {
            AuthScheme::Header => Some(self.header.as_deref().unwrap_or("Authorization")),
            AuthScheme::Basic => Some("Authorization"),
            AuthScheme::QueryParam => None,
        }
    }

    pub fn effective_prefix(&self) -> &str {
        self.prefix.as_deref().unwrap_or("Bearer ")
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetLimits {
    #[serde(default = "default_max_unresolved_attempts")]
    pub max_unresolved_attempts: u32,
    #[serde(default = "default_max_attempts_per_work")]
    pub max_attempts_per_work: u32,
    #[serde(default = "default_max_revisions_per_work")]
    pub max_revisions_per_work: u32,
    #[serde(default = "default_max_local_aborts_per_revision")]
    pub max_local_aborts_per_revision: u32,
    #[serde(default = "default_max_work_keys")]
    pub max_work_keys: u64,
    #[serde(default = "default_min_free_disk_bytes")]
    pub min_free_disk_bytes: u64,
    #[serde(default = "default_min_spacing_ms")]
    pub min_spacing_ms: u64,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default)]
    pub shutdown_grace_ms: Option<u64>,
}

impl TargetLimits {
    pub fn effective_shutdown_grace_ms(&self) -> u64 {
        self.shutdown_grace_ms
            .unwrap_or_else(|| self.request_timeout_ms.saturating_add(2_000).min(25_000))
    }
}

impl Default for TargetLimits {
    fn default() -> Self {
        Self {
            max_unresolved_attempts: default_max_unresolved_attempts(),
            max_attempts_per_work: default_max_attempts_per_work(),
            max_revisions_per_work: default_max_revisions_per_work(),
            max_local_aborts_per_revision: default_max_local_aborts_per_revision(),
            max_work_keys: default_max_work_keys(),
            min_free_disk_bytes: default_min_free_disk_bytes(),
            min_spacing_ms: default_min_spacing_ms(),
            max_connections: default_max_connections(),
            max_frame_bytes: default_max_frame_bytes(),
            request_timeout_ms: default_request_timeout_ms(),
            shutdown_grace_ms: None,
        }
    }
}

const fn default_max_unresolved_attempts() -> u32 {
    5
}
const fn default_max_attempts_per_work() -> u32 {
    8
}
const fn default_max_revisions_per_work() -> u32 {
    3
}
const fn default_max_local_aborts_per_revision() -> u32 {
    3
}
const fn default_max_work_keys() -> u64 {
    100_000
}
const fn default_min_free_disk_bytes() -> u64 {
    16 * 1024 * 1024
}
const fn default_min_spacing_ms() -> u64 {
    0
}
const fn default_max_connections() -> usize {
    32
}
const fn default_max_frame_bytes() -> usize {
    256 * 1024
}
const fn default_request_timeout_ms() -> u64 {
    30_000
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    Read,
    Mutation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
    Empty,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathParamType {
    PositiveInteger,
    SafeSegment,
    WorkflowFilename,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyEncoding {
    Json,
    None,
    FormUrlencoded,
}

impl BodyEncoding {
    pub const fn to_core(self) -> BodyEncodingCore {
        match self {
            Self::Json => BodyEncodingCore::Json,
            Self::None => BodyEncodingCore::None,
            Self::FormUrlencoded => BodyEncodingCore::FormUrlencoded,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryType {
    PositiveInteger,
    SafeSegment,
    Boolean,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryEnumRule {
    #[serde(rename = "enum")]
    pub choices: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum QueryRule {
    Type(QueryType),
    Enum(QueryEnumRule),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PositiveLookupConfig {
    pub path: String,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    pub correlation_header: String,
    pub match_attempt_ref_pointer: String,
    pub acceptance_id_pointer: String,
    pub receipt_pointer: Option<String>,
    #[serde(default = "default_max_lookups")]
    pub max_lookups: u32,
}

impl PositiveLookupConfig {
    pub fn resolve_target(&self, attempt_ref: &str) -> Result<String, String> {
        if attempt_ref.is_empty()
            || !attempt_ref
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("invalid attempt_ref for lookup resolution".into());
        }
        let mut target = self.path.replace("{attempt_ref}", attempt_ref);
        if !self.query.is_empty() {
            let mut resolved_query = BTreeMap::new();
            for (k, v) in &self.query {
                let val = if v == "{attempt_ref}" {
                    attempt_ref
                } else if v.contains('{') || v.contains('}') {
                    return Err(format!("invalid placeholder in lookup.query '{k}'"));
                } else {
                    v.as_str()
                };
                resolved_query.insert(k.as_str(), val);
            }
            append_canonical_query(&mut target, &resolved_query);
        }
        Ok(target)
    }
}

const fn default_max_lookups() -> u32 {
    3
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub kind: RouteKind,
    #[serde(default)]
    pub safe_read: bool,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub path_params: BTreeMap<String, PathParamType>,
    #[serde(default)]
    pub body_encoding: Option<BodyEncoding>,
    #[serde(default)]
    pub query_params: BTreeMap<String, QueryRule>,
    #[serde(default)]
    pub query_required: Vec<String>,
    #[serde(default)]
    pub static_query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_required: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_allowed: Option<Vec<String>>,
    #[serde(default)]
    pub static_body: Option<toml::Table>,
    pub success_statuses: Vec<u16>,
    pub response: ResponseKind,
    #[serde(default)]
    pub assert_json: BTreeMap<String, toml::Value>,
    pub receipt_pointer: Option<String>,
    pub idempotency_key_header: Option<String>,
    pub lookup: Option<PositiveLookupConfig>,
    pub work_key_guidance: Option<String>,
    pub example: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ResolvedRequest {
    pub method: String,
    pub resolved_path: String,
    pub has_public_query: bool,
    pub body: Option<Value>,
    pub wire_body: Option<Vec<u8>>,
    pub encoding: BodyEncoding,
}

#[derive(Clone, Debug)]
pub struct PreparedRequest {
    pub route_name: String,
    pub method: String,
    pub resolved_path: String,
    pub canonical_body: String,
    pub wire_body: Option<Vec<u8>>,
    pub encoding: BodyEncoding,
    pub intent_digest: String,
    pub route_snapshot_json: String,
}

impl TargetConfig {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(raw).map_err(|e| {
            if let Some(span) = e.span() {
                let start = span.start.min(raw.len());
                let line = raw.as_bytes()[..start]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count()
                    + 1;
                format!("invalid target.toml syntax or field value at line {line}")
            } else {
                "invalid target.toml syntax or schema".to_owned()
            }
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn credential_transport_projection(
        &self,
        loaded_source: Option<CredentialSourceKind>,
    ) -> CredentialTransportProjection {
        let is_relay = self.target.loopback_relay.is_some();
        let credential_source = if let Some(kind) = loaded_source {
            kind.as_str()
        } else if is_relay {
            "loopback_relay_passthrough"
        } else if self.target.auth.credential_file.is_some() {
            "private_file"
        } else if self.target.auth.systemd_credential.is_some() {
            "systemd_credential"
        } else {
            "unauthenticated"
        };
        let (credential_transport, credential_transport_note) = if !self
            .target
            .auth
            .has_credential_source()
        {
            if is_relay {
                ("loopback_relay_passthrough", None)
            } else {
                ("unauthenticated", None)
            }
        } else {
            match self.target.auth.scheme {
                AuthScheme::Header => ("header", None),
                AuthScheme::Basic => ("basic", None),
                AuthScheme::QueryParam => (
                    "query_param_url_exposed",
                    Some(
                        "The credential is sent in the HTTPS request URL and may be recorded by upstream servers or intermediaries.",
                    ),
                ),
            }
        };
        CredentialTransportProjection {
            credential_source,
            credential_transport,
            rotation_mode: self.target.auth.rotation_mode.as_str(),
            credential_transport_note,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != TARGET_SCHEMA_VERSION {
            return Err(format!(
                "unsupported target.toml schema {} (expected {TARGET_SCHEMA_VERSION})",
                self.schema
            ));
        }
        validate_https_origin(&self.target.origin)?;

        if self.target.auth.credential_file.is_some()
            && self.target.auth.systemd_credential.is_some()
        {
            return Err(
                "target.auth.credential_file and target.auth.systemd_credential are mutually exclusive"
                    .into(),
            );
        }
        if let Some(ref cf) = self.target.auth.credential_file {
            validate_credential_basename("credential_file", cf)?;
        }
        if let Some(ref sc) = self.target.auth.systemd_credential {
            validate_credential_basename("systemd_credential", sc)?;
        }
        if let Some(relay) = self.target.loopback_relay.as_deref() {
            validate_loopback_relay_origin(relay)?;
        }
        validate_auth_config(&self.target.auth, self.target.loopback_relay.is_some())?;

        let auth_header = self.target.auth.effective_header();
        let mut seen_headers = BTreeSet::new();
        for (k, v) in &self.target.headers {
            if HeaderName::from_bytes(k.as_bytes()).is_err() || HeaderValue::from_str(v).is_err() {
                return Err(format!("invalid static header {k:?}"));
            }
            if !seen_headers.insert(k.to_ascii_lowercase()) {
                return Err(format!(
                    "duplicate case-insensitive static header in [target.headers]: {k}"
                ));
            }
            if is_reserved_static_header(k)
                || auth_header.is_some_and(|ah| k.eq_ignore_ascii_case(ah))
            {
                return Err(format!("forbidden static header in [target.headers]: {k}"));
            }
        }
        if let Some(ip) = &self.target.identity_path {
            validate_clean_path("target.identity_path", ip)?;
            let Some(ptr) = self.target.identity_pointer.as_deref() else {
                return Err("target.identity_path requires target.identity_pointer".into());
            };
            if !ptr.starts_with('/') {
                return Err(format!(
                    "target.identity_pointer must start with '/': {ptr}"
                ));
            }
        } else if self.target.identity_pointer.is_some() {
            return Err("target.identity_pointer requires target.identity_path".into());
        }
        if self.target.auth.rotation_mode == RotationMode::VerifyOnChange
            && (!self.target.auth.has_credential_source()
                || self.target.identity_path.is_none()
                || self.target.identity_pointer.is_none())
        {
            return Err(
                "rotation_mode = \"verify_on_change\" requires a credential source, target.identity_path, and target.identity_pointer"
                    .into(),
            );
        }
        let lim = &self.target.limits;
        if lim.max_attempts_per_work == 0
            || lim.max_revisions_per_work == 0
            || lim.max_local_aborts_per_revision == 0
            || lim.max_unresolved_attempts == 0
            || lim.max_work_keys == 0
            || lim.max_connections == 0
            || lim.max_frame_bytes < 4096
            || lim.max_frame_bytes > crate::ipc::MAX_IPC_REQUEST_BYTES
            || lim.request_timeout_ms == 0
        {
            return Err(
                "target.limits values must be positive (max_frame_bytes in 4096..=1048576)".into(),
            );
        }
        if let Some(grace) = lim.shutdown_grace_ms
            && !(1..=25_000).contains(&grace)
        {
            return Err("target.limits.shutdown_grace_ms must be in 1..=25000".into());
        }
        if self.routes.is_empty() {
            return Err("target.toml must declare at least one route".into());
        }
        let query_auth_name = (self.target.auth.scheme == AuthScheme::QueryParam)
            .then_some(self.target.auth.query_param_name.as_deref())
            .flatten();
        for (name, route) in &self.routes {
            route
                .validate(name, auth_header, query_auth_name, &self.target.headers)
                .map_err(|e| format!("route '{name}': {e}"))?;
        }
        Ok(())
    }

    pub fn effective_base_url(&self) -> &str {
        self.target
            .loopback_relay
            .as_deref()
            .unwrap_or(&self.target.origin)
    }

    pub fn has_safe_probe_route(&self) -> bool {
        self.target.identity_path.is_some()
            || self.routes.values().any(|r| {
                r.kind == RouteKind::Read
                    && r.safe_read
                    && r.path_params.is_empty()
                    && r.query_required.is_empty()
            })
    }
}

impl RouteConfig {
    pub fn effective_body_encoding(&self) -> BodyEncoding {
        match (self.kind, self.body_encoding) {
            (RouteKind::Read, _) => BodyEncoding::None,
            (RouteKind::Mutation, Some(enc)) => enc,
            (RouteKind::Mutation, None) => BodyEncoding::Json,
        }
    }

    pub fn body_required(&self) -> &[String] {
        self.body_required.as_deref().unwrap_or(&[])
    }

    pub fn body_allowed(&self) -> &[String] {
        self.body_allowed.as_deref().unwrap_or(&[])
    }

    pub fn validate(
        &self,
        _name: &str,
        auth_header: Option<&str>,
        query_auth_name: Option<&str>,
        target_headers: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let method = self.method.as_str();
        match self.kind {
            RouteKind::Read => {
                if !self.safe_read {
                    return Err("read routes must explicitly set safe_read = true".into());
                }
                if !matches!(method, "GET" | "HEAD") {
                    return Err(format!("read route must use GET or HEAD, got {method}"));
                }
                if self.lookup.is_some() || self.idempotency_key_header.is_some() {
                    return Err(
                        "read routes cannot configure lookup or idempotency_key_header".into(),
                    );
                }
                if !matches!(self.body_encoding, None | Some(BodyEncoding::None)) {
                    return Err("read routes only support body_encoding = \"none\"".into());
                }
            }
            RouteKind::Mutation => {
                if self.safe_read {
                    return Err("mutation routes must not set safe_read = true".into());
                }
                if !matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
                    return Err(format!(
                        "mutation route must use POST/PUT/PATCH/DELETE, got {method}"
                    ));
                }
            }
        }
        let effective_encoding = self.effective_body_encoding();
        if effective_encoding == BodyEncoding::None
            && (self.body_required.is_some()
                || self.body_allowed.is_some()
                || self.static_body.is_some())
        {
            return Err(
                "routes with body_encoding = \"none\" cannot declare body_required, body_allowed, or static_body"
                    .into(),
            );
        }

        validate_clean_path("route.path", &self.path)?;
        let placeholders = extract_placeholders(&self.path)?;
        let placeholder_set: BTreeSet<&String> = placeholders.iter().collect();
        let declared: BTreeSet<&String> = self.path_params.keys().collect();
        if placeholder_set != declared {
            return Err("path placeholders and path_params keys must match exactly".into());
        }

        for (qname, qrule) in &self.query_params {
            validate_query_name("query_params", qname)?;
            if query_auth_name.is_some_and(|qa| qname.eq_ignore_ascii_case(qa)) {
                return Err(format!(
                    "query_params '{qname}' collides with target.auth.query_param_name"
                ));
            }
            if let QueryRule::Enum(rule) = qrule {
                if rule.choices.is_empty() {
                    return Err(format!(
                        "query_params '{qname}' enum choices must be non-empty"
                    ));
                }
                let mut seen_choices = BTreeSet::new();
                for choice in &rule.choices {
                    if choice.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(format!(
                            "query_params '{qname}' enum choice contains forbidden control characters"
                        ));
                    }
                    if !seen_choices.insert(choice.as_str()) {
                        return Err(format!(
                            "query_params '{qname}' contains duplicate enum choice '{choice}'"
                        ));
                    }
                }
            }
        }
        for (qname, qval) in &self.static_query {
            validate_query_name("static_query", qname)?;
            if query_auth_name.is_some_and(|qa| qname.eq_ignore_ascii_case(qa)) {
                return Err(format!(
                    "static_query '{qname}' collides with target.auth.query_param_name"
                ));
            }
            if qval.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(format!(
                    "static_query '{qname}' contains forbidden control characters"
                ));
            }
        }
        let mut query_req_seen = BTreeSet::new();
        for req in &self.query_required {
            if !query_req_seen.insert(req.as_str()) {
                return Err(format!("duplicate query_required entry '{req}'"));
            }
            if !self.query_params.contains_key(req) {
                return Err(format!(
                    "query_required field '{req}' must also appear in query_params"
                ));
            }
        }

        let mut allowed_set = BTreeSet::new();
        for al in self.body_allowed() {
            if !allowed_set.insert(al.as_str()) {
                return Err(format!("duplicate body_allowed entry '{al}'"));
            }
        }
        let mut body_req_seen = BTreeSet::new();
        for req in self.body_required() {
            if !body_req_seen.insert(req.as_str()) {
                return Err(format!("duplicate body_required entry '{req}'"));
            }
            if !allowed_set.contains(req.as_str()) {
                return Err(format!(
                    "body_required field '{req}' must also appear in body_allowed"
                ));
            }
        }

        let mut namespaces: BTreeMap<&str, &'static str> = BTreeMap::new();
        for key in self.path_params.keys() {
            namespaces.insert(key.as_str(), "path_params");
        }
        for key in self.query_params.keys() {
            if let Some(prev) = namespaces.insert(key.as_str(), "query_params") {
                return Err(format!(
                    "field '{key}' cannot appear in both {prev} and query_params"
                ));
            }
        }
        for key in self.body_allowed() {
            if let Some(prev) = namespaces.insert(key.as_str(), "body_allowed") {
                return Err(format!(
                    "field '{key}' cannot appear in both {prev} and body_allowed"
                ));
            }
        }
        for key in self.static_query.keys() {
            if let Some(prev) = namespaces.insert(key.as_str(), "static_query") {
                return Err(format!(
                    "field '{key}' cannot appear in both {prev} and static_query"
                ));
            }
        }
        if let Some(sb) = &self.static_body {
            for key in sb.keys() {
                if let Some(prev) = namespaces.insert(key.as_str(), "static_body") {
                    return Err(format!(
                        "field '{key}' cannot appear in both {prev} and static_body"
                    ));
                }
            }
            let v = toml_value_to_json(&toml::Value::Table(sb.clone()))?;
            check_depth(&v, 0)?;
            if effective_encoding == BodyEncoding::FormUrlencoded {
                let Value::Object(ref static_map) = v else {
                    return Err("static_body must be a table".into());
                };
                encode_form(static_map)?;
            }
        }
        if effective_encoding == BodyEncoding::FormUrlencoded {
            let mut form_keys: Vec<&str> = self.body_allowed().iter().map(String::as_str).collect();
            if let Some(sb) = &self.static_body {
                form_keys.extend(sb.keys().map(String::as_str));
            }
            validate_form_keys(&form_keys)?;
        }

        if self.success_statuses.is_empty()
            || !self
                .success_statuses
                .iter()
                .all(|&c| (200..300).contains(&c))
        {
            return Err("success_statuses must contain one or more 2xx status codes".into());
        }
        let mut seen_statuses = BTreeSet::new();
        for &code in &self.success_statuses {
            if !seen_statuses.insert(code) {
                return Err(format!("duplicate status code {code} in success_statuses"));
            }
        }
        if self.response == ResponseKind::Empty
            && (self.receipt_pointer.is_some() || !self.assert_json.is_empty())
        {
            return Err(
                "empty response routes cannot declare receipt_pointer or assert_json".into(),
            );
        }
        if let Some(r) = &self.receipt_pointer
            && !r.starts_with('/')
        {
            return Err(format!(
                "receipt_pointer must be a JSON pointer starting with '/': {r}"
            ));
        }
        for ptr in self.assert_json.keys() {
            if !ptr.starts_with('/') {
                return Err(format!("assert_json key must start with '/': {ptr}"));
            }
        }
        if let Some(idem) = &self.idempotency_key_header {
            validate_custom_header_name(
                "idempotency_key_header",
                idem,
                auth_header,
                target_headers,
            )?;
        }
        if let Some(lk) = &self.lookup {
            validate_clean_path("lookup.path", &lk.path)?;
            let lk_placeholders = extract_placeholders(&lk.path)?;
            if !lk_placeholders.iter().all(|p| p == "attempt_ref") {
                return Err("lookup.path may only contain the {attempt_ref} placeholder".into());
            }
            for (qname, qval) in &lk.query {
                validate_query_name("lookup.query", qname)?;
                if query_auth_name.is_some_and(|qa| qname.eq_ignore_ascii_case(qa)) {
                    return Err(format!(
                        "lookup.query '{qname}' collides with target.auth.query_param_name"
                    ));
                }
                if qval != "{attempt_ref}" {
                    if qval.contains('{') || qval.contains('}') {
                        return Err(format!(
                            "lookup.query '{qname}' may only use exact '{{attempt_ref}}' placeholder or fixed literal"
                        ));
                    }
                    if qval.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(format!(
                            "lookup.query '{qname}' contains forbidden control characters"
                        ));
                    }
                }
            }
            validate_custom_header_name(
                "lookup.correlation_header",
                &lk.correlation_header,
                auth_header,
                target_headers,
            )?;
            if let Some(idem) = &self.idempotency_key_header
                && lk.correlation_header.eq_ignore_ascii_case(idem)
            {
                return Err(
                    "lookup.correlation_header must be distinct from idempotency_key_header".into(),
                );
            }
            if !lk.match_attempt_ref_pointer.starts_with('/')
                || !lk.acceptance_id_pointer.starts_with('/')
            {
                return Err("lookup JSON pointers must start with '/'".into());
            }
            if let Some(rptr) = &lk.receipt_pointer
                && !rptr.starts_with('/')
            {
                return Err("lookup.receipt_pointer must start with '/'".into());
            }
            if lk.max_lookups == 0 || lk.max_lookups > 10 {
                return Err("lookup.max_lookups must be in 1..=10".into());
            }
        }
        if let Some(ex) = &self.example {
            match self.kind {
                RouteKind::Read => {
                    self.resolve_request(ex.as_bytes())
                        .map_err(|e| format!("invalid route example JSON: {e}"))?;
                }
                RouteKind::Mutation => {
                    self.prepare_request(
                        "example_check",
                        "example",
                        &BTreeMap::new(),
                        ex.as_bytes(),
                    )
                    .map_err(|e| format!("invalid route example JSON: {e}"))?;
                }
            }
        }
        Ok(())
    }

    pub fn parsed_example(&self) -> Option<Value> {
        self.example
            .as_deref()
            .and_then(|s| decode_strict_object(s.as_bytes(), None).ok())
    }

    pub fn resolve_request(&self, raw_params_json: &[u8]) -> Result<ResolvedRequest, String> {
        let parsed = decode_strict_object(raw_params_json, None)
            .map_err(|e| format!("invalid request JSON: {e}"))?;
        let Value::Object(mut obj) = parsed else {
            return Err("request parameters must be a JSON object".into());
        };

        let body_allowed = self.body_allowed();
        let allowed_set: BTreeSet<&str> = body_allowed.iter().map(String::as_str).collect();
        for key in obj.keys() {
            if !self.path_params.contains_key(key)
                && !self.query_params.contains_key(key)
                && !allowed_set.contains(key.as_str())
            {
                return Err(format!(
                    "undeclared parameter '{key}'; check route parameters with `spent capabilities`"
                ));
            }
        }

        let mut resolved_path = self.path.clone();
        for (pname, ptype) in &self.path_params {
            let val = obj
                .remove(pname)
                .ok_or_else(|| format!("missing required path parameter '{pname}'"))?;
            let formatted = validate_path_param(pname, &val, *ptype)?;
            resolved_path = resolved_path.replace(&format!("{{{pname}}}"), &formatted);
        }

        for req in &self.query_required {
            if !obj.contains_key(req) {
                return Err(format!("missing required query parameter '{req}'"));
            }
        }
        let mut query_values: BTreeMap<&str, String> = BTreeMap::new();
        for (qname, qrule) in &self.query_params {
            if let Some(val) = obj.remove(qname) {
                let formatted = validate_query_param(qname, &val, qrule)?;
                query_values.insert(qname.as_str(), formatted);
            }
        }
        for (qname, qval) in &self.static_query {
            if query_values.insert(qname.as_str(), qval.clone()).is_some() {
                return Err(format!(
                    "caller attempted to override static query parameter '{qname}'"
                ));
            }
        }
        let has_public_query = !query_values.is_empty();
        if has_public_query {
            let refs: BTreeMap<&str, &str> =
                query_values.iter().map(|(k, v)| (*k, v.as_str())).collect();
            append_canonical_query(&mut resolved_path, &refs);
        }

        let encoding = self.effective_body_encoding();
        let (body, wire_body) = match encoding {
            BodyEncoding::None => {
                if !obj.is_empty() {
                    return Err("bodyless route does not accept body parameters".into());
                }
                (None, None)
            }
            BodyEncoding::Json | BodyEncoding::FormUrlencoded => {
                for req in self.body_required() {
                    if !obj.contains_key(req) {
                        return Err(format!("missing required body field '{req}'"));
                    }
                }
                let mut body_map = Map::new();
                for key in body_allowed {
                    if let Some(v) = obj.remove(key) {
                        body_map.insert(key.clone(), v);
                    }
                }
                if let Some(sb) = &self.static_body {
                    let static_json = toml_value_to_json(&toml::Value::Table(sb.clone()))?;
                    if let Value::Object(static_obj) = static_json {
                        for (k, sv) in static_obj {
                            if body_map.insert(k.clone(), sv).is_some() {
                                return Err(format!(
                                    "caller attempted to override protected static field '{k}'"
                                ));
                            }
                        }
                    }
                }
                let wire_body = if encoding == BodyEncoding::FormUrlencoded {
                    Some(encode_form(&body_map)?)
                } else {
                    None
                };
                (Some(Value::Object(body_map)), wire_body)
            }
        };

        Ok(ResolvedRequest {
            method: self.method.clone(),
            resolved_path,
            has_public_query,
            body,
            wire_body,
            encoding,
        })
    }

    pub fn compile_assertions(&self) -> Result<Vec<(String, Value)>, String> {
        let mut out = Vec::with_capacity(self.assert_json.len());
        for (ptr, expected_toml) in &self.assert_json {
            out.push((ptr.clone(), toml_value_to_json(expected_toml)?));
        }
        Ok(out)
    }

    pub fn prepare_from_resolved(
        &self,
        route_name: &str,
        binding_fp: &str,
        target_headers: &BTreeMap<String, String>,
        resolved: ResolvedRequest,
        snapshot_json: Option<&str>,
    ) -> Result<PreparedRequest, String> {
        let canonical_body = canonical_json(resolved.body.as_ref().unwrap_or(&Value::Null));

        let mut intent_obj = Map::new();
        intent_obj.insert("binding_fp".into(), Value::String(binding_fp.to_owned()));
        intent_obj.insert("route".into(), Value::String(route_name.to_owned()));
        intent_obj.insert("method".into(), Value::String(resolved.method.clone()));
        intent_obj.insert("path".into(), Value::String(resolved.resolved_path.clone()));
        let mut hdrs = Map::new();
        for (k, v) in target_headers {
            hdrs.insert(k.to_ascii_lowercase(), Value::String(v.clone()));
        }
        intent_obj.insert("headers".into(), Value::Object(hdrs));

        let use_v2 = resolved.has_public_query || resolved.encoding != BodyEncoding::Json;
        if use_v2 {
            intent_obj.insert(
                "body_encoding".into(),
                serde_json::to_value(resolved.encoding)
                    .map_err(|e| format!("body_encoding encode: {e}"))?,
            );
        }
        intent_obj.insert("body".into(), resolved.body.unwrap_or(Value::Null));

        let canonical_intent = canonical_json(&Value::Object(intent_obj));
        let intent_digest = if use_v2 {
            sha256_hex_parts(&[b"spent-intent-v2\0", canonical_intent.as_bytes()])
        } else {
            sha256_hex(canonical_intent.as_bytes())
        };
        let route_snapshot_json = match snapshot_json {
            Some(s) => s.to_owned(),
            None => {
                serde_json::to_string(self).map_err(|e| format!("route snapshot encode: {e}"))?
            }
        };

        Ok(PreparedRequest {
            route_name: route_name.to_owned(),
            method: resolved.method,
            resolved_path: resolved.resolved_path,
            canonical_body,
            wire_body: resolved.wire_body,
            encoding: resolved.encoding,
            intent_digest,
            route_snapshot_json,
        })
    }

    pub fn prepare_request(
        &self,
        route_name: &str,
        binding_fp: &str,
        target_headers: &BTreeMap<String, String>,
        raw_params_json: &[u8],
    ) -> Result<PreparedRequest, String> {
        let resolved = self.resolve_request(raw_params_json)?;
        self.prepare_from_resolved(route_name, binding_fp, target_headers, resolved, None)
    }

    pub fn validate_read_response_with_assertions(
        &self,
        status: u16,
        body: &[u8],
        guard: Option<SecretGuard<'_>>,
        assertions: &[(String, Value)],
    ) -> Result<Option<Value>, String> {
        if !self.success_statuses.contains(&status) {
            return Err(format!("unexpected HTTP status {status}"));
        }
        match self.response {
            ResponseKind::Empty => {
                if !body.is_empty() {
                    return Err("expected empty response body".into());
                }
                Ok(None)
            }
            ResponseKind::Json => {
                let value = crate::json_strict::decode_strict(body, guard)
                    .map_err(|e| format!("invalid upstream JSON: {e}"))?;
                for (ptr, expected) in assertions {
                    let actual = json_pointer(&value, ptr)
                        .ok_or_else(|| format!("missing required response assertion {ptr}"))?;
                    if actual != expected {
                        return Err(format!("response assertion failed at {ptr}"));
                    }
                }
                Ok(Some(value))
            }
        }
    }

    pub fn validate_read_response(
        &self,
        status: u16,
        body: &[u8],
        guard: Option<SecretGuard<'_>>,
    ) -> Result<Option<Value>, String> {
        let assertions = self.compile_assertions()?;
        self.validate_read_response_with_assertions(status, body, guard, &assertions)
    }

    pub fn validate_success_response(
        &self,
        status: u16,
        body: &[u8],
        guard: Option<SecretGuard<'_>>,
    ) -> Result<Option<(u64, String)>, String> {
        let parsed = self.validate_read_response(status, body, guard)?;
        if let Some(ptr) = &self.receipt_pointer {
            let value = parsed.as_ref().ok_or_else(|| "empty response".to_owned())?;
            let extracted = json_pointer(value, ptr)
                .ok_or_else(|| format!("missing receipt field at {ptr}"))?;
            if extracted.is_null() {
                return Err(format!("null receipt field at {ptr}"));
            }
            let canon = canonical_json(extracted);
            let fp = fingerprint_u64("spent.receipt.v1", canon.as_bytes());
            Ok(Some((fp, canon)))
        } else {
            Ok(None)
        }
    }

    pub fn guarantee_sentence(&self) -> String {
        match self.kind {
            RouteKind::Read => {
                "Safe read-only operation subject to target traffic protection.".into()
            }
            RouteKind::Mutation => {
                if self.lookup.is_some() {
                    "At-most-once local dispatch with bounded positive-only lookup on unknown outcomes."
                        .into()
                } else if self.response == ResponseKind::Empty {
                    "At-most-once local dispatch; 204 empty success records dispatched_unverified and unknown outcomes hold for operator reconciliation."
                        .into()
                } else {
                    "At-most-once local dispatch; unknown outcomes fail closed and hold for operator reconciliation."
                        .into()
                }
            }
        }
    }
}

fn is_reserved_static_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("accept-encoding")
        || name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-type")
}

fn validate_auth_config(auth: &AuthConfig, loopback_relay: bool) -> Result<(), String> {
    let decision = select_auth_transport(
        auth.scheme.to_core(),
        auth.has_credential_source(),
        auth.allow_query_secret,
        auth.query_param_name.is_some(),
        loopback_relay,
    );
    if decision == AuthSelectionDecision::Rejected {
        return Err(match (loopback_relay, auth.scheme) {
            (true, _) => {
                "loopback_relay mode forbids daemon-held credential_file or systemd_credential and authenticated auth schemes (no-credential passthrough only)"
                    .into()
            }
            (false, AuthScheme::Header) => {
                "query_param_name and allow_query_secret are forbidden for scheme = \"header\""
                    .into()
            }
            (false, AuthScheme::Basic) => {
                "scheme = \"basic\" requires a credential source and forbids query_param_name/allow_query_secret"
                    .into()
            }
            (false, AuthScheme::QueryParam) => {
                "scheme = \"query_param\" requires a credential source, query_param_name, and allow_query_secret = true"
                    .into()
            }
        });
    }
    match auth.scheme {
        AuthScheme::Header => {
            let header = auth.effective_header().unwrap_or("Authorization");
            if header.is_empty() || HeaderName::from_bytes(header.as_bytes()).is_err() {
                return Err(format!("invalid target.auth.header: {header:?}"));
            }
            if header.eq_ignore_ascii_case("host")
                || header.eq_ignore_ascii_case("connection")
                || header.eq_ignore_ascii_case("accept-encoding")
                || header.eq_ignore_ascii_case("content-length")
                || header.eq_ignore_ascii_case("transfer-encoding")
                || header.eq_ignore_ascii_case("content-type")
            {
                return Err(format!("forbidden target.auth.header: {header}"));
            }
            if auth
                .effective_prefix()
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f)
            {
                return Err("target.auth.prefix contains forbidden control characters".into());
            }
        }
        AuthScheme::Basic => {
            if auth.header.is_some() || auth.prefix.is_some() {
                return Err("header and prefix are forbidden with scheme = \"basic\"".into());
            }
        }
        AuthScheme::QueryParam => {
            if auth.header.is_some() || auth.prefix.is_some() {
                return Err("header and prefix are forbidden with scheme = \"query_param\"".into());
            }
            let name = auth
                .query_param_name
                .as_deref()
                .ok_or_else(|| "scheme = \"query_param\" requires query_param_name".to_owned())?;
            validate_query_name("target.auth.query_param_name", name)?;
        }
    }
    Ok(())
}

fn validate_https_origin(origin: &str) -> Result<(), String> {
    if origin.contains('#') || origin.contains('?') || origin.ends_with('/') {
        return Err(format!(
            "target.origin must be a clean https://host[:port] origin without path, query, or fragment: {origin}"
        ));
    }
    let uri: Uri = origin
        .parse()
        .map_err(|_| format!("invalid target.origin URI: {origin}"))?;
    if uri.scheme_str() != Some("https") {
        return Err(format!(
            "direct target.origin must use https://, got: {origin}"
        ));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| format!("target.origin missing host: {origin}"))?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err(format!(
            "target.origin must not include userinfo or empty host: {origin}"
        ));
    }
    let expected = format!("https://{}", authority.as_str());
    if origin != expected {
        return Err(format!(
            "target.origin must be canonical https://host[:port] with no path/query/fragment: {origin}"
        ));
    }
    Ok(())
}

fn validate_loopback_relay_origin(relay: &str) -> Result<(), String> {
    if relay.contains('#') || relay.contains('?') || relay.ends_with('/') {
        return Err(format!(
            "loopback_relay must be scheme://127.0.0.1:port or scheme://[::1]:port without path/query/fragment: {relay}"
        ));
    }
    let uri: Uri = relay
        .parse()
        .map_err(|_| format!("invalid loopback_relay URI: {relay}"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    if scheme != "http" && scheme != "https" {
        return Err(format!("loopback_relay must use http or https: {relay}"));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| format!("loopback_relay missing authority: {relay}"))?;
    if authority.as_str().contains('@') || uri.port_u16().is_none() {
        return Err(format!(
            "loopback_relay must specify explicit loopback host:port without userinfo: {relay}"
        ));
    }
    let host = authority.host();
    if host != "127.0.0.1" && host != "[::1]" {
        return Err(format!(
            "loopback_relay must target explicit loopback address with port, got: {relay}"
        ));
    }
    let expected = format!("{scheme}://{}", authority.as_str());
    if relay != expected {
        return Err(format!(
            "loopback_relay must not contain path, query, or fragment: {relay}"
        ));
    }
    Ok(())
}

fn validate_clean_path(label: &str, path: &str) -> Result<(), String> {
    if !path.starts_with('/')
        || path.contains("..")
        || path.contains('?')
        || path.contains('#')
        || path.contains('\\')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(format!(
            "invalid {label}: must be a clean absolute path without query, fragment, or whitespace"
        ));
    }
    Ok(())
}

fn validate_custom_header_name(
    label: &str,
    header: &str,
    auth_header: Option<&str>,
    target_headers: &BTreeMap<String, String>,
) -> Result<(), String> {
    if header.is_empty() || ureq::http::header::HeaderName::from_bytes(header.as_bytes()).is_err() {
        return Err(format!("invalid {label}: {header:?}"));
    }
    if header.eq_ignore_ascii_case("authorization")
        || header.eq_ignore_ascii_case("connection")
        || header.eq_ignore_ascii_case("accept-encoding")
        || header.eq_ignore_ascii_case("host")
        || header.eq_ignore_ascii_case("content-length")
        || header.eq_ignore_ascii_case("transfer-encoding")
        || header.eq_ignore_ascii_case("content-type")
        || auth_header.is_some_and(|ah| header.eq_ignore_ascii_case(ah))
        || target_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case(header))
    {
        return Err(format!(
            "{label} '{header}' collides with a reserved, auth, or static header"
        ));
    }
    Ok(())
}

pub fn encode_form(fields: &Map<String, Value>) -> Result<Vec<u8>, String> {
    let mut keys: Vec<&String> = fields.keys().collect();
    keys.sort();
    let mut out = Vec::new();
    for (idx, key) in keys.iter().enumerate() {
        let val = &fields[*key];
        let rendered: String = match val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => {
                if *b {
                    "true".into()
                } else {
                    "false".into()
                }
            }
            Value::Null | Value::Array(_) | Value::Object(_) => {
                return Err(format!(
                    "form_urlencoded field '{key}' must be a scalar string, number, or boolean"
                ));
            }
        };
        if idx > 0 {
            out.push(b'&');
        }
        push_form_encoded(&mut out, key);
        out.push(b'=');
        push_form_encoded(&mut out, &rendered);
    }
    Ok(out)
}

fn push_form_encoded(out: &mut Vec<u8>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => out.push(b),
            b' ' => out.push(b'+'),
            _ => {
                out.push(b'%');
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0f) as usize]);
            }
        }
    }
}

fn parse_form_key_segments(key: &str) -> Result<Vec<&str>, String> {
    if key.is_empty() || key.len() > 128 {
        return Err(format!("invalid form_urlencoded field name '{key}'"));
    }
    let Some(first_bracket) = key.find('[') else {
        if key.contains(']') {
            return Err(format!(
                "malformed bracket in form_urlencoded field '{key}'"
            ));
        }
        validate_query_name("form_urlencoded field", key)?;
        return Ok(vec![key]);
    };
    let base = &key[..first_bracket];
    validate_query_name("form_urlencoded field base", base)?;
    let mut segments = vec![base];
    let mut rest = &key[first_bracket..];
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix('[') else {
            return Err(format!(
                "malformed bracket syntax in form_urlencoded field '{key}'"
            ));
        };
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("unclosed bracket in form_urlencoded field '{key}'"));
        };
        let seg = &after_open[..close_idx];
        if seg.is_empty()
            || seg.len() > 64
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(format!(
                "invalid bracket segment '[{seg}]' in form_urlencoded field '{key}'"
            ));
        }
        segments.push(seg);
        rest = &after_open[close_idx + 1..];
    }
    Ok(segments)
}

fn validate_form_keys(keys: &[&str]) -> Result<(), String> {
    let mut parsed: Vec<(&str, Vec<&str>)> = Vec::with_capacity(keys.len());
    for &k in keys {
        parsed.push((k, parse_form_key_segments(k)?));
    }
    for i in 0..parsed.len() {
        for j in 0..parsed.len() {
            if i == j {
                continue;
            }
            let a = &parsed[i].1;
            let b = &parsed[j].1;
            if a.len() < b.len() && b[..a.len()] == a[..] {
                return Err(format!(
                    "conflicting form_urlencoded scalar/container fields '{}' and '{}'",
                    parsed[i].0, parsed[j].0
                ));
            }
        }
    }
    Ok(())
}

pub fn derive_idempotency_key(authority_uuid: &str, work_id: &str, intent_revision: u32) -> String {
    let input = format!("spent-idem-v1:{authority_uuid}:{work_id}:{intent_revision}");
    let hex = sha256_hex(input.as_bytes());
    format!("spent-{}", &hex[..32])
}

pub(crate) fn validate_query_name(label: &str, name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(format!("invalid {label} name '{name}'"));
    }
    Ok(())
}

fn append_canonical_query(target: &mut String, pairs: &BTreeMap<&str, &str>) {
    if pairs.is_empty() {
        return;
    }
    target.push('?');
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            target.push('&');
        }
        target.extend(utf8_percent_encode(k, RFC3986_UNRESERVED_ENCODE_SET));
        target.push('=');
        target.extend(utf8_percent_encode(v, RFC3986_UNRESERVED_ENCODE_SET));
    }
}

fn extract_placeholders(path: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        if rest[..start].contains('}') {
            return Err(format!("unmatched '}}' in {path}"));
        }
        let after = &rest[start + 1..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("unclosed path placeholder in {path}"))?;
        let name = &after[..end];
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(format!("invalid placeholder name '{{{name}}}'"));
        }
        if !seen.insert(name.to_owned()) {
            return Err(format!("repeated placeholder '{{{name}}}' in {path}"));
        }
        out.push(name.to_owned());
        rest = &after[end + 1..];
    }
    if rest.contains('}') {
        return Err(format!("unmatched '}}' in {path}"));
    }
    Ok(out)
}

fn validate_safe_segment_str(label: &str, name: &str, value: &Value) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{label} '{name}' must be a string"))?;
    if s.is_empty()
        || s.len() > 128
        || s == "."
        || s == ".."
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid safe_segment {label} '{name}'"));
    }
    Ok(s.to_owned())
}

fn validate_path_param(name: &str, value: &Value, kind: PathParamType) -> Result<String, String> {
    match kind {
        PathParamType::PositiveInteger => {
            let n = value
                .as_u64()
                .filter(|&n| n > 0)
                .ok_or_else(|| format!("path param '{name}' must be a positive integer"))?;
            Ok(n.to_string())
        }
        PathParamType::SafeSegment => validate_safe_segment_str("path param", name, value),
        PathParamType::WorkflowFilename => {
            let s = value
                .as_str()
                .ok_or_else(|| format!("path param '{name}' must be a string"))?;
            let valid_ext = s.ends_with(".yml") || s.ends_with(".yaml");
            if !valid_ext
                || s.len() > 128
                || s.contains("..")
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(format!("invalid workflow_filename path param '{name}'"));
            }
            Ok(s.to_owned())
        }
    }
}

fn validate_query_param(name: &str, value: &Value, rule: &QueryRule) -> Result<String, String> {
    match rule {
        QueryRule::Type(QueryType::PositiveInteger) => {
            let n = value
                .as_u64()
                .filter(|&n| n > 0)
                .ok_or_else(|| format!("query param '{name}' must be a positive integer"))?;
            Ok(n.to_string())
        }
        QueryRule::Type(QueryType::SafeSegment) => {
            validate_safe_segment_str("query param", name, value)
        }
        QueryRule::Type(QueryType::Boolean) => {
            let b = value
                .as_bool()
                .ok_or_else(|| format!("query param '{name}' must be a boolean"))?;
            Ok(if b { "true" } else { "false" }.to_owned())
        }
        QueryRule::Enum(enum_rule) => {
            let s = value
                .as_str()
                .ok_or_else(|| format!("query param '{name}' must be a string enum member"))?;
            if !enum_rule.choices.iter().any(|c| c == s) {
                return Err(format!(
                    "query param '{name}' value is not in allowed enum set"
                ));
            }
            Ok(s.to_owned())
        }
    }
}

fn toml_value_to_json(v: &toml::Value) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| format!("cannot convert TOML value to JSON: {e}"))
}

fn check_depth(v: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_STATIC_NESTING_DEPTH {
        return Err(format!(
            "static_body nesting exceeds max depth {MAX_STATIC_NESTING_DEPTH}"
        ));
    }
    match v {
        Value::Array(arr) => {
            for item in arr {
                check_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                check_depth(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GITHUB_EXAMPLE: &str = include_str!("../examples/github.toml");

    #[test]
    fn bundled_github_example_validates_and_checks_merge_assertion() {
        let cfg = TargetConfig::parse_str(GITHUB_EXAMPLE).unwrap();
        for (name, route) in &cfg.routes {
            let ex = route
                .example
                .as_deref()
                .unwrap_or_else(|| panic!("github.toml route '{name}' missing example"));
            assert!(
                route.parsed_example().is_some(),
                "github.toml route '{name}' example failed JSON parse"
            );
            route
                .prepare_request(name, "bfp", &cfg.target.headers, ex.as_bytes())
                .unwrap_or_else(|e| {
                    panic!("github.toml route '{name}' example failed prepare_request: {e}")
                });
            if route.kind == RouteKind::Mutation {
                assert!(
                    route
                        .work_key_guidance
                        .as_deref()
                        .is_some_and(|g| !g.trim().is_empty()),
                    "github.toml mutation '{name}' missing work_key_guidance"
                );
            }
        }
        let merge = &cfg.routes["merge_pr"];
        let prep = merge
            .prepare_request(
                "merge_pr",
                "bfp",
                &cfg.target.headers,
                br#"{"number":12,"sha":"abc123"}"#,
            )
            .unwrap();
        assert_eq!(prep.resolved_path, "/repos/OWNER/REPO/pulls/12/merge");
        assert!(
            merge
                .validate_success_response(200, br#"{"sha":"abc123","merged":false}"#, None)
                .is_err()
        );
        let rec = merge
            .validate_success_response(200, br#"{"sha":"abc123","merged":true}"#, None)
            .unwrap()
            .unwrap();
        assert_eq!(rec.1, "\"abc123\"");
    }

    #[test]
    fn rejects_undeclared_fields_and_invalid_path_params() {
        let cfg = TargetConfig::parse_str(GITHUB_EXAMPLE).unwrap();
        let comment = &cfg.routes["post_comment"];
        assert!(
            comment
                .prepare_request(
                    "post_comment",
                    "bfp",
                    &cfg.target.headers,
                    br#"{"number":0,"body":"hi"}"#,
                )
                .is_err()
        );
        assert!(
            comment
                .prepare_request(
                    "post_comment",
                    "bfp",
                    &cfg.target.headers,
                    br#"{"number":1,"body":"hi","extra":"nope"}"#,
                )
                .is_err()
        );
    }

    #[test]
    fn idempotency_key_changes_with_intent_revision() {
        let k0 = derive_idempotency_key("auth-1", "w-1", 0);
        let k0_repeat = derive_idempotency_key("auth-1", "w-1", 0);
        let k1 = derive_idempotency_key("auth-1", "w-1", 1);
        assert_eq!(k0, k0_repeat);
        assert_ne!(k0, k1);
    }

    #[test]
    fn enforces_structural_origin_paths_header_collisions_and_pointer_only_errors() {
        let base_route = "[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ok\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        for bad_origin in [
            "https://user:pass@api.example.com",
            "https://api.example.com/path",
            "https://api.example.com?q=1",
            "https://api.example.com#frag",
            "http://api.example.com",
        ] {
            let toml = format!("schema = 1\n[target]\norigin = \"{bad_origin}\"\n{base_route}");
            assert!(
                TargetConfig::parse_str(&toml).is_err(),
                "expected origin rejected: {bad_origin}"
            );
        }

        let both_creds = format!(
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\ncredential_file = \"a\"\nsystemd_credential = \"b\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&both_creds).is_err());

        let header_collision = format!(
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nheader = \"X-Api-Key\"\n[target.headers]\nx-api-key = \"static\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&header_collision).is_err());

        let bad_id_path = format!(
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\nidentity_path = \"/user?foo=bar\"\nidentity_pointer = \"/id\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&bad_id_path).is_err());

        let read_with_body = "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ok\"\nbody_allowed = [\"x\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        assert!(TargetConfig::parse_str(read_with_body).is_err());

        let bad_example = "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"title\"]\nbody_allowed = [\"title\"]\nsuccess_statuses = [201]\nresponse = \"json\"\nexample = '{\"wrong\":1}'\n";
        assert!(TargetConfig::parse_str(bad_example).is_err());

        let cfg = TargetConfig::parse_str(GITHUB_EXAMPLE).unwrap();
        let merge = &cfg.routes["merge_pr"];
        assert!(merge.parsed_example().is_some());
        let err = merge
            .validate_success_response(
                200,
                br#"{"sha":"abc123","merged":"SECRET_ECHO_VALUE"}"#,
                None,
            )
            .unwrap_err();
        assert_eq!(err, "response assertion failed at /merged");
        assert!(!err.contains("SECRET_ECHO_VALUE"));

        let dup_placeholder = "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/items/{a}/{a}\"\npath_params = { a = \"positive_integer\", b = \"positive_integer\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        assert!(TargetConfig::parse_str(dup_placeholder).is_err());

        let dup_same_placeholder = "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/items/{a}/{a}\"\npath_params = { a = \"positive_integer\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        assert!(TargetConfig::parse_str(dup_same_placeholder).is_err());

        let dup_ci_header = format!(
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.headers]\nAccept = \"a\"\naccept = \"b\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&dup_ci_header).is_err());
    }

    #[test]
    fn golden_v1_digests_and_v2_digest_distinctions() {
        let cfg = TargetConfig::parse_str(GITHUB_EXAMPLE).unwrap();
        let p_issue = cfg.routes["create_issue"]
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg.target.headers,
                br#"{"body":"Created via spent","title":"Release checklist"}"#,
            )
            .unwrap();
        assert_eq!(
            p_issue.intent_digest,
            "b797ae596c248f27669677381da26a20b43801b99e55018ec3d3ea4475ffb6f9"
        );

        let p_merge = cfg.routes["merge_pr"]
            .prepare_request(
                "merge_pr",
                "bfp",
                &cfg.target.headers,
                br#"{"sha":"abc123","number":12}"#,
            )
            .unwrap();
        assert_eq!(
            p_merge.intent_digest,
            "d3f6978ef7d5273491a658704f58e107e92c95900a8e903d0f357639012a7d16"
        );

        let p_dispatch = cfg.routes["dispatch_workflow"]
            .prepare_request(
                "dispatch_workflow",
                "bfp",
                &cfg.target.headers,
                br#"{"workflow_id":123456,"ref":"main"}"#,
            )
            .unwrap();
        assert_eq!(
            p_dispatch.intent_digest,
            "9ab857afa1b753af66de8ac3b94da00fcef1133942bafc43b77e1713faace1ad"
        );

        let explicit_json_with_opt_query = r#"
schema = 1
[target]
origin = "https://api.github.com"
[target.headers]
Accept = "application/vnd.github+json"
User-Agent = "spent"
X-GitHub-Api-Version = "2022-11-28"
[routes.create_issue]
kind = "mutation"
method = "POST"
path = "/repos/OWNER/REPO/issues"
body_encoding = "json"
query_params = { dry_run = "boolean" }
body_required = ["title"]
body_allowed = ["title", "body"]
success_statuses = [201]
response = "json"
"#;
        let cfg_opt = TargetConfig::parse_str(explicit_json_with_opt_query).unwrap();
        let p_unused_q = cfg_opt.routes["create_issue"]
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg_opt.target.headers,
                br#"{"title":"Release checklist","body":"Created via spent"}"#,
            )
            .unwrap();
        assert_eq!(p_unused_q.intent_digest, p_issue.intent_digest);

        let p_with_q = cfg_opt.routes["create_issue"]
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg_opt.target.headers,
                br#"{"title":"Release checklist","body":"Created via spent","dry_run":true}"#,
            )
            .unwrap();
        assert_eq!(
            p_with_q.resolved_path,
            "/repos/OWNER/REPO/issues?dry_run=true"
        );
        assert_ne!(p_with_q.intent_digest, p_issue.intent_digest);

        let empty_json_vs_none = r#"
schema = 1
[target]
origin = "https://api.example.com"
[routes.m_json]
kind = "mutation"
method = "POST"
path = "/act"
success_statuses = [204]
response = "empty"
[routes.m_none]
kind = "mutation"
method = "POST"
path = "/act"
body_encoding = "none"
success_statuses = [204]
response = "empty"
"#;
        let cfg_cmp = TargetConfig::parse_str(empty_json_vs_none).unwrap();
        let d_json = cfg_cmp.routes["m_json"]
            .prepare_request("act", "bfp", &cfg_cmp.target.headers, b"{}")
            .unwrap();
        let d_none = cfg_cmp.routes["m_none"]
            .prepare_request("act", "bfp", &cfg_cmp.target.headers, b"{}")
            .unwrap();
        assert_eq!(d_json.canonical_body, "{}");
        assert_eq!(d_none.canonical_body, "null");
        assert_ne!(d_json.intent_digest, d_none.intent_digest);

        let mut form_route = cfg_cmp.routes["m_json"].clone();
        form_route.body_encoding = Some(BodyEncoding::FormUrlencoded);
        let d_form = form_route
            .prepare_request("act", "bfp", &cfg_cmp.target.headers, b"{}")
            .unwrap();
        assert_ne!(d_form.intent_digest, d_json.intent_digest);
        assert_ne!(d_form.intent_digest, d_none.intent_digest);
    }

    #[test]
    fn validates_query_rules_rfc3986_encoding_namespaces_and_legacy_snapshots() {
        let toml = r#"
schema = 1
[target]
origin = "https://api.example.com"
[routes.list_orders]
kind = "read"
safe_read = true
method = "GET"
path = "/accounts/{account}/orders"
path_params = { account = "safe_segment" }
query_required = ["status"]
success_statuses = [200]
response = "json"
example = '{"account":"acct_42","limit":10,"status":"a b+c&d=e#f%2F~._-é","include_archived":false}'
[routes.list_orders.query_params]
limit = "positive_integer"
cursor = "safe_segment"
include_archived = "boolean"
status = { enum = ["open", "a b+c&d=e#f%2F~._-é"] }
[routes.list_orders.static_query]
view = "compact+v1"
"#;
        let cfg = TargetConfig::parse_str(toml).unwrap();
        let r = &cfg.routes["list_orders"];
        let resolved = r
            .resolve_request(
                r#"{"account":"acct_42","limit":10,"status":"a b+c&d=e#f%2F~._-é","include_archived":false}"#
                    .as_bytes(),
            )
            .unwrap();
        assert_eq!(
            resolved.resolved_path,
            "/accounts/acct_42/orders?include_archived=false&limit=10&status=a%20b%2Bc%26d%3De%23f%252F~._-%C3%A9&view=compact%2Bv1"
        );
        assert!(resolved.body.is_none());

        for bad in [
            r#"{"account":"acct_42","status":"open","limit":0}"#,
            r#"{"account":"acct_42","status":"open","limit":-1}"#,
            r#"{"account":"acct_42","status":"open","limit":1.5}"#,
            r#"{"account":"acct_42","status":"open","limit":"10"}"#,
            r#"{"account":"acct_42","status":"open","limit":null}"#,
            r#"{"account":"acct_42","status":"open","cursor":"../x"}"#,
            r#"{"account":"acct_42","status":"open","cursor":123}"#,
            r#"{"account":"acct_42","status":"open","include_archived":"true"}"#,
            r#"{"account":"acct_42","status":"open","include_archived":1}"#,
            r#"{"account":"acct_42","status":"closed"}"#,
            r#"{"account":"acct_42","status":1}"#,
            r#"{"account":"acct_42"}"#,
            r#"{"account":"acct_42","status":"open","view":"compact+v1"}"#,
        ] {
            assert!(
                r.resolve_request(bad.as_bytes()).is_err(),
                "expected query input rejected: {bad}"
            );
        }

        for bad_cfg in [
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nbody_allowed = []\nsuccess_statuses = [204]\nresponse = \"empty\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nbody_required = []\nsuccess_statuses = [204]\nresponse = \"empty\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nstatic_body = {}\nsuccess_statuses = [204]\nresponse = \"empty\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nbody_allowed = []\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nbody_encoding = \"json\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m/{id}\"\npath_params = { id = \"safe_segment\" }\nquery_params = { id = \"safe_segment\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_params = { q = \"safe_segment\" }\nbody_allowed = [\"q\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_params = { q = \"safe_segment\" }\nstatic_query = { q = \"1\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_allowed = [\"x\"]\nstatic_body = { x = 1 }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_required = [\"q\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_params = { q = \"safe_segment\" }\nquery_required = [\"q\", \"q\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_allowed = [\"x\", \"x\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { \"1bad\" = \"boolean\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { s = { enum = [\"a\", \"a\"] } }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { s = { enum = [\"a\"], extra = 1 } }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.lookup]\npath = \"/events\"\nquery = { a = \"{other}\" }\ncorrelation_header = \"X-Corr\"\nmatch_attempt_ref_pointer = \"/ref\"\nacceptance_id_pointer = \"/id\"\n",
        ] {
            assert!(
                TargetConfig::parse_str(bad_cfg).is_err(),
                "expected config rejected:\n{bad_cfg}"
            );
        }

        let legacy_snapshot = r#"{
            "kind":"mutation",
            "safe_read":false,
            "method":"POST",
            "path":"/issues",
            "path_params":{},
            "body_required":["title"],
            "body_allowed":["title"],
            "static_body":null,
            "success_statuses":[201],
            "response":"json",
            "assert_json":{},
            "receipt_pointer":"/id",
            "idempotency_key_header":"Idempotency-Key",
            "lookup":{
                "path":"/events/{attempt_ref}",
                "correlation_header":"X-Corr",
                "match_attempt_ref_pointer":"/ref",
                "acceptance_id_pointer":"/id",
                "receipt_pointer":null,
                "max_lookups":3
            },
            "work_key_guidance":null,
            "example":null
        }"#;
        let snap: RouteConfig = serde_json::from_str(legacy_snapshot).unwrap();
        assert_eq!(snap.effective_body_encoding(), BodyEncoding::Json);
        assert!(snap.query_params.is_empty());
        assert_eq!(
            snap.lookup
                .as_ref()
                .unwrap()
                .resolve_target("att-123")
                .unwrap(),
            "/events/att-123"
        );
    }

    #[test]
    fn bundled_stripe_example_form_encoding_and_auth_scheme_validation() {
        const STRIPE_EXAMPLE: &str = include_str!("../examples/stripe.toml");
        let cfg = TargetConfig::parse_str(STRIPE_EXAMPLE).unwrap();
        for (name, route) in &cfg.routes {
            let ex = route
                .example
                .as_deref()
                .unwrap_or_else(|| panic!("stripe.toml route '{name}' missing example"));
            assert!(
                route.parsed_example().is_some(),
                "stripe.toml route '{name}' example failed JSON parse"
            );
            route
                .prepare_request(name, "bfp", &cfg.target.headers, ex.as_bytes())
                .unwrap_or_else(|e| {
                    panic!("stripe.toml route '{name}' example failed prepare_request: {e}")
                });
            if route.kind == RouteKind::Mutation {
                assert!(
                    route
                        .work_key_guidance
                        .as_deref()
                        .is_some_and(|g| !g.trim().is_empty()),
                    "stripe.toml mutation '{name}' missing work_key_guidance"
                );
            }
        }
        let pi_ok = cfg.routes["create_payment_intent"]
            .validate_success_response(200, br#"{"id":"pi_123","object":"payment_intent"}"#, None)
            .unwrap()
            .unwrap();
        assert_eq!(pi_ok.1, "\"pi_123\"");
        assert!(
            cfg.routes["create_payment_intent"]
                .validate_success_response(200, br#"{"id":"pi_123","object":"charge"}"#, None)
                .is_err()
        );
        let proj = cfg.credential_transport_projection(None);
        assert_eq!(proj.credential_source, "private_file");
        assert_eq!(proj.credential_transport, "basic");
        assert_eq!(proj.rotation_mode, "pause");
        assert!(proj.credential_transport_note.is_none());

        let pi = &cfg.routes["create_payment_intent"];
        let prep = pi
            .prepare_request(
                "create_payment_intent",
                "bfp",
                &cfg.target.headers,
                r#"{"currency":"usd","metadata[order_id]":"order-42","amount":2500,"description":"hello world+1*a-b.c_d é","customer":""}"#.as_bytes(),
            )
            .unwrap();
        assert_eq!(
            String::from_utf8(prep.wire_body.unwrap()).unwrap(),
            "amount=2500&currency=usd&customer=&description=hello+world%2B1*a-b.c_d+%C3%A9&metadata%5Border_id%5D=order-42"
        );
        assert_eq!(
            prep.canonical_body,
            r#"{"amount":2500,"currency":"usd","customer":"","description":"hello world+1*a-b.c_d é","metadata[order_id]":"order-42"}"#
        );

        let list = &cfg.routes["list_payment_intents"];
        let lr = list
            .resolve_request(br#"{"limit":10,"customer":"cus_123"}"#)
            .unwrap();
        assert_eq!(
            lr.resolved_path,
            "/v1/payment_intents?customer=cus_123&limit=10"
        );

        for bad_form_val in [
            br#"{"amount":2500,"currency":"usd","description":null}"#.as_slice(),
            br#"{"amount":2500,"currency":"usd","description":[1,2]}"#.as_slice(),
            br#"{"amount":2500,"currency":"usd","description":{"k":"v"}}"#.as_slice(),
        ] {
            assert!(
                pi.prepare_request(
                    "create_payment_intent",
                    "bfp",
                    &cfg.target.headers,
                    bad_form_val
                )
                .is_err()
            );
        }

        assert!(
            pi.prepare_request(
                "create_payment_intent",
                "bfp",
                &cfg.target.headers,
                br#"{"amount":18446744073709551617,"currency":"usd"}"#,
            )
            .is_err()
        );
        let gh = TargetConfig::parse_str(GITHUB_EXAMPLE).unwrap();
        assert!(
            gh.routes["create_issue"]
                .prepare_request(
                    "create_issue",
                    "bfp",
                    &gh.target.headers,
                    br#"{"title":"ok","body":18446744073709551618}"#,
                )
                .is_err()
        );

        let base_r = "[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        for bad_cfg in [
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a[]\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a[b\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a]b\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a[b]c\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"metadata\", \"metadata[order_id]\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a[b]\", \"a[b][c]\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nstatic_body = { nested = { x = 1 } }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"basic\"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"basic\"\ncredential_file = \"c\"\nheader = \"X-Auth\"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"basic\"\ncredential_file = \"c\"\nprefix = \"Basic \"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nallow_query_secret = true\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\nheader = \"X-Auth\"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"header\"\nallow_query_secret = true\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\nloopback_relay = \"http://127.0.0.1:9999\"\n[target.auth]\nscheme = \"basic\"\n{base_r}"
            ),
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { API_KEY = \"safe_segment\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nstatic_query = { Api_Key = \"x\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.lookup]\npath = \"/events\"\nquery = { API_KEY = \"x\" }\ncorrelation_header = \"X-Corr\"\nmatch_attempt_ref_pointer = \"/ref\"\nacceptance_id_pointer = \"/id\"\n",
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\ncredential_file = \"c\"\nrotation_mode = \"verify_on_change\"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\nidentity_path = \"/me\"\nidentity_pointer = \"/id\"\n[target.auth]\nrotation_mode = \"verify_on_change\"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.headers]\nAccept-Encoding = \"gzip\"\n{base_r}"
            ),
            &format!(
                "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nheader = \"Accept-Encoding\"\n{base_r}"
            ),
            "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.lookup]\npath = \"/events\"\ncorrelation_header = \"Accept-Encoding\"\nmatch_attempt_ref_pointer = \"/ref\"\nacceptance_id_pointer = \"/id\"\n",
        ] {
            assert!(
                TargetConfig::parse_str(bad_cfg).is_err(),
                "expected config rejected:\n{bad_cfg}"
            );
        }

        let sentinel_cfg = "schema = 1\n[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"SECRET_ENUM_SENTINEL\"\ncredential_file = \"c\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        let err = TargetConfig::parse_str(sentinel_cfg).unwrap_err();
        assert!(!err.contains("SECRET_ENUM_SENTINEL"), "leaked value: {err}");
        assert!(err.contains("line 5"), "expected line number: {err}");
    }
}
