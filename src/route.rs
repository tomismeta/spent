#![forbid(unsafe_code)]

use crate::binding::{CredentialSourceKind, validate_credential_basename};
use crate::json_strict::{
    SecretGuard, canonical_json, decode_strict_object, fingerprint_u64, json_pointer,
    sha256_hex_parts, strict_i64,
};
use crate::os::openat_nofollow_rdonly_nonblock;
use crate::policy_core::{
    ApprovalRequirementCore, AuthSchemeCore, AuthSelectionDecision, BodyEncodingCore,
    BoundConfigCore, BoundInputCore, BoundScalarKindCore, SumUnitModeCore,
    check_body_bound_value_core, evaluate_approval_requirement_core, is_template_terminator_byte,
    is_valid_template_value_bytes, plan_mutation_entity, select_auth_transport,
    validate_body_bound_config_core, validate_sum_unit_config_core,
};
use crate::selector::{
    CompiledObjectTree, CompiledPointer, CompiledRefusalContract, check_form_param_collisions,
    check_structured_param_collisions, is_credential_shaped_header_name,
    parse_structured_param_name, validate_path_placeholder_name,
};
use crate::traffic::TrafficProfile;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use ureq::http::Uri;
use ureq::http::header::{HeaderName, HeaderValue};

pub const MAX_STATIC_NESTING_DEPTH: usize = 4;
pub const MAX_TARGET_CONFIG_BYTES: usize = 1024 * 1024;
pub const MAX_WORK_KEY_BYTES: usize = 256;
pub const MAX_APPROVAL_TTL_SECS: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteApprovalConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<FieldThreshold>,
    pub ttl_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FieldThreshold {
    pub field: String,
    pub value: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub field: String,
    pub reason: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(
        field: impl Into<String>,
        reason: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    InvalidRequest(String),
    BodyBoundViolation(String),
    WorkKeyInvalidValue(String),
    WorkKeyMismatch { route: String },
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest(m)
            | Self::BodyBoundViolation(m)
            | Self::WorkKeyInvalidValue(m) => f.write_str(m),
            Self::WorkKeyMismatch { route } => write!(
                f,
                "work_key does not match work_key_template for route '{route}'"
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkKeyValidation {
    Matched,
    NotSupplied,
    NotConfigured,
}

impl WorkKeyValidation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::NotSupplied => "not_supplied",
            Self::NotConfigured => "not_configured",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BodyBound {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_int: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_int: Option<i64>,
    #[serde(rename = "enum", default, skip_serializing_if = "Option::is_none")]
    pub enum_values: Option<Vec<BoundScalar>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BoundScalar {
    Integer(i64),
    Boolean(bool),
    String(String),
}

impl BoundScalar {
    const fn kind(&self) -> BoundScalarKindCore {
        match self {
            Self::Integer(_) => BoundScalarKindCore::Integer,
            Self::Boolean(_) => BoundScalarKindCore::Boolean,
            Self::String(_) => BoundScalarKindCore::String,
        }
    }

    fn render_template_str(&self) -> String {
        match self {
            Self::Integer(n) => n.to_string(),
            Self::Boolean(b) => if *b { "true" } else { "false" }.to_owned(),
            Self::String(s) => s.clone(),
        }
    }
}

impl BodyBound {
    pub fn validate_static(&self, field_path: &str) -> Result<BoundScalarKindCore, ConfigError> {
        let mut enum_kind = None;
        let mut enum_len = 0usize;
        let mut enum_has_mixed_types = false;
        let mut enum_has_duplicates = false;
        let mut enum_all_in_range = true;

        if let Some(vals) = &self.enum_values {
            enum_len = vals.len();
            if let Some(first) = vals.first() {
                let k = first.kind();
                enum_kind = Some(k);
                let mut seen = HashSet::with_capacity(vals.len());
                for item in vals {
                    if item.kind() != k {
                        enum_has_mixed_types = true;
                    }
                    if !seen.insert(item) {
                        enum_has_duplicates = true;
                    }
                    match item {
                        BoundScalar::Integer(n) => {
                            if self.min_int.is_some_and(|lo| *n < lo)
                                || self.max_int.is_some_and(|hi| *n > hi)
                            {
                                enum_all_in_range = false;
                            }
                        }
                        BoundScalar::String(s) => {
                            if self.max_bytes.is_some_and(|mb| s.len() > mb) {
                                enum_all_in_range = false;
                            }
                        }
                        BoundScalar::Boolean(_) => {}
                    }
                }
            }
        }

        let core_cfg = BoundConfigCore {
            min_int: self.min_int,
            max_int: self.max_int,
            max_bytes: self.max_bytes,
            enum_present: self.enum_values.is_some(),
            enum_kind,
            enum_len,
            enum_has_mixed_types,
            enum_has_duplicates,
            enum_all_in_range,
        };
        validate_body_bound_config_core(core_cfg, crate::ipc::MAX_IPC_REQUEST_BYTES).map_err(
            |reason| {
                ConfigError::new(
                    field_path,
                    reason,
                    format!("invalid body_bounds for {field_path}: {reason}"),
                )
            },
        )
    }

    pub fn scalar_kind(&self) -> Option<BoundScalarKindCore> {
        if let Some(vals) = &self.enum_values
            && let Some(first) = vals.first()
        {
            return Some(first.kind());
        }
        if self.min_int.is_some() || self.max_int.is_some() {
            return Some(BoundScalarKindCore::Integer);
        }
        if self.max_bytes.is_some() {
            return Some(BoundScalarKindCore::String);
        }
        None
    }

    pub fn validate_runtime_value(
        &self,
        field_name: &str,
        value: &Value,
    ) -> Result<String, ResolveError> {
        let Some(kind) = self.scalar_kind() else {
            return Err(ResolveError::BodyBoundViolation(format!(
                "body field '{field_name}' has invalid bound definition"
            )));
        };
        let (input, enum_matched, rendered) = match value {
            Value::Null => (BoundInputCore::Null, false, String::new()),
            Value::Array(_) | Value::Object(_) => (BoundInputCore::Compound, false, String::new()),
            Value::Bool(b) => {
                let matched = self.enum_values.as_ref().is_some_and(|vals| {
                    vals.iter()
                        .any(|v| matches!(v, BoundScalar::Boolean(x) if x == b))
                });
                (
                    BoundInputCore::Bool(*b),
                    matched,
                    if *b { "true" } else { "false" }.to_owned(),
                )
            }
            Value::String(s) => {
                let matched = self.enum_values.as_ref().is_some_and(|vals| {
                    vals.iter()
                        .any(|v| matches!(v, BoundScalar::String(x) if x == s))
                });
                (BoundInputCore::StrLen(s.len()), matched, s.clone())
            }
            Value::Number(_) => match strict_i64(value) {
                Some(n) => {
                    let matched = self.enum_values.as_ref().is_some_and(|vals| {
                        vals.iter()
                            .any(|v| matches!(v, BoundScalar::Integer(x) if *x == n))
                    });
                    (BoundInputCore::StrictInt(n), matched, n.to_string())
                }
                None => (
                    BoundInputCore::FloatOrOutOfRangeNumber,
                    false,
                    String::new(),
                ),
            },
        };
        let ok = check_body_bound_value_core(
            kind,
            self.min_int,
            self.max_int,
            self.max_bytes,
            self.enum_values.is_some(),
            enum_matched,
            input,
        );
        if !ok {
            return Err(ResolveError::BodyBoundViolation(format!(
                "body field '{field_name}' violates configured body_bounds"
            )));
        }
        Ok(rendered)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestProjection {
    pub method: String,
    pub origin: String,
    pub resolved_path: String,
    pub headers: BTreeMap<String, String>,
    pub body_encoding: BodyEncoding,
    pub wire_body: Option<String>,
    pub idempotency_key: Option<String>,
}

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

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admissions: Option<AdmissionsAllowanceConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sum: Option<SumAllowanceConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionsAllowanceConfig {
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SumAllowanceConfig {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implicit_unit: Option<String>,
    pub limit: i64,
}

impl SumAllowanceConfig {
    pub fn effective_unit_value(&self) -> &str {
        self.implicit_unit
            .as_deref()
            .or(self.unit_value.as_deref())
            .unwrap_or("")
    }

    pub fn unit_mode_str(&self) -> &'static str {
        if self.implicit_unit.is_some() {
            SumUnitModeCore::Implicit.as_str()
        } else {
            SumUnitModeCore::BodyField.as_str()
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub target: TargetSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance: Option<AllowanceConfig>,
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
    pub execution_id_pointer: String,
    pub receipt_pointer: Option<String>,
    #[serde(default = "default_max_lookups")]
    pub max_lookups: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRefusalConfig {
    pub statuses: Vec<u16>,
    #[serde(default)]
    pub assert_json: BTreeMap<String, toml::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MutationResponseOutcome {
    Success(Option<(u64, String)>),
    Refused,
    Uncertain(String),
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
    pub body_bounds: BTreeMap<String, BodyBound>,
    #[serde(default)]
    pub static_body: Option<toml::Table>,
    pub success_statuses: Vec<u16>,
    pub response: ResponseKind,
    #[serde(default)]
    pub assert_json: BTreeMap<String, toml::Value>,
    pub receipt_pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RouteRefusalConfig>,
    pub idempotency_key_header: Option<String>,
    pub lookup: Option<PositiveLookupConfig>,
    pub work_key_template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<RouteApprovalConfig>,
    pub work_key_guidance: Option<String>,
    pub example: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ResolvedRequest {
    pub method: String,
    pub resolved_path: String,
    pub body: Option<Value>,
    pub wire_body: Option<Vec<u8>>,
    pub encoding: BodyEncoding,
    pub canonical_params: String,
    pub params_digest: String,
    pub template_values: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct PreparedRequest {
    pub route: String,
    pub method: String,
    pub resolved_path: String,
    pub canonical_body: String,
    pub wire_body: Option<Vec<u8>>,
    pub encoding: BodyEncoding,
    pub intent_digest: String,
    pub params_digest: String,
    pub route_snapshot_json: String,
}

pub fn canonicalize_params_and_digest(
    raw_params_json: &[u8],
) -> Result<(Value, String, String), String> {
    let parsed = decode_strict_object(raw_params_json, None)
        .map_err(|e| format!("invalid request JSON: {e}"))?;
    let canonical = canonical_json(&parsed);
    let digest = sha256_hex_parts(&[b"spent.params.v1\0", canonical.as_bytes()]);
    Ok((parsed, canonical, digest))
}

impl TargetConfig {
    #[cfg(test)]
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        Self::parse_str_structured(raw).map_err(|e| e.message)
    }

    pub fn parse_str_structured(raw: &str) -> Result<Self, ConfigError> {
        Self::parse_str_with_options(raw, false)
    }

    pub fn parse_str_with_options(
        raw: &str,
        allow_retired_allowance: bool,
    ) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw).map_err(|e| {
            let msg = if let Some(span) = e.span() {
                let start = span.start.min(raw.len());
                let line = raw.as_bytes()[..start]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count()
                    + 1;
                format!("invalid target.toml syntax or field value at line {line}")
            } else {
                "invalid target.toml syntax or schema".to_owned()
            };
            ConfigError::new("target.toml", "invalid_toml", msg)
        })?;
        cfg.validate_with_options(allow_retired_allowance)?;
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

    pub fn validate_with_options(&self, allow_retired_allowance: bool) -> Result<(), ConfigError> {
        validate_https_origin(&self.target.origin)
            .map_err(|m| ConfigError::new("target.origin", "invalid_origin", m))?;

        if self.target.auth.credential_file.is_some()
            && self.target.auth.systemd_credential.is_some()
        {
            return Err(ConfigError::new(
                "target.auth",
                "conflicting_credential_source",
                "target.auth.credential_file and target.auth.systemd_credential are mutually exclusive",
            ));
        }
        if let Some(ref cf) = self.target.auth.credential_file {
            validate_credential_basename("credential_file", cf).map_err(|m| {
                ConfigError::new("target.auth.credential_file", "invalid_credential_file", m)
            })?;
        }
        if let Some(ref sc) = self.target.auth.systemd_credential {
            validate_credential_basename("systemd_credential", sc).map_err(|m| {
                ConfigError::new(
                    "target.auth.systemd_credential",
                    "invalid_systemd_credential",
                    m,
                )
            })?;
        }
        if let Some(relay) = self.target.loopback_relay.as_deref() {
            validate_loopback_relay_origin(relay).map_err(|m| {
                ConfigError::new("target.loopback_relay", "invalid_loopback_relay", m)
            })?;
        }
        validate_auth_config(&self.target.auth, self.target.loopback_relay.is_some())
            .map_err(|m| ConfigError::new("target.auth", "invalid_auth_config", m))?;

        let auth_header = self.target.auth.effective_header();
        let mut seen_headers = BTreeSet::new();
        for (k, v) in &self.target.headers {
            if HeaderName::from_bytes(k.as_bytes()).is_err() || HeaderValue::from_str(v).is_err() {
                return Err(ConfigError::new(
                    "target.headers",
                    "invalid_header",
                    format!("invalid static header {k:?}"),
                ));
            }
            if !seen_headers.insert(k.to_ascii_lowercase()) {
                return Err(ConfigError::new(
                    "target.headers",
                    "duplicate_header",
                    format!("duplicate case-insensitive static header in [target.headers]: {k}"),
                ));
            }
            if is_reserved_static_header(k)
                || auth_header.is_some_and(|ah| k.eq_ignore_ascii_case(ah))
            {
                return Err(ConfigError::new(
                    "target.headers",
                    "forbidden_header",
                    format!("forbidden static header in [target.headers]: {k}"),
                ));
            }
        }
        if let Some(ip) = &self.target.identity_path {
            validate_clean_path("target.identity_path", ip).map_err(|m| {
                ConfigError::new("target.identity_path", "invalid_identity_path", m)
            })?;
            let Some(ptr) = self.target.identity_pointer.as_deref() else {
                return Err(ConfigError::new(
                    "target.identity_pointer",
                    "missing_identity_pointer",
                    "target.identity_path requires target.identity_pointer",
                ));
            };
            if CompiledPointer::compile(ptr).is_err() {
                return Err(ConfigError::new(
                    "target.identity_pointer",
                    "invalid_identity_pointer",
                    format!("target.identity_pointer must be a valid RFC 6901 pointer: {ptr}"),
                ));
            }
        } else if self.target.identity_pointer.is_some() {
            return Err(ConfigError::new(
                "target.identity_path",
                "missing_identity_path",
                "target.identity_pointer requires target.identity_path",
            ));
        }
        if self.target.auth.rotation_mode == RotationMode::VerifyOnChange
            && (!self.target.auth.has_credential_source()
                || self.target.identity_path.is_none()
                || self.target.identity_pointer.is_none())
        {
            return Err(ConfigError::new(
                "target.auth.rotation_mode",
                "invalid_rotation_mode",
                "rotation_mode = \"verify_on_change\" requires a credential source, target.identity_path, and target.identity_pointer",
            ));
        }
        let lim = &self.target.limits;
        if lim.max_attempts_per_work == 0
            || lim.max_attempts_per_work > 1_000
            || lim.max_revisions_per_work == 0
            || lim.max_revisions_per_work > 100
            || lim.max_local_aborts_per_revision == 0
            || lim.max_local_aborts_per_revision > 100
            || lim.max_unresolved_attempts == 0
            || lim.max_unresolved_attempts > 100_000
            || lim.max_work_keys == 0
            || lim.max_connections == 0
            || lim.max_connections > 1_024
            || lim.max_frame_bytes < 4096
            || lim.max_frame_bytes > crate::ipc::MAX_IPC_REQUEST_BYTES
            || lim.min_spacing_ms > 60_000
            || lim.request_timeout_ms == 0
            || lim.request_timeout_ms > 120_000
        {
            return Err(ConfigError::new(
                "target.limits",
                "invalid_limits",
                "target.limits values out of bounds (max_unresolved_attempts 1..=100000, max_attempts_per_work 1..=1000, max_revisions_per_work 1..=100, max_local_aborts_per_revision 1..=100, max_connections 1..=1024, max_frame_bytes 4096..=1048576, min_spacing_ms 0..=60000, request_timeout_ms 1..=120000)",
            ));
        }
        if let Some(grace) = lim.shutdown_grace_ms
            && !(1..=25_000).contains(&grace)
        {
            return Err(ConfigError::new(
                "target.limits.shutdown_grace_ms",
                "invalid_limits",
                "target.limits.shutdown_grace_ms must be in 1..=25000",
            ));
        }
        if self.routes.is_empty() {
            return Err(ConfigError::new(
                "routes",
                "no_routes",
                "target.toml must declare at least one route",
            ));
        }
        let query_auth_name = (self.target.auth.scheme == AuthScheme::QueryParam)
            .then_some(self.target.auth.query_param_name.as_deref())
            .flatten();
        for (name, route) in &self.routes {
            route.validate_structured(name, auth_header, query_auth_name, &self.target.headers)?;
        }
        self.validate_allowance(allow_retired_allowance)?;
        if self.has_approval_routes() && self.target.operator_uid.is_none_or(|u| u == 0) {
            return Err(ConfigError::new(
                "target.operator_uid",
                "approval_requires_operator_uid",
                "routes declaring [approval] require an explicit non-zero target.operator_uid",
            ));
        }
        Ok(())
    }

    pub fn has_approval_routes(&self) -> bool {
        self.routes.values().any(|r| r.approval.is_some())
    }

    pub fn has_mutation_routes(&self) -> bool {
        self.routes.values().any(|r| r.kind == RouteKind::Mutation)
    }

    pub fn static_header_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for name in self.target.headers.keys() {
            if is_credential_shaped_header_name(name) {
                out.push(format!(
                    "static header '{name}' in [target.headers] looks credential-shaped; move secrets to [target.auth] credential_file or systemd_credential"
                ));
            }
        }
        out
    }

    pub fn sum_domain_spec(&self) -> Option<crate::storage::SumDomainSpec<'_>> {
        self.allowance
            .as_ref()
            .and_then(|a| a.sum.as_ref())
            .and_then(|s| {
                if let Some(ref imp) = s.implicit_unit {
                    Some(crate::storage::SumDomainSpec::Implicit {
                        field: s.field.as_str(),
                        unit_value: imp.as_str(),
                    })
                } else {
                    Some(crate::storage::SumDomainSpec::BodyField {
                        field: s.field.as_str(),
                        unit_field: s.unit_field.as_deref()?,
                        unit_value: s.unit_value.as_deref()?,
                    })
                }
            })
    }

    pub fn admissions_limit(&self) -> Option<i64> {
        self.allowance
            .as_ref()
            .and_then(|a| a.admissions.as_ref())
            .map(|a| a.limit)
    }

    pub fn sum_limit(&self) -> Option<i64> {
        self.allowance
            .as_ref()
            .and_then(|a| a.sum.as_ref())
            .map(|s| s.limit)
    }

    pub fn min_possible_sum_debit(&self) -> i64 {
        let Some(sum) = self.allowance.as_ref().and_then(|a| a.sum.as_ref()) else {
            return 0;
        };
        let Ok(field_ptr) = CompiledPointer::compile_request_selector(&sum.field) else {
            return 0;
        };
        self.routes
            .values()
            .filter(|r| r.kind == RouteKind::Mutation)
            .filter_map(|r| {
                let (_, bound) = r.find_body_bound_by_canonical(field_ptr.canonical())?;
                let mut lo = bound.min_int?;
                if let Some(ref allowed) = bound.enum_values {
                    let enum_min = allowed
                        .iter()
                        .filter_map(|v| match v {
                            BoundScalar::Integer(i) => Some(*i),
                            BoundScalar::String(_) | BoundScalar::Boolean(_) => None,
                        })
                        .min();
                    if let Some(em) = enum_min {
                        lo = lo.max(em);
                    }
                }
                Some(lo)
            })
            .min()
            .unwrap_or(0)
    }

    pub fn extract_sum_debit(
        &self,
        route: &RouteConfig,
        resolved: &ResolvedRequest,
    ) -> Result<i64, ResolveError> {
        if route.kind != RouteKind::Mutation {
            return Ok(0);
        }
        let Some(sum) = self.allowance.as_ref().and_then(|a| a.sum.as_ref()) else {
            return Ok(0);
        };
        let Some(body_val) = resolved.body.as_ref() else {
            return Err(ResolveError::BodyBoundViolation(format!(
                "missing request body for [allowance.sum] field '{}'",
                sum.field
            )));
        };
        if let (Some(uf), Some(uv)) = (sum.unit_field.as_deref(), sum.unit_value.as_deref()) {
            let unit_ptr = CompiledPointer::compile_request_selector(uf).map_err(|e| {
                ResolveError::InvalidRequest(format!("invalid unit_field selector: {e}"))
            })?;
            let unit_ok = unit_ptr
                .select_object_only(body_val)
                .and_then(Value::as_str)
                .is_some_and(|u| u == uv);
            if !unit_ok {
                return Err(ResolveError::BodyBoundViolation(format!(
                    "body field '{uf}' must equal '{uv}'"
                )));
            }
        }
        let field_ptr = CompiledPointer::compile_request_selector(&sum.field).map_err(|e| {
            ResolveError::InvalidRequest(format!("invalid sum field selector: {e}"))
        })?;
        let Some(val) = field_ptr.select_object_only(body_val) else {
            return Err(ResolveError::BodyBoundViolation(format!(
                "missing required [allowance.sum] field '{}'",
                sum.field
            )));
        };
        let Some(debit) = strict_i64(val).filter(|&n| n >= 0) else {
            return Err(ResolveError::BodyBoundViolation(format!(
                "body field '{}' must be a non-negative 64-bit integer",
                sum.field
            )));
        };
        Ok(debit)
    }

    fn validate_allowance(&self, allow_retired_allowance: bool) -> Result<(), ConfigError> {
        let Some(ref allowance) = self.allowance else {
            return Ok(());
        };
        if allowance.admissions.is_none() && allowance.sum.is_none() {
            return Err(ConfigError::new(
                "allowance",
                "empty_allowance",
                "[allowance] must declare admissions, sum, or both",
            ));
        }
        if let Some(ref adm) = allowance.admissions
            && adm.limit < 0
        {
            return Err(ConfigError::new(
                "allowance.admissions.limit",
                "invalid_allowance_limit",
                "allowance.admissions.limit must be in 0..=i64::MAX",
            ));
        }
        if let Some(ref sum) = allowance.sum {
            if sum.field.trim().is_empty() || sum.field.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(ConfigError::new(
                    "allowance.sum.field",
                    "invalid_sum_field",
                    "allowance.sum.field must be non-empty",
                ));
            }
            let field_ptr = CompiledPointer::compile_request_selector(&sum.field).map_err(|e| {
                ConfigError::new(
                    "allowance.sum.field",
                    "invalid_sum_field",
                    format!("allowance.sum.field invalid selector '{}': {e}", sum.field),
                )
            })?;
            let unit_ptr = match sum.unit_field.as_deref() {
                Some(uf) => {
                    if uf.trim().is_empty() || uf.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(ConfigError::new(
                            "allowance.sum.unit_field",
                            "invalid_sum_unit_field",
                            "allowance.sum.unit_field must be non-empty",
                        ));
                    }
                    Some(CompiledPointer::compile_request_selector(uf).map_err(|e| {
                        ConfigError::new(
                            "allowance.sum.unit_field",
                            "invalid_sum_unit_field",
                            format!("allowance.sum.unit_field invalid selector '{uf}': {e}"),
                        )
                    })?)
                }
                None => None,
            };
            let eq_field = unit_ptr
                .as_ref()
                .is_some_and(|up| up.canonical() == field_ptr.canonical());
            let unit_mode = validate_sum_unit_config_core(
                sum.unit_field.is_some(),
                sum.unit_value.is_some(),
                sum.implicit_unit.is_some(),
                eq_field,
            )
            .map_err(|reason| {
                if eq_field {
                    ConfigError::new(
                        "allowance.sum.unit_field",
                        "invalid_sum_unit_field",
                        "allowance.sum.unit_field must be distinct from allowance.sum.field",
                    )
                } else {
                    ConfigError::new(
                        "allowance.sum",
                        "invalid_sum_unit_mode",
                        format!(
                            "allowance.sum must specify either (unit_field + unit_value) or implicit_unit ({reason})"
                        ),
                    )
                }
            })?;
            let unit_val = sum.effective_unit_value();
            if unit_val.is_empty() || unit_val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(ConfigError::new(
                    "allowance.sum.unit_value",
                    "invalid_sum_unit_value",
                    "allowance.sum unit value must be non-empty without control characters",
                ));
            }
            if sum.limit < 0 {
                return Err(ConfigError::new(
                    "allowance.sum.limit",
                    "invalid_allowance_limit",
                    "allowance.sum.limit must be in 0..=i64::MAX",
                ));
            }
            if self.has_mutation_routes() {
                for (rname, route) in &self.routes {
                    if route.kind != RouteKind::Mutation {
                        continue;
                    }
                    if route.effective_body_encoding() == BodyEncoding::None {
                        return Err(ConfigError::new(
                            format!("routes.{rname}.body_encoding"),
                            "sum_allowance_requires_body",
                            format!(
                                "route '{rname}': [allowance.sum] forbids body_encoding = \"none\" mutation routes"
                            ),
                        ));
                    }
                    if route.effective_body_encoding() == BodyEncoding::FormUrlencoded
                        && (field_ptr.is_nested()
                            || unit_ptr.as_ref().is_some_and(|up| up.is_nested()))
                    {
                        return Err(ConfigError::new(
                            format!("routes.{rname}.body_encoding"),
                            "nested_selector_forbidden_on_form",
                            format!(
                                "route '{rname}': nested [allowance.sum] selectors are forbidden on form_urlencoded routes"
                            ),
                        ));
                    }
                    let field_root = field_ptr.root_key();
                    let field_ok = route.body_allowed().iter().any(|k| k == field_root)
                        && route.body_required().iter().any(|k| k == field_root)
                        && route
                            .find_body_bound_by_canonical(field_ptr.canonical())
                            .is_some_and(|(_, b)| {
                                b.scalar_kind() == Some(BoundScalarKindCore::Integer)
                                    && b.min_int.is_some_and(|lo| lo >= 0)
                                    && b.max_int.is_some()
                            });
                    if !field_ok {
                        return Err(ConfigError::new(
                            format!("routes.{rname}.body_bounds.{}", sum.field),
                            "sum_allowance_field_bound_required",
                            format!(
                                "route '{rname}': [allowance.sum] requires '{}' root in body_allowed & body_required and selector in body_bounds with min_int >= 0 and finite max_int",
                                sum.field
                            ),
                        ));
                    }
                    if unit_mode == SumUnitModeCore::BodyField
                        && let (Some(up), Some(uv)) = (unit_ptr.as_ref(), sum.unit_value.as_deref())
                    {
                        let uroot = up.root_key();
                        let unit_ok = route.body_allowed().iter().any(|k| k == uroot)
                            && route.body_required().iter().any(|k| k == uroot)
                            && route
                                .find_body_bound_by_canonical(up.canonical())
                                .is_some_and(|(_, b)| {
                                    b.enum_values.as_ref().is_some_and(|vals| {
                                        vals.len() == 1
                                            && vals[0] == BoundScalar::String(uv.to_owned())
                                    })
                                });
                        if !unit_ok {
                            return Err(ConfigError::new(
                                format!(
                                    "routes.{rname}.body_bounds.{}",
                                    sum.unit_field.as_deref().unwrap_or("")
                                ),
                                "sum_allowance_unit_bound_required",
                                format!(
                                    "route '{rname}': [allowance.sum] requires '{}' root in body_allowed & body_required and selector in body_bounds with singleton string enum [\"{uv}\"]",
                                    sum.unit_field.as_deref().unwrap_or("")
                                ),
                            ));
                        }
                    }
                }
            }
        }
        if !self.has_mutation_routes() && !allow_retired_allowance {
            return Err(ConfigError::new(
                "allowance",
                "allowance_without_mutations",
                "[allowance] requires at least one mutation route on a fresh target",
            ));
        }
        Ok(())
    }

    pub fn project_request(
        &self,
        route: &RouteConfig,
        resolved: &ResolvedRequest,
        idempotency_key: Option<String>,
    ) -> RequestProjection {
        let mut headers = BTreeMap::new();
        for (k, v) in &self.target.headers {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        if route.kind == RouteKind::Mutation
            && let Some(ct) = plan_mutation_entity(resolved.encoding.to_core()).content_type()
        {
            headers.insert("content-type".into(), ct.to_owned());
        }
        let wire_body = match resolved.encoding {
            BodyEncoding::None => None,
            BodyEncoding::Json => Some(canonical_json(
                resolved.body.as_ref().unwrap_or(&Value::Null),
            )),
            BodyEncoding::FormUrlencoded => Some(
                String::from_utf8(resolved.wire_body.clone().unwrap_or_default())
                    .unwrap_or_default(),
            ),
        };
        RequestProjection {
            method: resolved.method.clone(),
            origin: self.target.origin.clone(),
            resolved_path: resolved.resolved_path.clone(),
            headers,
            body_encoding: resolved.encoding,
            wire_body,
            idempotency_key,
        }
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

    pub fn policy_digest(&self) -> Result<String, String> {
        #[derive(Serialize)]
        struct PolicyAuth<'a> {
            scheme: AuthScheme,
            header: Option<&'a str>,
            prefix: Option<&'a str>,
            query_param_name: Option<&'a str>,
            allow_query_secret: bool,
        }

        #[derive(Serialize)]
        struct PolicyRefusal<'a> {
            statuses: &'a [u16],
            assert_json: BTreeMap<&'a str, Value>,
        }

        #[derive(Serialize)]
        struct PolicyRoute<'a> {
            kind: RouteKind,
            safe_read: bool,
            method: &'a str,
            path: &'a str,
            path_params: &'a BTreeMap<String, PathParamType>,
            body_encoding: BodyEncoding,
            query_params: &'a BTreeMap<String, QueryRule>,
            query_required: &'a [String],
            static_query: &'a BTreeMap<String, String>,
            body_required: &'a [String],
            body_allowed: &'a [String],
            body_bounds: &'a BTreeMap<String, BodyBound>,
            static_body: Option<Value>,
            success_statuses: &'a [u16],
            response: ResponseKind,
            assert_json: BTreeMap<&'a str, Value>,
            receipt_pointer: Option<&'a str>,
            refusal: Option<PolicyRefusal<'a>>,
            idempotency_key_header: Option<&'a str>,
            lookup: Option<&'a PositiveLookupConfig>,
            work_key_template: Option<&'a str>,
            approval: Option<&'a RouteApprovalConfig>,
        }

        #[derive(Serialize)]
        struct PolicyAllowanceSum<'a> {
            field: &'a str,
            unit_mode: &'static str,
            unit_field: Option<&'a str>,
            unit_value: &'a str,
        }

        #[derive(Serialize)]
        struct ValidatedSecurityPolicy<'a> {
            origin: &'a str,
            loopback_relay: Option<&'a str>,
            operator_uid: Option<u32>,
            identity_path: Option<&'a str>,
            identity_pointer: Option<&'a str>,
            auth: PolicyAuth<'a>,
            headers: BTreeMap<String, &'a str>,
            routes: BTreeMap<&'a str, PolicyRoute<'a>>,
            allowance_sum: Option<PolicyAllowanceSum<'a>>,
        }

        let headers = self
            .target
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
            .collect();
        let mut routes = BTreeMap::new();
        for (name, route) in &self.routes {
            let static_body = match &route.static_body {
                Some(sb) => Some(toml_value_to_json(&toml::Value::Table(sb.clone()))?),
                None => None,
            };
            let mut assert_json = BTreeMap::new();
            for (ptr, expected) in &route.assert_json {
                assert_json.insert(ptr.as_str(), toml_value_to_json(expected)?);
            }
            let refusal = match &route.refusal {
                Some(r) => {
                    let mut r_assert = BTreeMap::new();
                    for (ptr, expected) in &r.assert_json {
                        r_assert.insert(ptr.as_str(), toml_value_to_json(expected)?);
                    }
                    Some(PolicyRefusal {
                        statuses: &r.statuses,
                        assert_json: r_assert,
                    })
                }
                None => None,
            };
            routes.insert(
                name.as_str(),
                PolicyRoute {
                    kind: route.kind,
                    safe_read: route.safe_read,
                    method: route.method.as_str(),
                    path: route.path.as_str(),
                    path_params: &route.path_params,
                    body_encoding: route.effective_body_encoding(),
                    query_params: &route.query_params,
                    query_required: &route.query_required,
                    static_query: &route.static_query,
                    body_required: route.body_required(),
                    body_allowed: route.body_allowed(),
                    body_bounds: &route.body_bounds,
                    static_body,
                    success_statuses: &route.success_statuses,
                    response: route.response,
                    assert_json,
                    receipt_pointer: route.receipt_pointer.as_deref(),
                    refusal,
                    idempotency_key_header: route.idempotency_key_header.as_deref(),
                    lookup: route.lookup.as_ref(),
                    work_key_template: route.work_key_template.as_deref(),
                    approval: route.approval.as_ref(),
                },
            );
        }
        let policy = ValidatedSecurityPolicy {
            origin: self.target.origin.as_str(),
            loopback_relay: self.target.loopback_relay.as_deref(),
            operator_uid: self.target.operator_uid,
            identity_path: self.target.identity_path.as_deref(),
            identity_pointer: self.target.identity_pointer.as_deref(),
            auth: PolicyAuth {
                scheme: self.target.auth.scheme,
                header: self.target.auth.effective_header(),
                prefix: (self.target.auth.scheme == AuthScheme::Header)
                    .then(|| self.target.auth.effective_prefix()),
                query_param_name: self.target.auth.query_param_name.as_deref(),
                allow_query_secret: self.target.auth.allow_query_secret,
            },
            headers,
            routes,
            allowance_sum: self
                .allowance
                .as_ref()
                .and_then(|a| a.sum.as_ref())
                .map(|s| PolicyAllowanceSum {
                    field: s.field.as_str(),
                    unit_mode: s.unit_mode_str(),
                    unit_field: s.unit_field.as_deref(),
                    unit_value: s.effective_unit_value(),
                }),
        };
        let value =
            serde_json::to_value(&policy).map_err(|e| format!("policy digest encode: {e}"))?;
        let canonical = canonical_json(&value);
        Ok(sha256_hex_parts(&[
            b"spent.policy.v1\0",
            canonical.as_bytes(),
        ]))
    }
}

#[derive(Default)]
pub struct PrecompiledRouteSelectors<'a> {
    pub static_body: Option<&'a Map<String, Value>>,
    pub body_allowed: Option<&'a HashSet<String>>,
    pub object_tree: Option<&'a CompiledObjectTree>,
    pub bound_pointers: Option<&'a [(String, CompiledPointer, BodyBound)]>,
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

    pub fn find_body_bound_by_canonical<'a>(
        &'a self,
        canonical_ptr: &str,
    ) -> Option<(&'a str, &'a BodyBound)> {
        for (k, v) in &self.body_bounds {
            if let Ok(p) = CompiledPointer::compile_request_selector(k)
                && p.canonical() == canonical_ptr
            {
                return Some((k.as_str(), v));
            }
        }
        None
    }

    pub fn compile_object_tree(&self) -> Result<CompiledObjectTree, String> {
        let allowed_set: BTreeSet<String> = self.body_allowed().iter().cloned().collect();
        let req_set: BTreeSet<&str> = self.body_required().iter().map(String::as_str).collect();
        let static_roots: BTreeSet<String> = self
            .static_body
            .as_ref()
            .map(|sb| sb.keys().cloned().collect())
            .unwrap_or_default();
        let approval_canon = self
            .approval
            .as_ref()
            .and_then(|a| a.above.as_ref())
            .and_then(|ab| CompiledPointer::compile_request_selector(&ab.field).ok())
            .map(|p| p.canonical().to_owned());
        let mut template_canons: BTreeSet<String> = BTreeSet::new();
        if let Ok(Some(parts)) = self.compile_work_key_template() {
            for p in parts {
                if let TemplatePart::Placeholder { name, .. } = p
                    && let Ok(ptr) = CompiledPointer::compile_request_selector(&name)
                {
                    template_canons.insert(ptr.canonical().to_owned());
                }
            }
        }
        let is_form = self.effective_body_encoding() == BodyEncoding::FormUrlencoded;

        let mut entries: Vec<(&str, bool, bool)> = Vec::with_capacity(self.body_bounds.len());
        for raw_key in self.body_bounds.keys() {
            let ptr = CompiledPointer::compile_request_selector(raw_key)
                .map_err(|e| format!("invalid body_bounds selector '{raw_key}': {e}"))?;
            let required = req_set.contains(raw_key.as_str())
                || req_set.contains(ptr.canonical())
                || (!ptr.is_nested() && req_set.contains(ptr.root_key()))
                || approval_canon.as_deref() == Some(ptr.canonical())
                || template_canons.contains(ptr.canonical());
            entries.push((raw_key.as_str(), required, true));
        }
        CompiledObjectTree::compile(entries, &allowed_set, &static_roots, is_form)
            .map_err(|e| e.to_string())
    }

    pub fn compile_refusal_contract(&self) -> Result<Option<CompiledRefusalContract>, String> {
        let Some(ref r) = self.refusal else {
            return Ok(None);
        };
        let mut json_assertions = BTreeMap::new();
        for (ptr, val) in &r.assert_json {
            json_assertions.insert(ptr.clone(), toml_value_to_json(val)?);
        }
        CompiledRefusalContract::compile(&r.statuses, &json_assertions).map(Some)
    }

    pub fn validate_structured(
        &self,
        name: &str,
        auth_header: Option<&str>,
        query_auth_name: Option<&str>,
        target_headers: &BTreeMap<String, String>,
    ) -> Result<(), ConfigError> {
        let route_field = format!("routes.{name}");
        let route_err = |sub: &str, reason: &str, msg: String| {
            let field = if sub.is_empty() {
                route_field.clone()
            } else {
                format!("{route_field}.{sub}")
            };
            ConfigError::new(field, reason, format!("route '{name}': {msg}"))
        };
        let method = self.method.as_str();
        match self.kind {
            RouteKind::Read => {
                if !self.safe_read {
                    return Err(route_err(
                        "safe_read",
                        "read_requires_safe_read",
                        "read routes must explicitly set safe_read = true".into(),
                    ));
                }
                if !matches!(method, "GET" | "HEAD") {
                    return Err(route_err(
                        "method",
                        "invalid_method",
                        format!("read route must use GET or HEAD, got {method}"),
                    ));
                }
                if self.lookup.is_some() || self.idempotency_key_header.is_some() {
                    return Err(route_err(
                        "",
                        "invalid_read_route",
                        "read routes cannot configure lookup or idempotency_key_header".into(),
                    ));
                }
                if !matches!(self.body_encoding, None | Some(BodyEncoding::None)) {
                    return Err(route_err(
                        "body_encoding",
                        "invalid_body_encoding",
                        "read routes only support body_encoding = \"none\"".into(),
                    ));
                }
                if !self.body_bounds.is_empty() {
                    return Err(route_err(
                        "body_bounds",
                        "body_bounds_not_allowed",
                        "read routes cannot configure body_bounds".into(),
                    ));
                }
                if self.work_key_template.is_some() {
                    return Err(route_err(
                        "work_key_template",
                        "work_key_template_on_read",
                        "read routes cannot configure work_key_template".into(),
                    ));
                }
                if self.approval.is_some() {
                    return Err(route_err(
                        "approval",
                        "approval_on_read",
                        "read routes cannot configure approval".into(),
                    ));
                }
                if self.refusal.is_some() {
                    return Err(route_err(
                        "refusal",
                        "refusal_on_read",
                        "read routes cannot configure refusal".into(),
                    ));
                }
            }
            RouteKind::Mutation => {
                if self.safe_read {
                    return Err(route_err(
                        "safe_read",
                        "mutation_cannot_be_safe_read",
                        "mutation routes must not set safe_read = true".into(),
                    ));
                }
                if !matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
                    return Err(route_err(
                        "method",
                        "invalid_method",
                        format!("mutation route must use POST/PUT/PATCH/DELETE, got {method}"),
                    ));
                }
            }
        }
        let effective_encoding = self.effective_body_encoding();
        if effective_encoding == BodyEncoding::None
            && (self.body_required.is_some()
                || self.body_allowed.is_some()
                || !self.body_bounds.is_empty()
                || self.static_body.is_some())
        {
            return Err(route_err(
                "body_encoding",
                "body_bounds_not_allowed",
                "routes with body_encoding = \"none\" cannot declare body_required, body_allowed, body_bounds, or static_body".into(),
            ));
        }

        validate_clean_path("route.path", &self.path)
            .map_err(|m| route_err("path", "invalid_path", m))?;
        let placeholders =
            extract_placeholders(&self.path).map_err(|m| route_err("path", "invalid_path", m))?;
        let placeholder_set: BTreeSet<&String> = placeholders.iter().collect();
        let declared: BTreeSet<&String> = self.path_params.keys().collect();
        if placeholder_set != declared {
            return Err(route_err(
                "path_params",
                "path_params_mismatch",
                "path placeholders and path_params keys must match exactly".into(),
            ));
        }

        let mut parsed_query_names = Vec::new();
        for (qname, qrule) in &self.query_params {
            let parsed = parse_structured_param_name(qname)
                .map_err(|m| route_err("query_params", "invalid_query_param", m))?;
            parsed_query_names.push(parsed);
            if query_auth_name.is_some_and(|qa| qname.eq_ignore_ascii_case(qa)) {
                return Err(route_err(
                    "query_params",
                    "query_auth_collision",
                    format!("query_params '{qname}' collides with target.auth.query_param_name"),
                ));
            }
            if let QueryRule::Enum(rule) = qrule {
                if rule.choices.is_empty() {
                    return Err(route_err(
                        "query_params",
                        "empty_enum",
                        format!("query_params '{qname}' enum choices must be non-empty"),
                    ));
                }
                let mut seen_choices = BTreeSet::new();
                for choice in &rule.choices {
                    if choice.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(route_err(
                            "query_params",
                            "invalid_query_enum",
                            format!(
                                "query_params '{qname}' enum choice contains forbidden control characters"
                            ),
                        ));
                    }
                    if !seen_choices.insert(choice.as_str()) {
                        return Err(route_err(
                            "query_params",
                            "duplicate_enum_value",
                            format!(
                                "query_params '{qname}' contains duplicate enum choice '{choice}'"
                            ),
                        ));
                    }
                }
            }
        }
        for (qname, qval) in &self.static_query {
            let parsed = parse_structured_param_name(qname)
                .map_err(|m| route_err("static_query", "invalid_static_query", m))?;
            parsed_query_names.push(parsed);
            if query_auth_name.is_some_and(|qa| qname.eq_ignore_ascii_case(qa)) {
                return Err(route_err(
                    "static_query",
                    "query_auth_collision",
                    format!("static_query '{qname}' collides with target.auth.query_param_name"),
                ));
            }
            if qval.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(route_err(
                    "static_query",
                    "invalid_static_query",
                    format!("static_query '{qname}' contains forbidden control characters"),
                ));
            }
        }
        check_structured_param_collisions(&parsed_query_names, query_auth_name)
            .map_err(|m| route_err("query_params", "query_param_collision", m))?;
        let mut query_req_seen = BTreeSet::new();
        for req in &self.query_required {
            if !query_req_seen.insert(req.as_str()) {
                return Err(route_err(
                    "query_required",
                    "duplicate_field",
                    format!("duplicate query_required entry '{req}'"),
                ));
            }
            if !self.query_params.contains_key(req) {
                return Err(route_err(
                    "query_required",
                    "unknown_field",
                    format!("query_required field '{req}' must also appear in query_params"),
                ));
            }
        }

        let mut allowed_set = BTreeSet::new();
        for al in self.body_allowed() {
            if !allowed_set.insert(al.as_str()) {
                return Err(route_err(
                    "body_allowed",
                    "duplicate_field",
                    format!("duplicate body_allowed entry '{al}'"),
                ));
            }
        }
        let mut body_req_seen = BTreeSet::new();
        for req in self.body_required() {
            if !body_req_seen.insert(req.as_str()) {
                return Err(route_err(
                    "body_required",
                    "duplicate_field",
                    format!("duplicate body_required entry '{req}'"),
                ));
            }
            if !allowed_set.contains(req.as_str()) {
                return Err(route_err(
                    "body_required",
                    "unknown_field",
                    format!("body_required field '{req}' must also appear in body_allowed"),
                ));
            }
        }

        let mut namespaces: BTreeMap<&str, &'static str> = BTreeMap::new();
        for key in self.path_params.keys() {
            namespaces.insert(key.as_str(), "path_params");
        }
        for key in self.query_params.keys() {
            if let Some(prev) = namespaces.insert(key.as_str(), "query_params") {
                return Err(route_err(
                    "query_params",
                    "namespace_collision",
                    format!("field '{key}' cannot appear in both {prev} and query_params"),
                ));
            }
        }
        for key in self.body_allowed() {
            if let Some(prev) = namespaces.insert(key.as_str(), "body_allowed") {
                return Err(route_err(
                    "body_allowed",
                    "namespace_collision",
                    format!("field '{key}' cannot appear in both {prev} and body_allowed"),
                ));
            }
        }
        for key in self.static_query.keys() {
            if let Some(prev) = namespaces.insert(key.as_str(), "static_query") {
                return Err(route_err(
                    "static_query",
                    "namespace_collision",
                    format!("field '{key}' cannot appear in both {prev} and static_query"),
                ));
            }
        }
        if let Some(sb) = &self.static_body {
            for key in sb.keys() {
                if let Some(prev) = namespaces.insert(key.as_str(), "static_body") {
                    return Err(route_err(
                        "static_body",
                        "namespace_collision",
                        format!("field '{key}' cannot appear in both {prev} and static_body"),
                    ));
                }
            }
            let v = toml_value_to_json(&toml::Value::Table(sb.clone()))
                .map_err(|m| route_err("static_body", "invalid_static_body", m))?;
            check_depth(&v, 0).map_err(|m| route_err("static_body", "invalid_static_body", m))?;
            if effective_encoding == BodyEncoding::FormUrlencoded {
                let Value::Object(ref static_map) = v else {
                    return Err(route_err(
                        "static_body",
                        "invalid_static_body",
                        "static_body must be a table".into(),
                    ));
                };
                encode_form(static_map)
                    .map_err(|m| route_err("static_body", "invalid_static_body", m))?;
            }
        }
        if effective_encoding == BodyEncoding::FormUrlencoded {
            let mut form_keys: Vec<&str> = self.body_allowed().iter().map(String::as_str).collect();
            if let Some(sb) = &self.static_body {
                form_keys.extend(sb.keys().map(String::as_str));
            }
            validate_form_keys(&form_keys)
                .map_err(|m| route_err("body_allowed", "invalid_form_keys", m))?;
        }

        for (bkey, bound) in &self.body_bounds {
            let bpath = format!("{route_field}.body_bounds.{bkey}");
            let ptr = CompiledPointer::compile_request_selector(bkey).map_err(|e| {
                ConfigError::new(
                    &bpath,
                    "invalid_json_pointer",
                    format!("route '{name}': invalid body_bounds selector '{bkey}': {e}"),
                )
            })?;
            if effective_encoding == BodyEncoding::FormUrlencoded && ptr.is_nested() {
                return Err(ConfigError::new(
                    &bpath,
                    "nested_selector_forbidden_on_form",
                    format!(
                        "route '{name}': nested selector '{bkey}' is forbidden on form_urlencoded routes"
                    ),
                ));
            }
            let root = ptr.root_key();
            if !allowed_set.contains(root)
                || self
                    .static_body
                    .as_ref()
                    .is_some_and(|sb| sb.contains_key(root))
            {
                return Err(ConfigError::new(
                    bpath,
                    "body_bound_field_not_allowed",
                    format!(
                        "route '{name}': body_bounds selector '{bkey}' root '{root}' must appear in body_allowed and not static_body"
                    ),
                ));
            }
            bound.validate_static(&bpath)?;
        }
        if effective_encoding != BodyEncoding::None && !self.body_bounds.is_empty() {
            self.compile_object_tree()
                .map_err(|m| route_err("body_bounds", "invalid_selector_tree", m))?;
        }

        if let Some(ref tpl) = self.work_key_template {
            self.validate_work_key_template_static(name, tpl)?;
        }

        if let Some(ref app) = self.approval {
            if app.ttl_secs == 0 || app.ttl_secs > MAX_APPROVAL_TTL_SECS {
                return Err(route_err(
                    "approval.ttl_secs",
                    "invalid_approval_ttl",
                    format!("approval.ttl_secs must be in 1..={MAX_APPROVAL_TTL_SECS}"),
                ));
            }
            if let Some(ref above) = app.above {
                if effective_encoding == BodyEncoding::None {
                    return Err(route_err(
                        "approval.above",
                        "approval_threshold_requires_body",
                        "approval.above cannot be configured on body_encoding = \"none\" routes"
                            .into(),
                    ));
                }
                let above_ptr =
                    CompiledPointer::compile_request_selector(&above.field).map_err(|e| {
                        route_err(
                            "approval.above.field",
                            "invalid_approval_threshold",
                            format!(
                                "invalid approval.above.field selector '{}': {e}",
                                above.field
                            ),
                        )
                    })?;
                if effective_encoding == BodyEncoding::FormUrlencoded && above_ptr.is_nested() {
                    return Err(route_err(
                        "approval.above.field",
                        "nested_selector_forbidden_on_form",
                        "nested approval.above.field is forbidden on form_urlencoded routes".into(),
                    ));
                }
                let above_root = above_ptr.root_key();
                let bound_ok = allowed_set.contains(above_root)
                    && body_req_seen.contains(above_root)
                    && self
                        .find_body_bound_by_canonical(above_ptr.canonical())
                        .is_some_and(|(_, b)| {
                            b.scalar_kind() == Some(BoundScalarKindCore::Integer)
                                && b.min_int.is_some_and(|lo| lo <= above.value)
                                && b.max_int.is_some_and(|hi| above.value < hi)
                        });
                if !bound_ok {
                    return Err(route_err(
                        "approval.above",
                        "invalid_approval_threshold",
                        format!(
                            "approval.above field '{}' must be a body_required integer selector in body_bounds with min_int <= value < max_int",
                            above.field
                        ),
                    ));
                }
            }
        }

        if let Some(ref r) = self.refusal {
            if self.response != ResponseKind::Json {
                return Err(route_err(
                    "refusal",
                    "refusal_requires_json_response",
                    "routes declaring [refusal] must use response = \"json\"".into(),
                ));
            }
            let _ = r;
            self.compile_refusal_contract()
                .map_err(|m| route_err("refusal", "invalid_refusal_contract", m))?;
        }

        if self.success_statuses.is_empty()
            || !self
                .success_statuses
                .iter()
                .all(|&c| (200..300).contains(&c))
        {
            return Err(route_err(
                "success_statuses",
                "invalid_success_statuses",
                "success_statuses must contain one or more 2xx status codes".into(),
            ));
        }
        let mut seen_statuses = BTreeSet::new();
        for &code in &self.success_statuses {
            if !seen_statuses.insert(code) {
                return Err(route_err(
                    "success_statuses",
                    "duplicate_status_code",
                    format!("duplicate status code {code} in success_statuses"),
                ));
            }
        }
        if self.response == ResponseKind::Empty
            && (self.receipt_pointer.is_some() || !self.assert_json.is_empty())
        {
            return Err(route_err(
                "response",
                "invalid_empty_response_route",
                "empty response routes cannot declare receipt_pointer or assert_json".into(),
            ));
        }
        if let Some(r) = &self.receipt_pointer
            && CompiledPointer::compile(r).is_err()
        {
            return Err(route_err(
                "receipt_pointer",
                "invalid_json_pointer",
                format!("receipt_pointer must be a valid RFC 6901 pointer: {r}"),
            ));
        }
        for ptr in self.assert_json.keys() {
            if CompiledPointer::compile(ptr).is_err() {
                return Err(route_err(
                    "assert_json",
                    "invalid_json_pointer",
                    format!("assert_json key must be a valid RFC 6901 pointer: {ptr}"),
                ));
            }
        }
        if let Some(idem) = &self.idempotency_key_header {
            validate_custom_header_name(
                "idempotency_key_header",
                idem,
                auth_header,
                target_headers,
            )
            .map_err(|m| route_err("idempotency_key_header", "invalid_header", m))?;
        }
        if let Some(lk) = &self.lookup {
            validate_clean_path("lookup.path", &lk.path)
                .map_err(|m| route_err("lookup.path", "invalid_path", m))?;
            let lk_placeholders = extract_placeholders(&lk.path)
                .map_err(|m| route_err("lookup.path", "invalid_path", m))?;
            if !lk_placeholders.iter().all(|p| p == "attempt_ref") {
                return Err(route_err(
                    "lookup.path",
                    "invalid_lookup_path",
                    "lookup.path may only contain the {attempt_ref} placeholder".into(),
                ));
            }
            let mut lk_parsed_names = Vec::new();
            for (qname, qval) in &lk.query {
                let parsed = parse_structured_param_name(qname)
                    .map_err(|m| route_err("lookup.query", "invalid_lookup_query", m))?;
                lk_parsed_names.push(parsed);
                if query_auth_name.is_some_and(|qa| qname.eq_ignore_ascii_case(qa)) {
                    return Err(route_err(
                        "lookup.query",
                        "query_auth_collision",
                        format!(
                            "lookup.query '{qname}' collides with target.auth.query_param_name"
                        ),
                    ));
                }
                if qval != "{attempt_ref}" {
                    if qval.contains('{') || qval.contains('}') {
                        return Err(route_err(
                            "lookup.query",
                            "invalid_lookup_query",
                            format!(
                                "lookup.query '{qname}' may only use exact '{{attempt_ref}}' placeholder or fixed literal"
                            ),
                        ));
                    }
                    if qval.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(route_err(
                            "lookup.query",
                            "invalid_lookup_query",
                            format!("lookup.query '{qname}' contains forbidden control characters"),
                        ));
                    }
                }
            }
            check_structured_param_collisions(&lk_parsed_names, query_auth_name)
                .map_err(|m| route_err("lookup.query", "query_param_collision", m))?;
            validate_custom_header_name(
                "lookup.correlation_header",
                &lk.correlation_header,
                auth_header,
                target_headers,
            )
            .map_err(|m| route_err("lookup.correlation_header", "invalid_header", m))?;
            if let Some(idem) = &self.idempotency_key_header
                && lk.correlation_header.eq_ignore_ascii_case(idem)
            {
                return Err(route_err(
                    "lookup.correlation_header",
                    "header_collision",
                    "lookup.correlation_header must be distinct from idempotency_key_header".into(),
                ));
            }
            if CompiledPointer::compile(&lk.match_attempt_ref_pointer).is_err()
                || CompiledPointer::compile(&lk.execution_id_pointer).is_err()
            {
                return Err(route_err(
                    "lookup",
                    "invalid_json_pointer",
                    "lookup JSON pointers must be valid RFC 6901 pointers".into(),
                ));
            }
            if let Some(rptr) = &lk.receipt_pointer
                && CompiledPointer::compile(rptr).is_err()
            {
                return Err(route_err(
                    "lookup.receipt_pointer",
                    "invalid_json_pointer",
                    "lookup.receipt_pointer must be a valid RFC 6901 pointer".into(),
                ));
            }
            if lk.max_lookups == 0 || lk.max_lookups > 10 {
                return Err(route_err(
                    "lookup.max_lookups",
                    "invalid_max_lookups",
                    "lookup.max_lookups must be in 1..=10".into(),
                ));
            }
        }
        if let Some(ex) = &self.example {
            let resolved = self.resolve_request_typed(ex.as_bytes()).map_err(|e| {
                route_err(
                    "example",
                    "invalid_example",
                    format!("invalid route example JSON: {e}"),
                )
            })?;
            if self.kind == RouteKind::Mutation {
                self.render_work_key_template(&resolved).map_err(|e| {
                    route_err(
                        "example",
                        "invalid_example",
                        format!("invalid route example for work_key_template: {e}"),
                    )
                })?;
                self.prepare_from_resolved(
                    "example_check",
                    "example",
                    &BTreeMap::new(),
                    resolved,
                    None,
                )
                .map_err(|e| {
                    route_err(
                        "example",
                        "invalid_example",
                        format!("invalid route example JSON: {e}"),
                    )
                })?;
            }
        }
        Ok(())
    }

    fn validate_work_key_template_static(
        &self,
        route_name: &str,
        tpl: &str,
    ) -> Result<(), ConfigError> {
        let field = format!("routes.{route_name}.work_key_template");
        let parts = parse_work_key_template_parts(&field, tpl)?;
        let mut seen = BTreeSet::new();
        let mut min_bytes: usize = 0;

        for part in &parts {
            match part {
                TemplatePart::Literal(lit) => {
                    min_bytes = min_bytes.saturating_add(lit.len());
                }
                TemplatePart::Placeholder { name, terminator } => {
                    if !seen.insert(name.as_str()) {
                        return Err(ConfigError::new(
                            &field,
                            "duplicate_placeholder",
                            format!(
                                "route '{route_name}': duplicate placeholder '{{{name}}}' in work_key_template"
                            ),
                        ));
                    }
                    let in_path = self.path_params.get(name);
                    let in_query_any = self.query_params.contains_key(name);
                    let in_query = self
                        .query_required
                        .iter()
                        .any(|q| q == name)
                        .then(|| self.query_params.get(name))
                        .flatten();
                    let body_ptr = CompiledPointer::compile_request_selector(name).ok();
                    let in_body_any = body_ptr
                        .as_ref()
                        .is_some_and(|bp| self.body_allowed().iter().any(|b| b == bp.root_key()));
                    let in_body = body_ptr.as_ref().and_then(|bp| {
                        self.body_required()
                            .iter()
                            .any(|b| b == bp.root_key())
                            .then(|| {
                                self.find_body_bound_by_canonical(bp.canonical())
                                    .map(|(_, b)| b)
                            })
                            .flatten()
                    });
                    let any_hits = usize::from(in_path.is_some())
                        + usize::from(in_query_any)
                        + usize::from(in_body_any);
                    let hits = usize::from(in_path.is_some())
                        + usize::from(in_query.is_some())
                        + usize::from(in_body.is_some());
                    if any_hits > 1 || hits > 1 {
                        return Err(ConfigError::new(
                            &field,
                            "ambiguous_placeholder",
                            format!(
                                "route '{route_name}': placeholder '{{{name}}}' matches multiple namespaces"
                            ),
                        ));
                    }
                    if hits == 0 {
                        let root_name = body_ptr.as_ref().map(|p| p.root_key()).unwrap_or(name);
                        let (reason, detail) = if self.static_query.contains_key(name)
                            || self
                                .static_body
                                .as_ref()
                                .is_some_and(|sb| sb.contains_key(root_name))
                        {
                            (
                                "static_placeholder",
                                format!("placeholder '{{{name}}}' cannot reference a static field"),
                            )
                        } else if self.query_params.contains_key(name)
                            || (self.body_allowed().iter().any(|b| b == root_name)
                                && !self.body_required().iter().any(|b| b == root_name))
                        {
                            (
                                "optional_placeholder",
                                format!("placeholder '{{{name}}}' must be a required parameter"),
                            )
                        } else if self.body_required().iter().any(|b| b == root_name) {
                            (
                                "unbounded_placeholder",
                                format!(
                                    "placeholder '{{{name}}}' must have an explicit finite scalar bound in body_bounds"
                                ),
                            )
                        } else {
                            (
                                "unknown_placeholder",
                                format!("unknown placeholder '{{{name}}}' in work_key_template"),
                            )
                        };
                        return Err(ConfigError::new(
                            &field,
                            reason,
                            format!("route '{route_name}': {detail}"),
                        ));
                    }

                    let p_min = if let Some(ptype) = in_path {
                        match ptype {
                            PathParamType::PositiveInteger | PathParamType::SafeSegment => 1,
                            PathParamType::WorkflowFilename => 5,
                        }
                    } else if let Some(qrule) = in_query {
                        match qrule {
                            QueryRule::Type(QueryType::PositiveInteger)
                            | QueryRule::Type(QueryType::SafeSegment) => 1,
                            QueryRule::Type(QueryType::Boolean) => 4,
                            QueryRule::Enum(r) => {
                                let mut shortest = usize::MAX;
                                for c in &r.choices {
                                    if c.is_empty() {
                                        return Err(ConfigError::new(
                                            &field,
                                            "invalid_enum_for_template",
                                            format!(
                                                "route '{route_name}': query enum '{name}' contains empty choice incompatible with work_key_template"
                                            ),
                                        ));
                                    }
                                    if let Some(t) = terminator
                                        && c.as_bytes().contains(t)
                                    {
                                        return Err(ConfigError::new(
                                            &field,
                                            "terminator_in_enum",
                                            format!(
                                                "route '{route_name}': query enum '{name}' contains placeholder terminator"
                                            ),
                                        ));
                                    }
                                    shortest = shortest.min(c.len());
                                }
                                if shortest == usize::MAX { 1 } else { shortest }
                            }
                        }
                    } else if let Some(bound) = in_body {
                        let Some(kind) = bound.scalar_kind() else {
                            return Err(ConfigError::new(
                                &field,
                                "unbounded_placeholder",
                                format!(
                                    "route '{route_name}': placeholder '{{{name}}}' lacks a valid scalar bound"
                                ),
                            ));
                        };
                        if let Some(vals) = &bound.enum_values {
                            let mut shortest = usize::MAX;
                            for v in vals {
                                let rendered = v.render_template_str();
                                if rendered.is_empty()
                                    || rendered.bytes().any(|b| b < 0x20 || b == 0x7f)
                                {
                                    return Err(ConfigError::new(
                                        &field,
                                        "invalid_enum_for_template",
                                        format!(
                                            "route '{route_name}': body_bounds enum '{name}' contains empty or control-char value incompatible with work_key_template"
                                        ),
                                    ));
                                }
                                if let Some(t) = terminator
                                    && rendered.as_bytes().contains(t)
                                {
                                    return Err(ConfigError::new(
                                        &field,
                                        "terminator_in_enum",
                                        format!(
                                            "route '{route_name}': body_bounds enum '{name}' contains placeholder terminator"
                                        ),
                                    ));
                                }
                                shortest = shortest.min(rendered.len());
                            }
                            if shortest == usize::MAX { 1 } else { shortest }
                        } else {
                            if kind == BoundScalarKindCore::Integer
                                && *terminator == Some(b'-')
                                && bound.min_int.is_none_or(|lo| lo < 0)
                            {
                                return Err(ConfigError::new(
                                    &field,
                                    "terminator_conflicts_with_negative_int",
                                    format!(
                                        "route '{route_name}': integer placeholder '{{{name}}}' with '-' terminator requires min_int >= 0"
                                    ),
                                ));
                            }
                            match kind {
                                BoundScalarKindCore::Integer => {
                                    let lo = bound.min_int.unwrap_or(i64::MIN);
                                    let hi = bound.max_int.unwrap_or(i64::MAX);
                                    if lo <= 0 && hi >= 0 {
                                        1
                                    } else if lo > 0 {
                                        lo.to_string().len()
                                    } else {
                                        hi.to_string().len()
                                    }
                                }
                                BoundScalarKindCore::String => 1,
                                BoundScalarKindCore::Boolean => 4,
                            }
                        }
                    } else {
                        unreachable!()
                    };
                    min_bytes = min_bytes.saturating_add(p_min);
                }
            }
        }

        if min_bytes > MAX_WORK_KEY_BYTES {
            return Err(ConfigError::new(
                &field,
                "work_key_template_too_long",
                format!(
                    "route '{route_name}': work_key_template minimum rendered length ({min_bytes} bytes) exceeds {MAX_WORK_KEY_BYTES}"
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn compile_work_key_template(&self) -> Result<Option<Vec<TemplatePart>>, String> {
        let Some(ref tpl) = self.work_key_template else {
            return Ok(None);
        };
        parse_work_key_template_parts("work_key_template", tpl)
            .map(Some)
            .map_err(|e| e.message)
    }

    pub fn compile_static_body(&self) -> Result<Option<Map<String, Value>>, String> {
        let Some(ref sb) = self.static_body else {
            return Ok(None);
        };
        match toml_value_to_json(&toml::Value::Table(sb.clone()))? {
            Value::Object(obj) => Ok(Some(obj)),
            _ => Err("static_body must be a JSON object".into()),
        }
    }

    pub(crate) fn render_work_key_parts(
        parts: &[TemplatePart],
        resolved: &ResolvedRequest,
    ) -> Result<String, ResolveError> {
        let mut rendered = String::new();
        for part in parts {
            match part {
                TemplatePart::Literal(lit) => {
                    if rendered.len().saturating_add(lit.len()) > MAX_WORK_KEY_BYTES {
                        return Err(ResolveError::WorkKeyInvalidValue(format!(
                            "rendered work_key_template length exceeds {MAX_WORK_KEY_BYTES} UTF-8 bytes"
                        )));
                    }
                    rendered.push_str(lit);
                }
                TemplatePart::Placeholder { name, terminator } => {
                    let val = resolved.template_values.get(name).or_else(|| {
                        CompiledPointer::compile_request_selector(name)
                            .ok()
                            .and_then(|p| resolved.template_values.get(p.canonical()))
                    });
                    let Some(val) = val else {
                        return Err(ResolveError::WorkKeyInvalidValue(format!(
                            "missing validated value for work_key_template placeholder '{name}'"
                        )));
                    };
                    if !is_valid_template_value_bytes(val.as_bytes(), *terminator) {
                        return Err(ResolveError::WorkKeyInvalidValue(format!(
                            "parameter '{name}' value is invalid for work_key_template (empty, control char, or contains terminator)"
                        )));
                    }
                    if rendered.len().saturating_add(val.len()) > MAX_WORK_KEY_BYTES {
                        return Err(ResolveError::WorkKeyInvalidValue(format!(
                            "rendered work_key_template length exceeds {MAX_WORK_KEY_BYTES} UTF-8 bytes"
                        )));
                    }
                    rendered.push_str(val);
                }
            }
        }
        if rendered.is_empty() || rendered.len() > MAX_WORK_KEY_BYTES {
            return Err(ResolveError::WorkKeyInvalidValue(format!(
                "rendered work_key_template length {} out of bounds (1..={MAX_WORK_KEY_BYTES})",
                rendered.len()
            )));
        }
        Ok(rendered)
    }

    pub fn render_work_key_template(
        &self,
        resolved: &ResolvedRequest,
    ) -> Result<Option<String>, ResolveError> {
        let Some(ref tpl) = self.work_key_template else {
            return Ok(None);
        };
        let parts = parse_work_key_template_parts("work_key_template", tpl)
            .map_err(|e| ResolveError::WorkKeyInvalidValue(e.message))?;
        Self::render_work_key_parts(&parts, resolved).map(Some)
    }

    pub(crate) fn validate_work_key_compiled(
        &self,
        route_name: &str,
        work_key: &str,
        resolved: &ResolvedRequest,
        compiled_parts: Option<&[TemplatePart]>,
    ) -> Result<WorkKeyValidation, ResolveError> {
        let expected = match compiled_parts {
            Some(parts) => Some(Self::render_work_key_parts(parts, resolved)?),
            None => self.render_work_key_template(resolved)?,
        };
        match expected {
            None => Ok(WorkKeyValidation::NotConfigured),
            Some(expected) => {
                if expected == work_key {
                    Ok(WorkKeyValidation::Matched)
                } else {
                    Err(ResolveError::WorkKeyMismatch {
                        route: route_name.to_owned(),
                    })
                }
            }
        }
    }

    pub fn validate_work_key(
        &self,
        route_name: &str,
        work_key: &str,
        resolved: &ResolvedRequest,
    ) -> Result<WorkKeyValidation, ResolveError> {
        self.validate_work_key_compiled(route_name, work_key, resolved, None)
    }

    pub fn evaluate_approval(
        &self,
        resolved: &ResolvedRequest,
    ) -> Result<Option<(u64, Option<FieldThreshold>)>, ResolveError> {
        let Some(ref app) = self.approval else {
            return Ok(None);
        };
        let (above_val, field_val) = match &app.above {
            None => (None, None),
            Some(thresh) => {
                let ptr =
                    CompiledPointer::compile_request_selector(&thresh.field).map_err(|e| {
                        ResolveError::InvalidRequest(format!(
                            "invalid approval.above.field selector '{}': {e}",
                            thresh.field
                        ))
                    })?;
                let v = resolved
                    .body
                    .as_ref()
                    .and_then(|b| ptr.select_object_only(b))
                    .and_then(strict_i64);
                (Some(thresh.value), v)
            }
        };
        match evaluate_approval_requirement_core(true, above_val, field_val) {
            ApprovalRequirementCore::NotRequired => Ok(None),
            ApprovalRequirementCore::RequiredUnconditional => Ok(Some((app.ttl_secs, None))),
            ApprovalRequirementCore::RequiredThreshold => {
                Ok(Some((app.ttl_secs, app.above.clone())))
            }
            ApprovalRequirementCore::MissingThresholdValue => {
                Err(ResolveError::BodyBoundViolation(
                    "missing or invalid integer value for approval.above threshold field".into(),
                ))
            }
        }
    }

    pub fn parsed_example(&self) -> Option<Value> {
        self.example
            .as_deref()
            .and_then(|s| decode_strict_object(s.as_bytes(), None).ok())
    }

    pub fn resolve_request(&self, raw_params_json: &[u8]) -> Result<ResolvedRequest, String> {
        self.resolve_request_typed(raw_params_json)
            .map_err(|e| e.to_string())
    }

    pub fn resolve_request_typed(
        &self,
        raw_params_json: &[u8],
    ) -> Result<ResolvedRequest, ResolveError> {
        let (parsed, canonical_params, params_digest) =
            canonicalize_params_and_digest(raw_params_json)
                .map_err(ResolveError::InvalidRequest)?;
        self.resolve_parsed_request(
            parsed,
            canonical_params,
            params_digest,
            &PrecompiledRouteSelectors::default(),
        )
    }

    pub fn resolve_parsed_request(
        &self,
        parsed: Value,
        canonical_params: String,
        params_digest: String,
        precompiled: &PrecompiledRouteSelectors<'_>,
    ) -> Result<ResolvedRequest, ResolveError> {
        let precompiled_static_body = precompiled.static_body;
        let precompiled_allowed = precompiled.body_allowed;
        let Value::Object(mut obj) = parsed else {
            return Err(ResolveError::InvalidRequest(
                "request parameters must be a JSON object".into(),
            ));
        };

        let body_allowed = self.body_allowed();
        let fallback_allowed: Option<BTreeSet<&str>> = precompiled_allowed
            .is_none()
            .then(|| body_allowed.iter().map(String::as_str).collect());
        for key in obj.keys() {
            let is_body_allowed = match precompiled_allowed {
                Some(set) => set.contains(key.as_str()),
                None => fallback_allowed
                    .as_ref()
                    .is_some_and(|set| set.contains(key.as_str())),
            };
            if !self.path_params.contains_key(key)
                && !self.query_params.contains_key(key)
                && !is_body_allowed
            {
                return Err(ResolveError::InvalidRequest(format!(
                    "undeclared parameter '{key}'; check route parameters with `spent capabilities`"
                )));
            }
        }

        let mut template_values: BTreeMap<String, String> = BTreeMap::new();
        let mut resolved_path = self.path.clone();
        for (pname, ptype) in &self.path_params {
            let val = obj.remove(pname).ok_or_else(|| {
                ResolveError::InvalidRequest(format!("missing required path parameter '{pname}'"))
            })?;
            let formatted =
                validate_path_param(pname, &val, *ptype).map_err(ResolveError::InvalidRequest)?;
            template_values.insert(pname.clone(), formatted.clone());
            resolved_path = resolved_path.replace(&format!("{{{pname}}}"), &formatted);
        }

        for req in &self.query_required {
            if !obj.contains_key(req) {
                return Err(ResolveError::InvalidRequest(format!(
                    "missing required query parameter '{req}'"
                )));
            }
        }
        let mut query_values: BTreeMap<&str, String> = BTreeMap::new();
        for (qname, qrule) in &self.query_params {
            if let Some(val) = obj.remove(qname) {
                let formatted = validate_query_param(qname, &val, qrule)
                    .map_err(ResolveError::InvalidRequest)?;
                template_values.insert(qname.clone(), formatted.clone());
                query_values.insert(qname.as_str(), formatted);
            }
        }
        for (qname, qval) in &self.static_query {
            if query_values.insert(qname.as_str(), qval.clone()).is_some() {
                return Err(ResolveError::InvalidRequest(format!(
                    "caller attempted to override static query parameter '{qname}'"
                )));
            }
        }
        if !query_values.is_empty() {
            let refs: BTreeMap<&str, &str> =
                query_values.iter().map(|(k, v)| (*k, v.as_str())).collect();
            append_canonical_query(&mut resolved_path, &refs);
        }

        let encoding = self.effective_body_encoding();
        let (body, wire_body) = match encoding {
            BodyEncoding::None => {
                if !obj.is_empty() {
                    return Err(ResolveError::InvalidRequest(
                        "bodyless route does not accept body parameters".into(),
                    ));
                }
                (None, None)
            }
            BodyEncoding::Json | BodyEncoding::FormUrlencoded => {
                for req in self.body_required() {
                    if !obj.contains_key(req) {
                        return Err(ResolveError::InvalidRequest(format!(
                            "missing required body field '{req}'"
                        )));
                    }
                }
                let mut body_map = Map::new();
                for key in body_allowed {
                    if let Some(v) = obj.remove(key) {
                        body_map.insert(key.clone(), v);
                    }
                }
                if !self.body_bounds.is_empty() {
                    let owned_tree;
                    let tree = match precompiled.object_tree {
                        Some(t) => t,
                        None => {
                            owned_tree = self
                                .compile_object_tree()
                                .map_err(ResolveError::InvalidRequest)?;
                            &owned_tree
                        }
                    };
                    let extracted = tree
                        .validate_and_extract(&body_map)
                        .map_err(|e| ResolveError::BodyBoundViolation(e.to_string()))?;
                    if let Some(bounds) = precompiled.bound_pointers {
                        for (raw_key, ptr, bound) in bounds {
                            if let Some(val) = extracted.get(ptr.canonical()) {
                                let rendered = bound.validate_runtime_value(raw_key, val)?;
                                template_values.insert(raw_key.clone(), rendered.clone());
                                template_values.insert(ptr.canonical().to_owned(), rendered);
                            }
                        }
                    } else {
                        for (raw_key, bound) in &self.body_bounds {
                            let ptr = CompiledPointer::compile_request_selector(raw_key)
                                .map_err(|e| ResolveError::InvalidRequest(e.to_string()))?;
                            if let Some(val) = extracted.get(ptr.canonical()) {
                                let rendered = bound.validate_runtime_value(raw_key, val)?;
                                template_values.insert(raw_key.clone(), rendered.clone());
                                template_values.insert(ptr.canonical().to_owned(), rendered);
                            }
                        }
                    }
                }
                if let Some(static_obj) = precompiled_static_body {
                    for (k, sv) in static_obj {
                        if body_map.insert(k.clone(), sv.clone()).is_some() {
                            return Err(ResolveError::InvalidRequest(format!(
                                "caller attempted to override protected static field '{k}'"
                            )));
                        }
                    }
                } else if let Some(sb) = &self.static_body {
                    let static_json = toml_value_to_json(&toml::Value::Table(sb.clone()))
                        .map_err(ResolveError::InvalidRequest)?;
                    if let Value::Object(static_obj) = static_json {
                        for (k, sv) in static_obj {
                            if body_map.insert(k.clone(), sv).is_some() {
                                return Err(ResolveError::InvalidRequest(format!(
                                    "caller attempted to override protected static field '{k}'"
                                )));
                            }
                        }
                    }
                }
                let wire_body = if encoding == BodyEncoding::FormUrlencoded {
                    Some(encode_form(&body_map).map_err(ResolveError::InvalidRequest)?)
                } else {
                    None
                };
                (Some(Value::Object(body_map)), wire_body)
            }
        };

        Ok(ResolvedRequest {
            method: self.method.clone(),
            resolved_path,
            body,
            wire_body,
            encoding,
            canonical_params,
            params_digest,
            template_values,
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
        route: &str,
        binding_fp: &str,
        target_headers: &BTreeMap<String, String>,
        resolved: ResolvedRequest,
        snapshot_json: Option<&str>,
    ) -> Result<PreparedRequest, String> {
        let canonical_body = canonical_json(resolved.body.as_ref().unwrap_or(&Value::Null));

        let mut intent_obj = Map::new();
        intent_obj.insert("binding_fp".into(), Value::String(binding_fp.to_owned()));
        intent_obj.insert("route".into(), Value::String(route.to_owned()));
        intent_obj.insert("method".into(), Value::String(resolved.method.clone()));
        intent_obj.insert("path".into(), Value::String(resolved.resolved_path.clone()));
        let mut hdrs = Map::new();
        for (k, v) in target_headers {
            hdrs.insert(k.to_ascii_lowercase(), Value::String(v.clone()));
        }
        intent_obj.insert("headers".into(), Value::Object(hdrs));
        intent_obj.insert(
            "body_encoding".into(),
            serde_json::to_value(resolved.encoding)
                .map_err(|e| format!("body_encoding encode: {e}"))?,
        );
        intent_obj.insert("body".into(), resolved.body.unwrap_or(Value::Null));

        let canonical_intent = canonical_json(&Value::Object(intent_obj));
        let intent_digest = sha256_hex_parts(&[b"spent.intent.v1\0", canonical_intent.as_bytes()]);
        let route_snapshot_json = match snapshot_json {
            Some(s) => s.to_owned(),
            None => {
                serde_json::to_string(self).map_err(|e| format!("route snapshot encode: {e}"))?
            }
        };

        Ok(PreparedRequest {
            route: route.to_owned(),
            method: resolved.method,
            resolved_path: resolved.resolved_path,
            canonical_body,
            wire_body: resolved.wire_body,
            encoding: resolved.encoding,
            intent_digest,
            params_digest: resolved.params_digest,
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

    #[cfg(test)]
    pub fn validate_mutation_response(
        &self,
        status: u16,
        body: &[u8],
        guard: Option<SecretGuard<'_>>,
    ) -> MutationResponseOutcome {
        let compiled_refusal = self.compile_refusal_contract().ok().flatten();
        self.validate_mutation_response_compiled(status, body, guard, compiled_refusal.as_ref())
    }

    pub fn validate_mutation_response_compiled(
        &self,
        status: u16,
        body: &[u8],
        guard: Option<SecretGuard<'_>>,
        precompiled_refusal: Option<&CompiledRefusalContract>,
    ) -> MutationResponseOutcome {
        if self.success_statuses.contains(&status) {
            return match self.validate_success_response(status, body, guard) {
                Ok(receipt) => MutationResponseOutcome::Success(receipt),
                Err(e) => MutationResponseOutcome::Uncertain(e),
            };
        }
        if status == 402
            && let Some(refusal_contract) = precompiled_refusal
        {
            match crate::json_strict::decode_strict(body, guard) {
                Ok(val) if refusal_contract.matches_response(status, &val) => {
                    return MutationResponseOutcome::Refused;
                }
                Ok(_) => {
                    return MutationResponseOutcome::Uncertain(
                        "HTTP 402 response did not match route refusal assertions".into(),
                    );
                }
                Err(e) => {
                    return MutationResponseOutcome::Uncertain(format!(
                        "HTTP 402 response failed strict JSON validation: {e}"
                    ));
                }
            }
        }
        MutationResponseOutcome::Uncertain(format!("unexpected HTTP status {status}"))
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
                    "At-most-once local dispatch; 204 empty success records http_success_validated and unknown outcomes hold for operator reconciliation."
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

fn validate_form_keys(keys: &[&str]) -> Result<(), String> {
    let mut parsed = Vec::with_capacity(keys.len());
    for &k in keys {
        parsed.push(parse_structured_param_name(k)?);
    }
    check_form_param_collisions(&parsed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdempotencyKeyInput<'a> {
    pub authority_uuid: &'a str,
    pub work_id: &'a str,
    pub revision: u32,
}

pub fn derive_idempotency_key(input: IdempotencyKeyInput<'_>) -> String {
    let rev_str = input.revision.to_string();
    let hex = sha256_hex_parts(&[
        b"spent.idempotency.v1\0",
        input.authority_uuid.as_bytes(),
        b"\0",
        input.work_id.as_bytes(),
        b"\0",
        rev_str.as_bytes(),
    ]);
    format!("spent-{}", &hex[..32])
}

pub(crate) fn validate_query_name(label: &str, name: &str) -> Result<(), String> {
    parse_structured_param_name(name).map_err(|_| format!("invalid {label} name '{name}'"))?;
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
        validate_path_placeholder_name(name)
            .map_err(|_| format!("invalid placeholder name '{{{name}}}'"))?;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TemplatePart {
    Literal(String),
    Placeholder {
        name: String,
        terminator: Option<u8>,
    },
}

fn parse_work_key_template_parts(field: &str, tpl: &str) -> Result<Vec<TemplatePart>, ConfigError> {
    if tpl.is_empty() {
        return Err(ConfigError::new(
            field,
            "empty_work_key_template",
            "work_key_template must not be empty",
        ));
    }
    let bytes = tpl.as_bytes();
    let mut parts: Vec<TemplatePart> = Vec::new();
    let mut lit_start = 0usize;
    let mut i = 0usize;
    let mut placeholder_count = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'}' => {
                return Err(ConfigError::new(
                    field,
                    "unbalanced_braces",
                    "work_key_template contains unmatched '}'",
                ));
            }
            b'{' => {
                let lit = &tpl[lit_start..i];
                if !lit.is_empty() {
                    if lit.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(ConfigError::new(
                            field,
                            "invalid_template_literal",
                            "work_key_template literal contains forbidden control characters",
                        ));
                    }
                    parts.push(TemplatePart::Literal(lit.to_owned()));
                } else if matches!(parts.last(), Some(TemplatePart::Placeholder { .. })) {
                    return Err(ConfigError::new(
                        field,
                        "adjacent_placeholders",
                        "work_key_template placeholders must be separated by a literal terminator",
                    ));
                }
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] != b'}' {
                    if bytes[j] == b'{' {
                        return Err(ConfigError::new(
                            field,
                            "nested_or_unbalanced_braces",
                            "work_key_template contains nested or unclosed '{'",
                        ));
                    }
                    j += 1;
                }
                if j >= bytes.len() {
                    return Err(ConfigError::new(
                        field,
                        "unbalanced_braces",
                        "work_key_template contains unclosed '{'",
                    ));
                }
                let name = &tpl[i + 1..j];
                if name.is_empty() {
                    return Err(ConfigError::new(
                        field,
                        "empty_placeholder",
                        "work_key_template contains empty placeholder '{}'",
                    ));
                }
                parts.push(TemplatePart::Placeholder {
                    name: name.to_owned(),
                    terminator: None,
                });
                placeholder_count += 1;
                i = j + 1;
                lit_start = i;
            }
            _ => i += 1,
        }
    }
    if lit_start < tpl.len() {
        let lit = &tpl[lit_start..];
        if lit.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ConfigError::new(
                field,
                "invalid_template_literal",
                "work_key_template literal contains forbidden control characters",
            ));
        }
        parts.push(TemplatePart::Literal(lit.to_owned()));
    }
    if placeholder_count == 0 {
        return Err(ConfigError::new(
            field,
            "no_placeholders",
            "work_key_template must contain at least one placeholder",
        ));
    }

    for idx in 0..parts.len() {
        if !matches!(parts[idx], TemplatePart::Placeholder { .. }) {
            continue;
        }
        let next_first = if idx + 1 < parts.len() {
            match &parts[idx + 1] {
                TemplatePart::Literal(lit) => lit.as_bytes().first().copied(),
                TemplatePart::Placeholder { .. } => {
                    return Err(ConfigError::new(
                        field,
                        "adjacent_placeholders",
                        "work_key_template placeholders must be separated by a literal terminator",
                    ));
                }
            }
        } else {
            None
        };
        if let TemplatePart::Placeholder { terminator, .. } = &mut parts[idx]
            && let Some(first_byte) = next_first
        {
            if !is_template_terminator_byte(first_byte) {
                return Err(ConfigError::new(
                    field,
                    "invalid_placeholder_terminator",
                    "non-final work_key_template placeholder must be followed by an ASCII punctuation terminator",
                ));
            }
            *terminator = Some(first_byte);
        }
    }

    Ok(parts)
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
        assert!(!cfg.has_approval_routes());
        assert!(cfg.target.operator_uid.is_none());
        assert_eq!(cfg.admissions_limit(), Some(100));
        let merge_res = merge
            .resolve_request_typed(merge.example.as_deref().unwrap().as_bytes())
            .unwrap();
        assert_eq!(
            merge
                .render_work_key_template(&merge_res)
                .unwrap()
                .as_deref(),
            Some("github:OWNER/REPO:pr:12:merge:0123456789abcdef0123456789abcdef01234567")
        );

        let uncommented = GITHUB_EXAMPLE
            .replace(
                "# operator_uid = <numeric_uid_of_approving_operator>",
                "operator_uid = 1000",
            )
            .replace("# [routes.merge_pr.approval]", "[routes.merge_pr.approval]")
            .replace(
                "# [routes.dispatch_workflow.approval]",
                "[routes.dispatch_workflow.approval]",
            )
            .replace("# ttl_secs = 900", "ttl_secs = 900");
        let cfg_app = TargetConfig::parse_str(&uncommented).unwrap();
        assert!(cfg_app.has_approval_routes());
        assert!(cfg_app.routes["merge_pr"].approval.is_some());
        assert!(cfg_app.routes["dispatch_workflow"].approval.is_some());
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
        let k0 = derive_idempotency_key(IdempotencyKeyInput {
            authority_uuid: "auth-1",
            work_id: "w-1",
            revision: 0,
        });
        let k0_repeat = derive_idempotency_key(IdempotencyKeyInput {
            authority_uuid: "auth-1",
            work_id: "w-1",
            revision: 0,
        });
        let k1 = derive_idempotency_key(IdempotencyKeyInput {
            authority_uuid: "auth-1",
            work_id: "w-1",
            revision: 1,
        });
        assert_eq!(k0, k0_repeat);
        assert_ne!(k0, k1);

        let golden_rev0 = derive_idempotency_key(IdempotencyKeyInput {
            authority_uuid: "00000000-0000-4000-8000-000000000001",
            work_id: "wrk-00000000-0000-4000-8000-000000000002",
            revision: 0,
        });
        let golden_rev1 = derive_idempotency_key(IdempotencyKeyInput {
            authority_uuid: "00000000-0000-4000-8000-000000000001",
            work_id: "wrk-00000000-0000-4000-8000-000000000002",
            revision: 1,
        });
        assert_eq!(golden_rev0, "spent-cd4f0d2b019717da5a299b111b1e68a9");
        assert_eq!(golden_rev1, "spent-63eda1cd0a3fd25e9e8c5b4509bec332");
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
            let toml = format!("[target]\norigin = \"{bad_origin}\"\n{base_route}");
            assert!(
                TargetConfig::parse_str(&toml).is_err(),
                "expected origin rejected: {bad_origin}"
            );
        }

        let old_schema =
            format!("schema = 1\n[target]\norigin = \"https://api.example.com\"\n{base_route}");
        assert!(TargetConfig::parse_str(&old_schema).is_err());

        let both_creds = format!(
            "[target]\norigin = \"https://api.example.com\"\n[target.auth]\ncredential_file = \"a\"\nsystemd_credential = \"b\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&both_creds).is_err());

        let header_collision = format!(
            "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nheader = \"X-Api-Key\"\n[target.headers]\nx-api-key = \"static\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&header_collision).is_err());

        let bad_id_path = format!(
            "[target]\norigin = \"https://api.example.com\"\nidentity_path = \"/user?foo=bar\"\nidentity_pointer = \"/id\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&bad_id_path).is_err());

        let read_with_body = "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/ok\"\nbody_allowed = [\"x\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        assert!(TargetConfig::parse_str(read_with_body).is_err());

        let bad_example = "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"title\"]\nbody_allowed = [\"title\"]\nsuccess_statuses = [201]\nresponse = \"json\"\nexample = '{\"wrong\":1}'\n";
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

        let dup_placeholder = "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/items/{a}/{a}\"\npath_params = { a = \"positive_integer\", b = \"positive_integer\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        assert!(TargetConfig::parse_str(dup_placeholder).is_err());

        let dup_same_placeholder = "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/items/{a}/{a}\"\npath_params = { a = \"positive_integer\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        assert!(TargetConfig::parse_str(dup_same_placeholder).is_err());

        let dup_ci_header = format!(
            "[target]\norigin = \"https://api.example.com\"\n[target.headers]\nAccept = \"a\"\naccept = \"b\"\n{base_route}"
        );
        assert!(TargetConfig::parse_str(&dup_ci_header).is_err());
    }

    #[test]
    fn unified_v1_intent_params_and_policy_digests_are_deterministic() {
        let cfg = TargetConfig::parse_str(GITHUB_EXAMPLE).unwrap();
        let p_issue_a = cfg.routes["create_issue"]
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg.target.headers,
                br#"{"body":"Created via spent","title":"Release checklist"}"#,
            )
            .unwrap();
        let p_issue_b = cfg.routes["create_issue"]
            .prepare_request(
                "create_issue",
                "bfp",
                &cfg.target.headers,
                br#"{"title":"Release checklist","body":"Created via spent"}"#,
            )
            .unwrap();
        assert_eq!(p_issue_a.intent_digest, p_issue_b.intent_digest);
        assert_eq!(p_issue_a.params_digest, p_issue_b.params_digest);
        assert_eq!(p_issue_a.intent_digest.len(), 64);
        assert_eq!(p_issue_a.params_digest.len(), 64);

        let empty_json_vs_none = r#"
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

        let mut cfg_reordered = cfg.clone();
        cfg_reordered.target.limits.max_connections = 64;
        assert_eq!(
            cfg.policy_digest().unwrap(),
            cfg_reordered.policy_digest().unwrap()
        );
        cfg_reordered.target.operator_uid = Some(999);
        assert_ne!(
            cfg.policy_digest().unwrap(),
            cfg_reordered.policy_digest().unwrap()
        );
    }

    #[test]
    fn validates_query_rules_rfc3986_encoding_and_namespaces() {
        let toml = r#"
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
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nbody_allowed = []\nsuccess_statuses = [204]\nresponse = \"empty\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nbody_required = []\nsuccess_statuses = [204]\nresponse = \"empty\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nstatic_body = {}\nsuccess_statuses = [204]\nresponse = \"empty\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nbody_allowed = []\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nbody_encoding = \"json\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m/{id}\"\npath_params = { id = \"safe_segment\" }\nquery_params = { id = \"safe_segment\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_params = { q = \"safe_segment\" }\nbody_allowed = [\"q\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_params = { q = \"safe_segment\" }\nstatic_query = { q = \"1\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_allowed = [\"x\"]\nstatic_body = { x = 1 }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_required = [\"q\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nquery_params = { q = \"safe_segment\" }\nquery_required = [\"q\", \"q\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_allowed = [\"x\", \"x\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { \"1bad\" = \"boolean\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { s = { enum = [\"a\", \"a\"] } }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { s = { enum = [\"a\"], extra = 1 } }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.lookup]\npath = \"/events\"\nquery = { a = \"{other}\" }\ncorrelation_header = \"X-Corr\"\nmatch_attempt_ref_pointer = \"/ref\"\nexecution_id_pointer = \"/id\"\n",
        ] {
            assert!(
                TargetConfig::parse_str(bad_cfg).is_err(),
                "expected config rejected:\n{bad_cfg}"
            );
        }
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
        assert!(!cfg.has_approval_routes());
        assert!(cfg.target.operator_uid.is_none());
        assert_eq!(cfg.admissions_limit(), Some(50));
        assert_eq!(cfg.sum_limit(), Some(50000));
        assert_eq!(
            cfg.sum_domain_spec(),
            Some(crate::storage::SumDomainSpec::BodyField {
                field: "amount",
                unit_field: "currency",
                unit_value: "usd",
            })
        );
        let pi_res = pi
            .resolve_request_typed(pi.example.as_deref().unwrap().as_bytes())
            .unwrap();
        assert_eq!(
            pi.render_work_key_template(&pi_res).unwrap().as_deref(),
            Some("stripe:acct-example:test:payment:order-42")
        );

        let uncommented = STRIPE_EXAMPLE
            .replace(
                "# operator_uid = <numeric_uid_of_approving_operator>",
                "operator_uid = 1000",
            )
            .replace(
                "# [routes.create_payment_intent.approval]",
                "[routes.create_payment_intent.approval]",
            )
            .replace(
                "# above = { field = \"amount\", value = 2500 }",
                "above = { field = \"amount\", value = 2500 }",
            )
            .replace("# ttl_secs = 900", "ttl_secs = 900");
        let cfg_app = TargetConfig::parse_str(&uncommented).unwrap();
        assert!(cfg_app.has_approval_routes());
        let app = cfg_app.routes["create_payment_intent"]
            .approval
            .as_ref()
            .unwrap();
        assert_eq!(app.ttl_secs, 900);
        assert_eq!(app.above.as_ref().unwrap().value, 2500);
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
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"items[][id]\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a[b\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a]b\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a[b]c\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"metadata\", \"metadata[order_id]\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"a[b]\", \"a[b][c]\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nstatic_body = { nested = { x = 1 } }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"basic\"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"basic\"\ncredential_file = \"c\"\nheader = \"X-Auth\"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"basic\"\ncredential_file = \"c\"\nprefix = \"Basic \"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nallow_query_secret = true\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\nheader = \"X-Auth\"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"header\"\nallow_query_secret = true\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\nloopback_relay = \"http://127.0.0.1:9999\"\n[target.auth]\nscheme = \"basic\"\n{base_r}"
            ),
            "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nquery_params = { API_KEY = \"safe_segment\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nstatic_query = { Api_Key = \"x\" }\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"query_param\"\ncredential_file = \"c\"\nquery_param_name = \"api_key\"\nallow_query_secret = true\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.lookup]\npath = \"/events\"\nquery = { API_KEY = \"x\" }\ncorrelation_header = \"X-Corr\"\nmatch_attempt_ref_pointer = \"/ref\"\nexecution_id_pointer = \"/id\"\n",
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\ncredential_file = \"c\"\nrotation_mode = \"verify_on_change\"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\nidentity_path = \"/me\"\nidentity_pointer = \"/id\"\n[target.auth]\nrotation_mode = \"verify_on_change\"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.headers]\nAccept-Encoding = \"gzip\"\n{base_r}"
            ),
            &format!(
                "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nheader = \"Accept-Encoding\"\n{base_r}"
            ),
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.lookup]\npath = \"/events\"\ncorrelation_header = \"Accept-Encoding\"\nmatch_attempt_ref_pointer = \"/ref\"\nexecution_id_pointer = \"/id\"\n",
        ] {
            assert!(
                TargetConfig::parse_str(bad_cfg).is_err(),
                "expected config rejected:\n{bad_cfg}"
            );
        }

        let sentinel_cfg = "[target]\norigin = \"https://api.example.com\"\n[target.auth]\nscheme = \"SECRET_ENUM_SENTINEL\"\ncredential_file = \"c\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        let err = TargetConfig::parse_str(sentinel_cfg).unwrap_err();
        assert!(!err.contains("SECRET_ENUM_SENTINEL"), "leaked value: {err}");
        assert!(err.contains("line 4"), "expected line number: {err}");

        let (v1, c1, d1) = canonicalize_params_and_digest(br#"{"b":2,"a":1}"#).unwrap();
        let (v2, c2, d2) = canonicalize_params_and_digest(br#"{ "a" : 1 , "b" : 2 }"#).unwrap();
        assert_eq!(c1, r#"{"a":1,"b":2}"#);
        assert_eq!(c1, c2);
        assert_eq!(v1, v2);
        assert_eq!(d1, d2);
        assert!(canonicalize_params_and_digest(br#"[1,2]"#).is_err());
    }

    #[test]
    fn body_bounds_static_and_runtime_rules_enforce_strict_scalars() {
        let base_head = "[target]\norigin = \"https://api.example.com\"\n";
        let base_mut = "[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\", \"note\", \"flag\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n";

        for (bad_suffix, expected_reason) in [
            ("[routes.m.body_bounds]\namount = {}\n", "empty_body_bound"),
            (
                "[routes.m.body_bounds]\namount = { min_int = 10, max_int = 5 }\n",
                "invalid_int_range",
            ),
            (
                "[routes.m.body_bounds]\nnote = { max_bytes = 0 }\n",
                "invalid_max_bytes",
            ),
            (
                "[routes.m.body_bounds]\nnote = { max_bytes = 1048577 }\n",
                "invalid_max_bytes",
            ),
            (
                "[routes.m.body_bounds]\namount = { min_int = 1, max_bytes = 10 }\n",
                "contradictory_body_bound",
            ),
            (
                "[routes.m.body_bounds]\namount = { min_int = 1, enum = [\"usd\"] }\n",
                "contradictory_body_bound",
            ),
            (
                "[routes.m.body_bounds]\nnote = { max_bytes = 10, enum = [1, 2] }\n",
                "contradictory_body_bound",
            ),
            (
                "[routes.m.body_bounds]\ncurrency = { enum = [] }\n",
                "empty_enum",
            ),
            (
                "[routes.m.body_bounds]\ncurrency = { enum = [\"usd\", 1] }\n",
                "mixed_type_enum",
            ),
            (
                "[routes.m.body_bounds]\ncurrency = { enum = [\"usd\", \"usd\"] }\n",
                "duplicate_enum_value",
            ),
            (
                "[routes.m.body_bounds]\namount = { min_int = 10, max_int = 20, enum = [10, 25] }\n",
                "enum_outside_int_bounds",
            ),
            (
                "[routes.m.body_bounds]\ncurrency = { max_bytes = 2, enum = [\"usd\"] }\n",
                "enum_exceeds_max_bytes",
            ),
            (
                "[routes.m.body_bounds]\nundeclared = { min_int = 1 }\n",
                "body_bound_field_not_allowed",
            ),
        ] {
            let err =
                TargetConfig::parse_str_structured(&format!("{base_head}{base_mut}{bad_suffix}"))
                    .unwrap_err();
            assert_eq!(err.reason, expected_reason, "cfg={bad_suffix} err={err:?}");
        }

        let err_read = TargetConfig::parse_str_structured(
            "[target]\norigin = \"https://api.example.com\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.r.body_bounds]\nx = { min_int = 1 }\n",
        )
        .unwrap_err();
        assert_eq!(err_read.reason, "body_bounds_not_allowed");

        let err_none = TargetConfig::parse_str_structured(
            "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nsuccess_statuses = [204]\nresponse = \"empty\"\n[routes.m.body_bounds]\nx = { min_int = 1 }\n",
        )
        .unwrap_err();
        assert_eq!(err_none.reason, "body_bounds_not_allowed");

        let good_cfg = TargetConfig::parse_str(&format!(
            "{base_head}[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\", \"note\", \"flag\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = {{ min_int = -10, max_int = 500 }}\ncurrency = {{ enum = [\"usd\", \"eur\"] }}\nnote = {{ max_bytes = 4 }}\nflag = {{ enum = [true] }}\n"
        ))
        .unwrap();
        let m = &good_cfg.routes["m"];
        let ok = m
            .resolve_request_typed(br#"{"amount":-5,"currency":"usd","note":"cafe","flag":true}"#)
            .unwrap();
        assert_eq!(
            String::from_utf8(ok.wire_body.unwrap()).unwrap(),
            "amount=-5&currency=usd&flag=true&note=cafe"
        );
        assert!(
            m.resolve_request_typed(br#"{"amount":0,"currency":"eur"}"#)
                .is_ok()
        );

        for bad_json in [
            br#"{"amount":1.0,"currency":"usd"}"#.as_slice(),
            br#"{"amount":1e0,"currency":"usd"}"#.as_slice(),
            br#"{"amount":-0.0,"currency":"usd"}"#.as_slice(),
            br#"{"amount":9223372036854775808,"currency":"usd"}"#.as_slice(),
            br#"{"amount":"10","currency":"usd"}"#.as_slice(),
            br#"{"amount":true,"currency":"usd"}"#.as_slice(),
            br#"{"amount":501,"currency":"usd"}"#.as_slice(),
            br#"{"amount":-11,"currency":"usd"}"#.as_slice(),
            br#"{"amount":10,"currency":"USD"}"#.as_slice(),
            br#"{"amount":10,"currency":" usd"}"#.as_slice(),
            br#"{"amount":10,"currency":"usd","note":null}"#.as_slice(),
            br#"{"amount":10,"currency":"usd","note":"\u00e9\u00e9a"}"#.as_slice(),
            br#"{"amount":10,"currency":"usd","flag":false}"#.as_slice(),
        ] {
            let res = m.resolve_request_typed(bad_json);
            assert!(
                matches!(res, Err(ResolveError::BodyBoundViolation(_))),
                "expected body_bound_violation for {}, got {res:?}",
                String::from_utf8_lossy(bad_json)
            );
        }
    }

    #[test]
    fn work_key_template_grammar_terminators_and_bracketed_fields() {
        let make_toml = |tpl: &str| {
            format!(
                "[target]\norigin = \"https://api.example.com\"\n[routes.pay]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/accounts/{{acct}}/pay\"\npath_params = {{ acct = \"positive_integer\" }}\nbody_encoding = \"form_urlencoded\"\nbody_required = [\"amount\", \"currency\", \"metadata[order_id]\", \"unbounded\"]\nbody_allowed = [\"amount\", \"currency\", \"metadata[order_id]\", \"opt\", \"unbounded\"]\nwork_key_template = \"{tpl}\"\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.pay.body_bounds]\namount = {{ min_int = -5, max_int = 10000 }}\ncurrency = {{ enum = [\"usd\", \"eur-1\"] }}\n\"metadata[order_id]\" = {{ max_bytes = 64 }}\nopt = {{ max_bytes = 16 }}\n"
            )
        };

        for (tpl, reason) in [
            ("", "empty_work_key_template"),
            ("static-only", "no_placeholders"),
            ("pay:{acct}{currency}", "adjacent_placeholders"),
            ("pay:{acct}x{currency}", "invalid_placeholder_terminator"),
            ("pay:{acct}tail", "invalid_placeholder_terminator"),
            ("pay:{acct}:{acct}", "duplicate_placeholder"),
            ("pay:{}", "empty_placeholder"),
            ("pay:{{acct}}", "nested_or_unbalanced_braces"),
            ("pay:{acct", "unbalanced_braces"),
            ("pay:acct}", "unbalanced_braces"),
            ("pay:{opt}", "optional_placeholder"),
            ("pay:{unbounded}", "unbounded_placeholder"),
            ("pay:{missing}", "unknown_placeholder"),
            ("pay:{currency}-x", "terminator_in_enum"),
            ("pay:{amount}-x", "terminator_conflicts_with_negative_int"),
        ] {
            let err = TargetConfig::parse_str_structured(&make_toml(tpl)).unwrap_err();
            assert_eq!(err.reason, reason, "tpl={tpl:?} err={err:?}");
        }

        assert!(
            TargetConfig::parse_str_structured(&make_toml(&format!(
                "{}:{{metadata[order_id]}}",
                "p".repeat(200)
            )))
            .is_ok()
        );
        let err_len = TargetConfig::parse_str_structured(&make_toml(&format!(
            "{}:{{metadata[order_id]}}",
            "p".repeat(255)
        )))
        .unwrap_err();
        assert_eq!(err_len.reason, "work_key_template_too_long");

        let ok_cfg = TargetConfig::parse_str(&make_toml(
            "stripe:{acct}:{currency}:{metadata[order_id]}:v1",
        ))
        .unwrap();
        let pay = &ok_cfg.routes["pay"];
        let r_ok = pay
            .resolve_request_typed(
                br#"{"acct":7,"amount":2500,"currency":"usd","metadata[order_id]":"ord-42","unbounded":"x"}"#,
            )
            .unwrap();
        assert_eq!(
            pay.validate_work_key("pay", "stripe:7:usd:ord-42:v1", &r_ok)
                .unwrap(),
            WorkKeyValidation::Matched
        );
        let mismatch = pay
            .validate_work_key("pay", "stripe:7:usd:wrong:v1", &r_ok)
            .unwrap_err();
        assert_eq!(
            mismatch,
            ResolveError::WorkKeyMismatch {
                route: "pay".into()
            }
        );
        assert!(!mismatch.to_string().contains("ord-42"));

        let r_bad_term = pay
            .resolve_request_typed(
                br#"{"acct":7,"amount":2500,"currency":"usd","metadata[order_id]":"ord:42","unbounded":"x"}"#,
            )
            .unwrap();
        assert!(matches!(
            pay.validate_work_key("pay", "stripe:7:usd:ord:42:v1", &r_bad_term),
            Err(ResolveError::WorkKeyInvalidValue(_))
        ));

        let r_empty = pay
            .resolve_request_typed(
                br#"{"acct":7,"amount":2500,"currency":"usd","metadata[order_id]":"","unbounded":"x"}"#,
            )
            .unwrap();
        assert!(matches!(
            pay.validate_work_key("pay", "stripe:7:usd::v1", &r_empty),
            Err(ResolveError::WorkKeyInvalidValue(_))
        ));

        let pd_a = ok_cfg.policy_digest().unwrap();
        let changed_cfg =
            TargetConfig::parse_str(&make_toml("stripe:{acct}:{currency}:{metadata[order_id]}"))
                .unwrap();
        assert_ne!(pd_a, changed_cfg.policy_digest().unwrap());
    }

    #[test]
    fn allowance_static_validation_homogeneous_sum_domain_and_policy_digest_invariance() {
        let read_only = "[target]\norigin = \"https://api.example.com\"\n[allowance.admissions]\nlimit = 5\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n";
        let err_ro = TargetConfig::parse_str_structured(read_only).unwrap_err();
        assert_eq!(err_ro.reason, "allowance_without_mutations");
        assert!(TargetConfig::parse_str_with_options(read_only, true).is_ok());

        let empty_a = "[target]\norigin = \"https://api.example.com\"\n[allowance]\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [201]\nresponse = \"json\"\n";
        assert_eq!(
            TargetConfig::parse_str_structured(empty_a)
                .unwrap_err()
                .reason,
            "empty_allowance"
        );

        let neg_adm = "[target]\norigin = \"https://api.example.com\"\n[allowance.admissions]\nlimit = -1\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [201]\nresponse = \"json\"\n";
        assert_eq!(
            TargetConfig::parse_str_structured(neg_adm)
                .unwrap_err()
                .reason,
            "invalid_allowance_limit"
        );

        let same_fields = "[target]\norigin = \"https://api.example.com\"\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"amount\"\nunit_value = \"usd\"\nlimit = 100\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\"]\nbody_allowed = [\"amount\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = { min_int = 0, max_int = 100 }\n";
        assert_eq!(
            TargetConfig::parse_str_structured(same_fields)
                .unwrap_err()
                .reason,
            "invalid_sum_unit_field"
        );

        let bodyless_bypass = "[target]\norigin = \"https://api.example.com\"\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = 100\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nsuccess_statuses = [204]\nresponse = \"empty\"\n";
        assert_eq!(
            TargetConfig::parse_str_structured(bodyless_bypass)
                .unwrap_err()
                .reason,
            "sum_allowance_requires_body"
        );

        let neg_min_sum = "[target]\norigin = \"https://api.example.com\"\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = 100\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = { min_int = -1, max_int = 100 }\ncurrency = { enum = [\"usd\"] }\n";
        assert_eq!(
            TargetConfig::parse_str_structured(neg_min_sum)
                .unwrap_err()
                .reason,
            "sum_allowance_field_bound_required"
        );

        let no_max_sum = "[target]\norigin = \"https://api.example.com\"\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = 100\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = { min_int = 0 }\ncurrency = { enum = [\"usd\"] }\n";
        assert_eq!(
            TargetConfig::parse_str_structured(no_max_sum)
                .unwrap_err()
                .reason,
            "sum_allowance_field_bound_required"
        );

        let multi_unit = "[target]\norigin = \"https://api.example.com\"\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nlimit = 100\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = { min_int = 0, max_int = 100 }\ncurrency = { enum = [\"usd\", \"eur\"] }\n";
        assert_eq!(
            TargetConfig::parse_str_structured(multi_unit)
                .unwrap_err()
                .reason,
            "sum_allowance_unit_bound_required"
        );

        let mk_valid = |adm_lim: i64, sum_lim: i64, unit: &str| {
            format!(
                "[target]\norigin = \"https://api.example.com\"\n[allowance.admissions]\nlimit = {adm_lim}\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"{unit}\"\nlimit = {sum_lim}\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\", \"currency\"]\nbody_allowed = [\"amount\", \"currency\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = {{ min_int = 0, max_int = 1000 }}\ncurrency = {{ enum = [\"{unit}\"] }}\n"
            )
        };
        let c1 = TargetConfig::parse_str(&mk_valid(10, 500, "usd")).unwrap();
        let c2 = TargetConfig::parse_str(&mk_valid(99, 50000, "usd")).unwrap();
        let c3 = TargetConfig::parse_str(&mk_valid(10, 500, "eur")).unwrap();
        assert_eq!(c1.policy_digest().unwrap(), c2.policy_digest().unwrap());
        assert_ne!(c1.policy_digest().unwrap(), c3.policy_digest().unwrap());
    }

    #[test]
    fn approval_static_validation_rules_and_policy_digest_coverage() {
        let on_read = "[target]\norigin = \"https://api.example.com\"\noperator_uid = 1000\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.r.approval]\nttl_secs = 60\n";
        assert_eq!(
            TargetConfig::parse_str_structured(on_read)
                .unwrap_err()
                .reason,
            "approval_on_read"
        );

        let missing_op = "[target]\norigin = \"https://api.example.com\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.approval]\nttl_secs = 60\n";
        assert_eq!(
            TargetConfig::parse_str_structured(missing_op)
                .unwrap_err()
                .reason,
            "approval_requires_operator_uid"
        );

        let zero_op = "[target]\norigin = \"https://api.example.com\"\noperator_uid = 0\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.approval]\nttl_secs = 60\n";
        assert_eq!(
            TargetConfig::parse_str_structured(zero_op)
                .unwrap_err()
                .reason,
            "approval_requires_operator_uid"
        );

        let bad_ttl_zero = "[target]\norigin = \"https://api.example.com\"\noperator_uid = 1000\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.approval]\nttl_secs = 0\n";
        assert_eq!(
            TargetConfig::parse_str_structured(bad_ttl_zero)
                .unwrap_err()
                .reason,
            "invalid_approval_ttl"
        );

        let bad_ttl_hi = "[target]\norigin = \"https://api.example.com\"\noperator_uid = 1000\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.approval]\nttl_secs = 86401\n";
        assert_eq!(
            TargetConfig::parse_str_structured(bad_ttl_hi)
                .unwrap_err()
                .reason,
            "invalid_approval_ttl"
        );

        let above_bodyless = "[target]\norigin = \"https://api.example.com\"\noperator_uid = 1000\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"none\"\nsuccess_statuses = [204]\nresponse = \"empty\"\n[routes.m.approval]\nttl_secs = 60\nabove = { field = \"amount\", value = 10 }\n";
        assert_eq!(
            TargetConfig::parse_str_structured(above_bodyless)
                .unwrap_err()
                .reason,
            "approval_threshold_requires_body"
        );

        let above_at_max = "[target]\norigin = \"https://api.example.com\"\noperator_uid = 1000\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\"]\nbody_allowed = [\"amount\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = { min_int = 1, max_int = 100 }\n[routes.m.approval]\nttl_secs = 60\nabove = { field = \"amount\", value = 100 }\n";
        assert_eq!(
            TargetConfig::parse_str_structured(above_at_max)
                .unwrap_err()
                .reason,
            "invalid_approval_threshold"
        );

        let mk_ok = |op: u32, thresh: i64, ttl: u64| {
            format!(
                "[target]\norigin = \"https://api.example.com\"\noperator_uid = {op}\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_required = [\"amount\"]\nbody_allowed = [\"amount\"]\nsuccess_statuses = [201]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = {{ min_int = 1, max_int = 1000 }}\n[routes.m.approval]\nttl_secs = {ttl}\nabove = {{ field = \"amount\", value = {thresh} }}\n"
            )
        };
        let a = TargetConfig::parse_str(&mk_ok(1000, 100, 600)).unwrap();
        let b = TargetConfig::parse_str(&mk_ok(1001, 100, 600)).unwrap();
        let c = TargetConfig::parse_str(&mk_ok(1000, 200, 600)).unwrap();
        let d = TargetConfig::parse_str(&mk_ok(1000, 100, 900)).unwrap();
        assert!(a.has_approval_routes());
        assert_ne!(a.policy_digest().unwrap(), b.policy_digest().unwrap());
        assert_ne!(a.policy_digest().unwrap(), c.policy_digest().unwrap());
        assert_ne!(a.policy_digest().unwrap(), d.policy_digest().unwrap());

        let r_at = a.routes["m"]
            .resolve_request_typed(br#"{"amount":100}"#)
            .unwrap();
        assert!(a.routes["m"].evaluate_approval(&r_at).unwrap().is_none());
        let r_above = a.routes["m"]
            .resolve_request_typed(br#"{"amount":101}"#)
            .unwrap();
        let (ttl, ft) = a.routes["m"].evaluate_approval(&r_above).unwrap().unwrap();
        assert_eq!(ttl, 600);
        assert_eq!(ft.unwrap().value, 100);
    }

    #[test]
    fn selectors_units_structured_params_refusal_402_limits_and_header_warnings() {
        let nested_cfg = TargetConfig::parse_str(
            r#"
[target]
origin = "https://api.example.test"
operator_uid = 2002
[target.headers]
X-Api-Key = "should-warn"
X-Api-Version = "2026-01"
[allowance.sum]
field = "/amount/value"
unit_field = "/amount/currency"
unit_value = "USD"
limit = 50000
[routes.pay]
kind = "mutation"
method = "POST"
path = "/v1/orders/{flight-orderId}/pay"
path_params = { "flight-orderId" = "safe_segment" }
body_allowed = ["amount", "description"]
body_required = ["amount"]
success_statuses = [200]
response = "json"
work_key_template = "ord:{flight-orderId}:{/amount/currency}"
[routes.pay.body_bounds]
"/amount/value" = { min_int = 1, max_int = 10000 }
"/amount/currency" = { enum = ["USD"] }
description = { max_bytes = 200 }
[routes.pay.approval]
above = { field = "/amount/value", value = 1000 }
ttl_secs = 600
[routes.pay.refusal]
statuses = [402]
[routes.pay.refusal.assert_json]
"/error/type" = "card_error"
"/error/payment_intent/status" = "requires_payment_method"
"/error/payment_intent/amount_received" = 0
[routes.search]
kind = "read"
safe_read = true
method = "GET"
path = "/v1/orders"
success_statuses = [200]
response = "json"
[routes.search.query_params]
"created[gte]" = "positive_integer"
"page.size" = "positive_integer"
"expand[]" = "safe_segment"
"#,
        )
        .unwrap();

        let warnings = nested_cfg.static_header_warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("X-Api-Key"));
        assert!(!warnings[0].contains("should-warn"));

        let pay = &nested_cfg.routes["pay"];
        let ok = pay
            .resolve_request_typed(
                br#"{"flight-orderId":"ord-9","amount":{"value":1500,"currency":"USD"},"description":"hi"}"#,
            )
            .unwrap();
        assert_eq!(ok.resolved_path, "/v1/orders/ord-9/pay");
        assert_eq!(nested_cfg.extract_sum_debit(pay, &ok).unwrap(), 1500);
        assert!(pay.evaluate_approval(&ok).unwrap().is_some());
        assert_eq!(
            pay.render_work_key_template(&ok).unwrap().as_deref(),
            Some("ord:ord-9:USD")
        );

        assert!(
            pay.resolve_request_typed(
                br#"{"flight-orderId":"ord-9","amount":{"value":150,"currency":"USD","override_amount":99999}}"#
            )
            .is_err()
        );
        assert!(
            pay.resolve_request_typed(br#"{"flight-orderId":"ord-9","amount":150}"#)
                .is_err()
        );
        assert!(
            pay.resolve_request_typed(
                br#"{"flight-orderId":"ord-9","amount":{"value":{"nested":1},"currency":"USD"}}"#
            )
            .is_err()
        );
        let missing_sum =
            pay.resolve_request_typed(br#"{"flight-orderId":"ord-9","amount":{"currency":"USD"}}"#);
        assert!(missing_sum.is_err());

        let decline_402 = br#"{"error":{"type":"card_error","code":"card_declined","payment_intent":{"status":"requires_payment_method","amount_received":0}}}"#;
        assert_eq!(
            pay.validate_mutation_response(402, decline_402, None),
            MutationResponseOutcome::Refused
        );
        let partial_402 = br#"{"error":{"type":"card_error","payment_intent":{"status":"requires_payment_method","amount_received":10}}}"#;
        assert!(matches!(
            pay.validate_mutation_response(402, partial_402, None),
            MutationResponseOutcome::Uncertain(_)
        ));
        let dup_402 = br#"{"error":{"type":"card_error","payment_intent":{"status":"requires_payment_method","amount_received":10,"amount_received":0}}}"#;
        assert!(matches!(
            pay.validate_mutation_response(402, dup_402, None),
            MutationResponseOutcome::Uncertain(_)
        ));

        let imp_cfg = TargetConfig::parse_str(
            r#"
[target]
origin = "https://api.example.test"
[allowance.sum]
field = "amount"
implicit_unit = "usd"
limit = 5000
[routes.pay]
kind = "mutation"
method = "POST"
path = "/v1/pay"
body_allowed = ["amount"]
body_required = ["amount"]
success_statuses = [200]
response = "json"
[routes.pay.body_bounds]
amount = { min_int = 0, max_int = 1000 }
"#,
        )
        .unwrap();
        assert_eq!(
            imp_cfg.sum_domain_spec(),
            Some(crate::storage::SumDomainSpec::Implicit {
                field: "amount",
                unit_value: "usd",
            })
        );
        let r_imp = imp_cfg.routes["pay"]
            .resolve_request_typed(br#"{"amount":250}"#)
            .unwrap();
        assert_eq!(
            imp_cfg
                .extract_sum_debit(&imp_cfg.routes["pay"], &r_imp)
                .unwrap(),
            250
        );

        for bad_cfg in [
            "[target]\norigin = \"https://api.example.test\"\n[target.limits]\nmax_unresolved_attempts = 100001\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.test\"\n[target.limits]\nrequest_timeout_ms = 120001\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.test\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.refusal]\nstatuses = [422]\n[routes.m.refusal.assert_json]\n\"/err\" = \"x\"\n",
            "[target]\norigin = \"https://api.example.test\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_allowed = [\"amount\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = { min_int = 1, max_int = 10 }\n\"/amount\" = { min_int = 1, max_int = 10 }\n",
            "[target]\norigin = \"https://api.example.test\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.r.query_params]\ncreated = \"safe_segment\"\n\"created[gte]\" = \"positive_integer\"\n",
            "[target]\norigin = \"https://api.example.test\"\n[allowance.sum]\nfield = \"amount\"\nunit_field = \"currency\"\nunit_value = \"usd\"\nimplicit_unit = \"usd\"\nlimit = 100\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_allowed = [\"amount\", \"currency\"]\nbody_required = [\"amount\", \"currency\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.body_bounds]\namount = { min_int = 0, max_int = 100 }\ncurrency = { enum = [\"usd\"] }\n",
        ] {
            assert!(
                TargetConfig::parse_str(bad_cfg).is_err(),
                "expected Wave 2 invalid config rejected:\n{bad_cfg}"
            );
        }
    }

    #[test]
    fn selector_collision_template_ambiguity_and_header_hardening() {
        for bad_cfg in [
            "[target]\norigin = \"https://api.example.test\"\nauth_scheme = \"query_param\"\nquery_auth_name = \"auth[token]\"\n[routes.r]\nkind = \"read\"\nsafe_read = true\nmethod = \"GET\"\npath = \"/r\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.r.query_params]\nauth = \"safe_segment\"\n",
            "[target]\norigin = \"https://api.example.test\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nbody_encoding = \"form_urlencoded\"\nbody_allowed = [\"charge.amount\", \"charge_amount\"]\nsuccess_statuses = [200]\nresponse = \"json\"\n",
            "[target]\norigin = \"https://api.example.test\"\n[routes.m]\nkind = \"mutation\"\nmethod = \"POST\"\npath = \"/m\"\nsuccess_statuses = [200]\nresponse = \"json\"\n[routes.m.refusal]\nstatuses = [402]\n[routes.m.refusal.assert_json]\n\"/error\" = \"card\"\n\"/error/type\" = \"card_error\"\n",
        ] {
            assert!(
                TargetConfig::parse_str(bad_cfg).is_err(),
                "expected R1-B1 invalid config rejected:\n{bad_cfg}"
            );
        }

        let ambig_err = TargetConfig::parse_str_structured(
            r#"
[target]
origin = "https://api.example.test"
[routes.m]
kind = "mutation"
method = "POST"
path = "/m"
work_key_template = "wk:{id}"
body_allowed = ["id"]
body_required = ["id"]
success_statuses = [200]
response = "json"
[routes.m.query_params]
id = "safe_segment"
[routes.m.body_bounds]
id = { max_bytes = 32 }
"#,
        )
        .unwrap_err();
        assert_eq!(ambig_err.reason, "namespace_collision");

        let len_err = TargetConfig::parse_str_structured(
            r#"
[target]
origin = "https://api.example.test"
[routes.m]
kind = "mutation"
method = "POST"
path = "/m"
work_key_template = "{a0}:{a1}:{a2}:{a3}:{a4}:{a5}:{a6}:{a7}:{a8}:{a9}:{a10}:{a11}:{a12}:{a13}"
body_allowed = ["a0","a1","a2","a3","a4","a5","a6","a7","a8","a9","a10","a11","a12","a13"]
body_required = ["a0","a1","a2","a3","a4","a5","a6","a7","a8","a9","a10","a11","a12","a13"]
success_statuses = [200]
response = "json"
[routes.m.body_bounds]
a0 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a1 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a2 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a3 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a4 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a5 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a6 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a7 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a8 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a9 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a10 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a11 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a12 = { min_int = 100000000000000000, max_int = 100000000000000001 }
a13 = { min_int = 100000000000000000, max_int = 100000000000000001 }
"#,
        )
        .unwrap_err();
        assert_eq!(len_err.reason, "work_key_template_too_long");

        let tpl_nested = TargetConfig::parse_str(
            r#"
[target]
origin = "https://api.example.test"
[routes.m]
kind = "mutation"
method = "POST"
path = "/m"
work_key_template = "ord:{/meta/id}"
body_allowed = ["meta", "amount"]
body_required = ["meta", "amount"]
success_statuses = [200]
response = "json"
[routes.m.body_bounds]
"/meta/id" = { max_bytes = 32 }
"#,
        )
        .unwrap();
        assert!(
            tpl_nested.routes["m"]
                .resolve_request_typed(br#"{"amount":10,"meta":{}}"#)
                .is_err()
        );
        assert!(
            tpl_nested.routes["m"]
                .resolve_request_typed(br#"{"amount":10,"meta":{"id":"x1"}}"#)
                .is_ok()
        );

        let form_ok = TargetConfig::parse_str(
            r#"
[target]
origin = "https://api.example.test"
[routes.m]
kind = "mutation"
method = "POST"
path = "/m"
body_encoding = "form_urlencoded"
body_allowed = ["amount", "metadata[order_id]"]
success_statuses = [200]
response = "json"
"#,
        )
        .unwrap();
        assert!(form_ok.routes.contains_key("m"));

        for hdr in [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "apikey",
            "X-ApiKey",
            "Password",
            "X-User-Password",
            "X-Aws-Access-Key",
        ] {
            assert!(
                crate::selector::is_credential_shaped_header_name(hdr),
                "expected credential-shaped header: {hdr}"
            );
        }
        assert!(!crate::selector::is_credential_shaped_header_name(
            "X-GitHub-Api-Version"
        ));
    }
}
