#![forbid(unsafe_code)]

use crate::json_strict::MAX_JSON_DEPTH;
use crate::policy_core::is_allowed_refusal_http_status;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CompiledPointer {
    canonical: String,
    tokens: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PointerError {
    Empty,
    MissingLeadingSlash,
    InvalidEscape(String),
    DepthExceeded,
}

impl std::fmt::Display for PointerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("JSON pointer must not be empty"),
            Self::MissingLeadingSlash => f.write_str("JSON pointer must start with '/'"),
            Self::InvalidEscape(m) => f.write_str(m),
            Self::DepthExceeded => write!(f, "JSON pointer depth exceeds {MAX_JSON_DEPTH}"),
        }
    }
}

pub fn escape_rfc6901_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
    out
}

pub fn unescape_rfc6901_token(raw: &str) -> Result<String, PointerError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'~' {
            if i + 1 >= bytes.len() {
                return Err(PointerError::InvalidEscape(
                    "trailing '~' in JSON pointer token".into(),
                ));
            }
            match bytes[i + 1] {
                b'0' => out.push(b'~'),
                b'1' => out.push(b'/'),
                _ => {
                    return Err(PointerError::InvalidEscape(
                        "invalid escape sequence in JSON pointer token (only ~0 and ~1 allowed)"
                            .into(),
                    ));
                }
            }
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| PointerError::InvalidEscape("non-UTF-8 JSON pointer token".into()))
}

fn parse_array_index(token: &str) -> Option<usize> {
    if token.is_empty() {
        return None;
    }
    if token.len() > 1 && token.starts_with('0') {
        return None;
    }
    if !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<usize>().ok()
}

impl CompiledPointer {
    pub fn compile(pointer: &str) -> Result<Self, PointerError> {
        if pointer.is_empty() {
            return Err(PointerError::Empty);
        }
        let Some(rest) = pointer.strip_prefix('/') else {
            return Err(PointerError::MissingLeadingSlash);
        };
        let mut tokens = Vec::new();
        for part in rest.split('/') {
            tokens.push(unescape_rfc6901_token(part)?);
        }
        if tokens.len() > MAX_JSON_DEPTH {
            return Err(PointerError::DepthExceeded);
        }
        let canonical = Self::canonical_from_tokens(&tokens);
        Ok(Self { canonical, tokens })
    }

    pub fn compile_request_selector(raw: &str) -> Result<Self, PointerError> {
        if raw.is_empty() {
            return Err(PointerError::Empty);
        }
        if raw.starts_with('/') {
            Self::compile(raw)
        } else {
            let tokens = vec![raw.to_owned()];
            let canonical = Self::canonical_from_tokens(&tokens);
            Ok(Self { canonical, tokens })
        }
    }

    fn canonical_from_tokens(tokens: &[String]) -> String {
        let mut out = String::new();
        for tok in tokens {
            out.push('/');
            out.push_str(&escape_rfc6901_token(tok));
        }
        out
    }

    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    pub fn root_key(&self) -> &str {
        &self.tokens[0]
    }

    pub fn is_nested(&self) -> bool {
        self.tokens.len() > 1
    }

    pub fn select_object_only<'a>(&self, root: &'a Value) -> Option<&'a Value> {
        let mut cur = root;
        for tok in &self.tokens {
            cur = cur.as_object()?.get(tok)?;
        }
        Some(cur)
    }

    pub fn select_response<'a>(&self, root: &'a Value) -> Option<&'a Value> {
        let mut cur = root;
        for tok in &self.tokens {
            match cur {
                Value::Object(map) => {
                    cur = map.get(tok)?;
                }
                Value::Array(items) => {
                    let idx = parse_array_index(tok)?;
                    cur = items.get(idx)?;
                }
                _ => return None,
            }
        }
        Some(cur)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectTreeError {
    InvalidPointer {
        selector: String,
        error: PointerError,
    },
    DuplicateSelector {
        canonical: String,
    },
    ParentLeafCollision {
        parent: String,
        child: String,
    },
    RootNotAllowed {
        root: String,
        selector: String,
    },
    StaticBodyOverlap {
        root: String,
        selector: String,
    },
    NestedForbiddenOnForm {
        selector: String,
    },
}

impl std::fmt::Display for ObjectTreeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPointer { selector, error } => {
                write!(f, "invalid selector '{selector}': {error}")
            }
            Self::DuplicateSelector { canonical } => {
                write!(f, "duplicate canonical selector '{canonical}'")
            }
            Self::ParentLeafCollision { parent, child } => {
                write!(
                    f,
                    "selector '{parent}' collides with nested selector '{child}'"
                )
            }
            Self::RootNotAllowed { root, selector } => {
                write!(
                    f,
                    "selector '{selector}' references top-level key '{root}' not declared in body_allowed"
                )
            }
            Self::StaticBodyOverlap { root, selector } => {
                write!(
                    f,
                    "selector '{selector}' overlaps protected static_body root '{root}'"
                )
            }
            Self::NestedForbiddenOnForm { selector } => {
                write!(
                    f,
                    "nested selector '{selector}' is not permitted on form_urlencoded routes"
                )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TreeNode {
    Leaf {
        canonical: String,
        required: bool,
    },
    Branch {
        children: BTreeMap<String, TreeNode>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledObjectTree {
    roots: BTreeMap<String, TreeNode>,
    selectors: BTreeMap<String, CompiledPointer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosedValidationError {
    ExpectedObject { path: String },
    ExpectedScalar { path: String },
    UndeclaredField { path: String },
    MissingRequiredLeaf { path: String },
}

impl std::fmt::Display for ClosedValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExpectedObject { path } => {
                write!(f, "expected JSON object at '{path}'")
            }
            Self::ExpectedScalar { path } => {
                write!(f, "expected scalar value at '{path}'")
            }
            Self::UndeclaredField { path } => {
                write!(f, "undeclared nested field at '{path}'")
            }
            Self::MissingRequiredLeaf { path } => {
                write!(f, "missing required field at '{path}'")
            }
        }
    }
}

impl CompiledObjectTree {
    pub fn compile<'a>(
        selectors: impl IntoIterator<Item = (&'a str, bool, bool)>,
        body_allowed: &BTreeSet<String>,
        static_body_roots: &BTreeSet<String>,
        is_form_urlencoded: bool,
    ) -> Result<Self, ObjectTreeError> {
        let mut tree = Self::default();
        let mut exact_seen = BTreeMap::<String, bool>::new();
        for (raw, required, reject_duplicate) in selectors {
            let ptr = CompiledPointer::compile_request_selector(raw).map_err(|error| {
                ObjectTreeError::InvalidPointer {
                    selector: raw.to_owned(),
                    error,
                }
            })?;
            if is_form_urlencoded && ptr.is_nested() {
                return Err(ObjectTreeError::NestedForbiddenOnForm {
                    selector: raw.to_owned(),
                });
            }
            let root = ptr.root_key();
            if static_body_roots.contains(root) {
                return Err(ObjectTreeError::StaticBodyOverlap {
                    root: root.to_owned(),
                    selector: raw.to_owned(),
                });
            }
            if !body_allowed.contains(root) {
                return Err(ObjectTreeError::RootNotAllowed {
                    root: root.to_owned(),
                    selector: raw.to_owned(),
                });
            }
            if let Some(prev_req) = exact_seen.get_mut(ptr.canonical()) {
                if reject_duplicate {
                    return Err(ObjectTreeError::DuplicateSelector {
                        canonical: ptr.canonical().to_owned(),
                    });
                }
                *prev_req |= required;
                tree.mark_leaf_required(&ptr, *prev_req);
                continue;
            }
            exact_seen.insert(ptr.canonical().to_owned(), required);
            tree.insert_pointer(&ptr, required)?;
            tree.selectors.insert(ptr.canonical().to_owned(), ptr);
        }
        Ok(tree)
    }

    fn insert_pointer(
        &mut self,
        ptr: &CompiledPointer,
        required: bool,
    ) -> Result<(), ObjectTreeError> {
        let tokens = ptr.tokens();
        insert_into_map(&mut self.roots, tokens, 0, ptr.canonical(), required)
    }

    fn mark_leaf_required(&mut self, ptr: &CompiledPointer, required: bool) {
        let mut cur_map = &mut self.roots;
        let tokens = ptr.tokens();
        for (idx, tok) in tokens.iter().enumerate() {
            let Some(node) = cur_map.get_mut(tok) else {
                return;
            };
            if idx + 1 == tokens.len() {
                if let TreeNode::Leaf {
                    required: ref mut req,
                    ..
                } = *node
                {
                    *req = required;
                }
                return;
            }
            if let TreeNode::Branch { children } = node {
                cur_map = children;
            } else {
                return;
            }
        }
    }

    pub fn selectors(&self) -> &BTreeMap<String, CompiledPointer> {
        &self.selectors
    }

    pub fn validate_and_extract<'a>(
        &self,
        body: &'a Map<String, Value>,
    ) -> Result<BTreeMap<String, &'a Value>, ClosedValidationError> {
        let mut extracted = BTreeMap::new();
        for (root_key, node) in &self.roots {
            if let Some(val) = body.get(root_key) {
                validate_node(
                    node,
                    val,
                    &format!("/{}", escape_rfc6901_token(root_key)),
                    &mut extracted,
                )?;
            } else {
                ensure_no_required_leaf(node, &format!("/{}", escape_rfc6901_token(root_key)))?;
            }
        }
        Ok(extracted)
    }
}

fn insert_into_map(
    map: &mut BTreeMap<String, TreeNode>,
    tokens: &[String],
    depth: usize,
    full_canonical: &str,
    required: bool,
) -> Result<(), ObjectTreeError> {
    let key = &tokens[depth];
    let is_last = depth + 1 == tokens.len();
    if is_last {
        match map.get(key) {
            None => {
                map.insert(
                    key.clone(),
                    TreeNode::Leaf {
                        canonical: full_canonical.to_owned(),
                        required,
                    },
                );
                Ok(())
            }
            Some(TreeNode::Leaf { .. }) => Err(ObjectTreeError::DuplicateSelector {
                canonical: full_canonical.to_owned(),
            }),
            Some(TreeNode::Branch { children }) => {
                let first_child =
                    first_leaf_path(children).unwrap_or_else(|| full_canonical.to_owned());
                Err(ObjectTreeError::ParentLeafCollision {
                    parent: full_canonical.to_owned(),
                    child: first_child,
                })
            }
        }
    } else {
        match map.get_mut(key) {
            None => {
                let mut children = BTreeMap::new();
                insert_into_map(&mut children, tokens, depth + 1, full_canonical, required)?;
                map.insert(key.clone(), TreeNode::Branch { children });
                Ok(())
            }
            Some(TreeNode::Leaf { canonical, .. }) => Err(ObjectTreeError::ParentLeafCollision {
                parent: canonical.clone(),
                child: full_canonical.to_owned(),
            }),
            Some(TreeNode::Branch { children }) => {
                insert_into_map(children, tokens, depth + 1, full_canonical, required)
            }
        }
    }
}

fn first_leaf_path(children: &BTreeMap<String, TreeNode>) -> Option<String> {
    for node in children.values() {
        match node {
            TreeNode::Leaf { canonical, .. } => return Some(canonical.clone()),
            TreeNode::Branch { children } => {
                if let Some(p) = first_leaf_path(children) {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn ensure_no_required_leaf(node: &TreeNode, path: &str) -> Result<(), ClosedValidationError> {
    match node {
        TreeNode::Leaf {
            canonical,
            required: true,
        } => Err(ClosedValidationError::MissingRequiredLeaf {
            path: canonical.clone(),
        }),
        TreeNode::Leaf {
            required: false, ..
        } => Ok(()),
        TreeNode::Branch { children } => {
            for (k, child) in children {
                let child_path = format!("{path}/{}", escape_rfc6901_token(k));
                ensure_no_required_leaf(child, &child_path)?;
            }
            Ok(())
        }
    }
}

fn validate_node<'a>(
    node: &TreeNode,
    value: &'a Value,
    path: &str,
    extracted: &mut BTreeMap<String, &'a Value>,
) -> Result<(), ClosedValidationError> {
    match node {
        TreeNode::Leaf { canonical, .. } => {
            if matches!(value, Value::Object(_) | Value::Array(_) | Value::Null) {
                return Err(ClosedValidationError::ExpectedScalar {
                    path: path.to_owned(),
                });
            }
            extracted.insert(canonical.clone(), value);
            Ok(())
        }
        TreeNode::Branch { children } => {
            let Some(obj) = value.as_object() else {
                return Err(ClosedValidationError::ExpectedObject {
                    path: path.to_owned(),
                });
            };
            for key in obj.keys() {
                if !children.contains_key(key) {
                    return Err(ClosedValidationError::UndeclaredField {
                        path: format!("{path}/{}", escape_rfc6901_token(key)),
                    });
                }
            }
            for (child_key, child_node) in children {
                let child_path = format!("{path}/{}", escape_rfc6901_token(child_key));
                if let Some(child_val) = obj.get(child_key) {
                    validate_node(child_node, child_val, &child_path, extracted)?;
                } else {
                    ensure_no_required_leaf(child_node, &child_path)?;
                }
            }
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuredParamKind {
    Flat,
    Bracketed,
    Dotted,
    TrailingArray,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedParamName {
    pub raw: String,
    pub root: String,
    pub kind: StructuredParamKind,
    pub segments: Vec<String>,
}

fn is_root_ident_segment(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_ident_segment(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn parse_structured_param_name(name: &str) -> Result<ParsedParamName, String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!(
            "parameter name '{name}' length out of bounds (1..=128)"
        ));
    }
    if name.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(format!(
            "parameter name '{name}' contains forbidden whitespace or non-ASCII characters"
        ));
    }
    if name.contains('[') || name.contains(']') {
        if name.contains('.') {
            return Err(format!(
                "parameter name '{name}' cannot mix dotted and bracketed notation"
            ));
        }
        let Some(first_l) = name.find('[') else {
            return Err(format!("unbalanced ']' in parameter name '{name}'"));
        };
        let root = &name[..first_l];
        if !is_root_ident_segment(root) {
            return Err(format!(
                "invalid root segment '{root}' in parameter name '{name}'"
            ));
        }
        let mut rest = &name[first_l..];
        let mut segments = vec![root.to_owned()];
        let mut trailing_array = false;
        while !rest.is_empty() {
            if trailing_array {
                return Err(format!(
                    "empty '[]' may only appear at the end of parameter name '{name}'"
                ));
            }
            let Some(after_l) = rest.strip_prefix('[') else {
                return Err(format!(
                    "unexpected characters between bracket segments in '{name}'"
                ));
            };
            let Some(close_pos) = after_l.find(']') else {
                return Err(format!("unbalanced '[' in parameter name '{name}'"));
            };
            let inner = &after_l[..close_pos];
            if inner.contains('[') {
                return Err(format!("nested '[' in parameter name '{name}'"));
            }
            if inner.is_empty() {
                trailing_array = true;
            } else {
                if !is_ident_segment(inner) {
                    return Err(format!(
                        "invalid bracket segment '{inner}' in parameter name '{name}'"
                    ));
                }
                segments.push(inner.to_owned());
            }
            rest = &after_l[close_pos + 1..];
        }
        let kind = if trailing_array {
            StructuredParamKind::TrailingArray
        } else {
            StructuredParamKind::Bracketed
        };
        return Ok(ParsedParamName {
            raw: name.to_owned(),
            root: root.to_owned(),
            kind,
            segments,
        });
    }
    if name.contains('.') {
        let mut segments = Vec::new();
        for (idx, part) in name.split('.').enumerate() {
            let ok = if idx == 0 {
                is_root_ident_segment(part)
            } else {
                is_ident_segment(part)
            };
            if !ok {
                return Err(format!(
                    "invalid dotted segment '{part}' in parameter name '{name}'"
                ));
            }
            segments.push(part.to_owned());
        }
        if segments.len() < 2 {
            return Err(format!("invalid dotted parameter name '{name}'"));
        }
        let root = segments[0].clone();
        return Ok(ParsedParamName {
            raw: name.to_owned(),
            root,
            kind: StructuredParamKind::Dotted,
            segments,
        });
    }
    if !is_root_ident_segment(name) {
        return Err(format!("invalid parameter name '{name}'"));
    }
    Ok(ParsedParamName {
        raw: name.to_owned(),
        root: name.to_owned(),
        kind: StructuredParamKind::Flat,
        segments: vec![name.to_owned()],
    })
}

pub fn validate_path_placeholder_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "path placeholder '{name}' length out of bounds (1..=64)"
        ));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(format!(
            "path placeholder '{name}' must start with ASCII letter or '_'"
        ));
    }
    if bytes[bytes.len() - 1] == b'-' {
        return Err(format!("path placeholder '{name}' cannot end with '-'"));
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
            return Err(format!(
                "path placeholder '{name}' contains invalid character"
            ));
        }
        if b == b'-' {
            if prev_hyphen {
                return Err(format!(
                    "path placeholder '{name}' cannot contain consecutive '--'"
                ));
            }
            prev_hyphen = true;
        } else {
            prev_hyphen = false;
        }
    }
    Ok(())
}

pub fn check_structured_param_collisions(
    names: &[ParsedParamName],
    query_auth_name: Option<&str>,
) -> Result<(), String> {
    let qa_parsed = query_auth_name.and_then(|qa| parse_structured_param_name(qa).ok());
    for p in names {
        if let Some(qa) = query_auth_name {
            let root_hit = p.raw.eq_ignore_ascii_case(qa)
                || p.root.eq_ignore_ascii_case(qa)
                || qa_parsed.as_ref().is_some_and(|qp| {
                    p.root.eq_ignore_ascii_case(&qp.root) || p.raw.eq_ignore_ascii_case(&qp.root)
                });
            if root_hit {
                return Err(format!(
                    "parameter '{}' collides with target.auth.query_param_name '{qa}'",
                    p.raw
                ));
            }
        }
    }
    for i in 0..names.len() {
        for j in (i + 1)..names.len() {
            let a = &names[i];
            let b = &names[j];
            if a.raw == b.raw {
                continue;
            }
            if a.segments == b.segments {
                return Err(format!(
                    "scalar/container parameter collision between '{}' and '{}'",
                    a.raw, b.raw
                ));
            }
            let min_len = a.segments.len().min(b.segments.len());
            if a.segments[..min_len] == b.segments[..min_len]
                && a.segments.len() != b.segments.len()
            {
                return Err(format!(
                    "scalar/container parameter collision between '{}' and '{}'",
                    a.raw, b.raw
                ));
            }
        }
    }
    Ok(())
}

pub fn check_form_param_collisions(names: &[ParsedParamName]) -> Result<(), String> {
    check_structured_param_collisions(names, None)?;
    for i in 0..names.len() {
        for j in (i + 1)..names.len() {
            let a = &names[i];
            let b = &names[j];
            if a.raw == b.raw {
                continue;
            }
            if a.raw.replace('.', "_") == b.raw.replace('.', "_") {
                return Err(format!(
                    "ambiguous dot/underscore form parameter alias between '{}' and '{}'",
                    a.raw, b.raw
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRefusalContract {
    statuses: Vec<u16>,
    assertions: Vec<(CompiledPointer, Value)>,
}

impl CompiledRefusalContract {
    pub fn statuses(&self) -> &[u16] {
        &self.statuses
    }

    pub fn assertions(&self) -> &[(CompiledPointer, Value)] {
        &self.assertions
    }

    pub fn compile(
        statuses: &[u16],
        assert_json: &BTreeMap<String, Value>,
    ) -> Result<Self, String> {
        if statuses.is_empty() {
            return Err("refusal.statuses must contain 402".into());
        }
        let mut seen = BTreeSet::new();
        for &code in statuses {
            if !is_allowed_refusal_http_status(code) {
                return Err(format!(
                    "refusal.statuses only permits HTTP 402 (found {code})"
                ));
            }
            if !seen.insert(code) {
                return Err(format!("duplicate status code {code} in refusal.statuses"));
            }
        }
        if assert_json.is_empty() {
            return Err(
                "refusal.assert_json must contain at least one exact scalar assertion".into(),
            );
        }
        let mut assertions = Vec::with_capacity(assert_json.len());
        for (ptr_str, expected) in assert_json {
            let compiled = CompiledPointer::compile(ptr_str)
                .map_err(|e| format!("invalid refusal.assert_json pointer '{ptr_str}': {e}"))?;
            if expected.is_object() || expected.is_array() || expected.is_null() {
                return Err(format!(
                    "refusal.assert_json '{ptr_str}' must assert a non-null scalar (string, integer, or boolean)"
                ));
            }
            if expected.is_number() && crate::json_strict::strict_i64(expected).is_none() {
                return Err(format!(
                    "refusal.assert_json '{ptr_str}' numeric assertion must be an exact 64-bit integer"
                ));
            }
            assertions.push((compiled, expected.clone()));
        }
        for i in 0..assertions.len() {
            for j in (i + 1)..assertions.len() {
                let a = assertions[i].0.tokens();
                let b = assertions[j].0.tokens();
                let min_len = a.len().min(b.len());
                if a[..min_len] == b[..min_len] {
                    return Err(format!(
                        "contradictory or duplicate refusal.assert_json pointers '{}' and '{}'",
                        assertions[i].0.canonical(),
                        assertions[j].0.canonical()
                    ));
                }
            }
        }
        Ok(Self {
            statuses: statuses.to_vec(),
            assertions,
        })
    }

    pub fn matches_response(&self, status: u16, decoded_body: &Value) -> bool {
        if !self.statuses.contains(&status) {
            return false;
        }
        if !decoded_body.is_object() {
            return false;
        }
        for (ptr, expected) in &self.assertions {
            let Some(actual) = ptr.select_response(decoded_body) else {
                return false;
            };
            if let Some(exp_i) = crate::json_strict::strict_i64(expected) {
                if crate::json_strict::strict_i64(actual) != Some(exp_i) {
                    return false;
                }
            } else if actual != expected {
                return false;
            }
        }
        true
    }
}

pub fn is_credential_shaped_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let normalized = lower.replace('_', "-");
    normalized == "authorization"
        || normalized == "proxy-authorization"
        || normalized == "cookie"
        || normalized == "apikey"
        || normalized == "x-apikey"
        || normalized == "api-key"
        || normalized == "x-api-key"
        || normalized.ends_with("-api-key")
        || normalized.ends_with("-apikey")
        || normalized == "token"
        || normalized.ends_with("-token")
        || normalized == "secret"
        || normalized.ends_with("-secret")
        || normalized == "password"
        || normalized.ends_with("-password")
        || normalized.ends_with("-access-key")
}
