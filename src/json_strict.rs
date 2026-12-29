#![forbid(unsafe_code)]

use aws_lc_rs::digest::{Context, SHA256, digest};
use percent_encoding::percent_decode;
use serde::de;
use serde_json::Value;
use zeroize::Zeroizing;

pub const MAX_JSON_DEPTH: usize = 32;
const DEPTH_EXCEEDED_SENTINEL: &str = "__spent_json_depth_exceeded__";

#[derive(Clone, Copy)]
pub struct SecretGuard<'a> {
    raw: &'a [u8],
    alternate: SecretAlternate<'a>,
}

#[derive(Clone, Copy)]
enum SecretAlternate<'a> {
    None,
    Basic {
        encoded: &'a [u8],
        token_before_colon: Option<&'a [u8]>,
    },
    QueryEncoded,
}

impl<'a> SecretGuard<'a> {
    pub fn raw(raw: &'a [u8]) -> Self {
        Self {
            raw,
            alternate: SecretAlternate::None,
        }
    }

    pub fn raw_str(raw: &'a str) -> Self {
        Self::raw(raw.as_bytes())
    }

    pub fn basic(raw: &'a [u8], encoded: &'a [u8]) -> Self {
        let token_before_colon = if raw.ends_with(b":") && raw.len() > 1 {
            Some(&raw[..raw.len() - 1])
        } else {
            None
        };
        Self {
            raw,
            alternate: SecretAlternate::Basic {
                encoded,
                token_before_colon,
            },
        }
    }

    pub fn query(raw: &'a [u8]) -> Self {
        Self {
            raw,
            alternate: SecretAlternate::QueryEncoded,
        }
    }

    pub fn matches(&self, bytes: &[u8]) -> bool {
        if self.raw.is_empty() {
            return false;
        }
        if contains_subslice(bytes, self.raw) {
            return true;
        }
        match self.alternate {
            SecretAlternate::None => false,
            SecretAlternate::Basic {
                encoded,
                token_before_colon,
            } => {
                (!encoded.is_empty() && contains_subslice(bytes, encoded))
                    || token_before_colon
                        .filter(|t| !t.is_empty())
                        .is_some_and(|t| contains_subslice(bytes, t))
            }
            SecretAlternate::QueryEncoded => {
                if bytes.contains(&b'%') {
                    let decoded = Zeroizing::new(percent_decode(bytes).collect::<Vec<u8>>());
                    if contains_subslice(&decoded, self.raw) {
                        return true;
                    }
                }
                if self.raw.contains(&b' ') && bytes.contains(&b'+') {
                    let mut plus_as_space = Zeroizing::new(bytes.to_vec());
                    for b in plus_as_space.iter_mut() {
                        if *b == b'+' {
                            *b = b' ';
                        }
                    }
                    if contains_subslice(&plus_as_space, self.raw) {
                        return true;
                    }
                    if plus_as_space.contains(&b'%') {
                        let decoded =
                            Zeroizing::new(percent_decode(&plus_as_space).collect::<Vec<u8>>());
                        if contains_subslice(&decoded, self.raw) {
                            return true;
                        }
                    }
                }
                false
            }
        }
    }

    pub fn matches_str(&self, s: &str) -> bool {
        self.matches(s.as_bytes())
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrictJsonError {
    InvalidJson,
    DepthExceeded,
    DuplicateKey,
    SecretEchoRedacted,
    TrailingBytes,
    NonObject,
    IntegerOutOfRange,
}

impl std::fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson => f.write_str("invalid JSON"),
            Self::DepthExceeded => f.write_str("JSON nesting depth exceeds maximum 32"),
            Self::DuplicateKey => f.write_str("duplicate JSON object key"),
            Self::SecretEchoRedacted => f.write_str("upstream response echoed credential secret"),
            Self::TrailingBytes => f.write_str("trailing bytes after JSON value"),
            Self::NonObject => f.write_str("expected JSON object"),
            Self::IntegerOutOfRange => {
                f.write_str("integer literal outside supported 64-bit range")
            }
        }
    }
}

impl std::error::Error for StrictJsonError {}

pub fn body_contains_secret(bytes: &[u8], guard: Option<SecretGuard<'_>>) -> bool {
    guard.is_some_and(|g| g.matches(bytes))
}

fn has_out_of_range_integer(bytes: &[u8]) -> bool {
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(len);
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                i += 1;
                let mut is_float = false;
                while i < len {
                    let b = bytes[i];
                    if b.is_ascii_digit() {
                        i += 1;
                    } else if matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                        is_float = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                if !is_float && let Ok(tok) = std::str::from_utf8(&bytes[start..i]) {
                    let exact = if tok.starts_with('-') {
                        tok == "-0" || tok.parse::<i64>().is_ok()
                    } else {
                        tok.parse::<u64>().is_ok()
                    };
                    if !exact {
                        return true;
                    }
                }
            }
            _ => i += 1,
        }
    }
    false
}

pub fn decode_strict(
    bytes: &[u8],
    guard: Option<SecretGuard<'_>>,
) -> Result<Value, StrictJsonError> {
    decode_strict_with_max_depth(bytes, guard, MAX_JSON_DEPTH)
}

pub fn decode_strict_with_max_depth(
    bytes: &[u8],
    guard: Option<SecretGuard<'_>>,
    max_depth: usize,
) -> Result<Value, StrictJsonError> {
    if body_contains_secret(bytes, guard) {
        return Err(StrictJsonError::SecretEchoRedacted);
    }
    let mut de_json = serde_json::Deserializer::from_slice(bytes);
    let decoded = de::DeserializeSeed::deserialize(
        StrictDecoder {
            guard,
            depth: 0,
            max_depth,
        },
        &mut de_json,
    )
    .map_err(|e| {
        if e.to_string().contains(DEPTH_EXCEEDED_SENTINEL) {
            StrictJsonError::DepthExceeded
        } else {
            StrictJsonError::InvalidJson
        }
    })?;
    if de_json.end().is_err() {
        return Err(StrictJsonError::TrailingBytes);
    }
    if decoded.secret_echo {
        return Err(StrictJsonError::SecretEchoRedacted);
    }
    if decoded.duplicate_key {
        return Err(StrictJsonError::DuplicateKey);
    }
    if has_out_of_range_integer(bytes) {
        return Err(StrictJsonError::IntegerOutOfRange);
    }
    Ok(decoded.value)
}

pub fn strict_i64(value: &Value) -> Option<i64> {
    let n = value.as_number()?;
    if n.is_f64() {
        return None;
    }
    n.as_i64()
}

pub fn decode_strict_object(
    bytes: &[u8],
    guard: Option<SecretGuard<'_>>,
) -> Result<Value, StrictJsonError> {
    let v = decode_strict(bytes, guard)?;
    if v.is_object() {
        Ok(v)
    } else {
        Err(StrictJsonError::NonObject)
    }
}

pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).expect("string JSON encode"));
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("key JSON encode"));
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
    }
}

pub struct Sha256Hasher(Context);

impl Sha256Hasher {
    pub fn new() -> Self {
        Self(Context::new(&SHA256))
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub fn finish_hex(self) -> String {
        let hash = self.0.finish();
        let mut s = String::with_capacity(64);
        for b in hash.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let hash = digest(&SHA256, bytes);
    let mut s = String::with_capacity(64);
    for b in hash.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn sha256_hex_parts(parts: &[&[u8]]) -> String {
    let mut ctx = Context::new(&SHA256);
    for part in parts {
        ctx.update(part);
    }
    let hash = ctx.finish();
    let mut s = String::with_capacity(64);
    for b in hash.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn fingerprint_u64(domain: &str, data: &[u8]) -> u64 {
    let mut ctx = Context::new(&SHA256);
    ctx.update(domain.as_bytes());
    ctx.update(&[0]);
    ctx.update(data);
    let hash = ctx.finish();
    u64::from_le_bytes(hash.as_ref()[..8].try_into().expect("sha256 >= 8 bytes"))
}

pub fn json_pointer<'a>(value: &'a Value, pointer: &str) -> Option<&'a Value> {
    let compiled = crate::selector::CompiledPointer::compile(pointer).ok()?;
    compiled.select_response(value)
}

struct DecodedNode {
    value: Value,
    duplicate_key: bool,
    secret_echo: bool,
}

#[derive(Clone, Copy)]
struct StrictDecoder<'a> {
    guard: Option<SecretGuard<'a>>,
    depth: usize,
    max_depth: usize,
}

impl StrictDecoder<'_> {
    fn echoes(self, s: &str) -> bool {
        self.guard.is_some_and(|g| g.matches_str(s))
    }

    fn nested(self) -> Option<Self> {
        let next = self.depth.checked_add(1)?;
        if next > self.max_depth {
            None
        } else {
            Some(Self {
                guard: self.guard,
                depth: next,
                max_depth: self.max_depth,
            })
        }
    }
}

impl<'de> de::DeserializeSeed<'de> for StrictDecoder<'_> {
    type Value = DecodedNode;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for StrictDecoder<'_> {
    type Value = DecodedNode;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a valid JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(DecodedNode {
            value: Value::Bool(v),
            duplicate_key: false,
            secret_echo: false,
        })
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(DecodedNode {
            value: Value::from(v),
            duplicate_key: false,
            secret_echo: false,
        })
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(DecodedNode {
            value: Value::from(v),
            duplicate_key: false,
            secret_echo: false,
        })
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        let num =
            serde_json::Number::from_f64(v).ok_or_else(|| E::custom("non-finite JSON number"))?;
        Ok(DecodedNode {
            value: Value::Number(num),
            duplicate_key: false,
            secret_echo: false,
        })
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(DecodedNode {
            secret_echo: self.echoes(v),
            value: Value::String(v.to_owned()),
            duplicate_key: false,
        })
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(DecodedNode {
            secret_echo: self.echoes(&v),
            value: Value::String(v),
            duplicate_key: false,
        })
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(DecodedNode {
            value: Value::Null,
            duplicate_key: false,
            secret_echo: false,
        })
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let Some(child) = self.nested() else {
            return Err(de::Error::custom(DEPTH_EXCEEDED_SENTINEL));
        };
        let mut items = Vec::new();
        let mut duplicate_key = false;
        let mut secret_echo = false;
        while let Some(elem) = seq.next_element_seed(child)? {
            duplicate_key |= elem.duplicate_key;
            secret_echo |= elem.secret_echo;
            items.push(elem.value);
        }
        Ok(DecodedNode {
            value: Value::Array(items),
            duplicate_key,
            secret_echo,
        })
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Some(child) = self.nested() else {
            return Err(de::Error::custom(DEPTH_EXCEEDED_SENTINEL));
        };
        let mut out = serde_json::Map::new();
        let mut duplicate_key = false;
        let mut secret_echo = false;
        while let Some(k) = map.next_key::<String>()? {
            let v = map.next_value_seed(child)?;
            secret_echo |= self.echoes(&k) || v.secret_echo;
            duplicate_key |= v.duplicate_key || out.insert(k, v.value).is_some();
        }
        Ok(DecodedNode {
            value: Value::Object(out),
            duplicate_key,
            secret_echo,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_nested_duplicate_keys_and_escaped_secret_echo() {
        assert_eq!(
            decode_strict(br#"{"a":{"x":1,"x":2}}"#, None),
            Err(StrictJsonError::DuplicateKey)
        );
        assert_eq!(
            decode_strict(br#"{"a":1,"\u0061":2}"#, None),
            Err(StrictJsonError::DuplicateKey)
        );
        assert_eq!(
            decode_strict(
                br#"{"msg":"tok\u0065n_12345"}"#,
                Some(SecretGuard::raw_str("token_12345")),
            ),
            Err(StrictJsonError::SecretEchoRedacted)
        );
        assert_eq!(
            decode_strict(br#"{"a":1}{"b":2}"#, None),
            Err(StrictJsonError::TrailingBytes)
        );
    }

    #[test]
    fn enforces_max_json_depth_32_during_decode() {
        let mut ok_arr = String::new();
        for _ in 0..32 {
            ok_arr.push('[');
        }
        ok_arr.push('1');
        for _ in 0..32 {
            ok_arr.push(']');
        }
        assert!(decode_strict(ok_arr.as_bytes(), None).is_ok());

        let bad_arr = format!("[{ok_arr}]");
        assert_eq!(
            decode_strict(bad_arr.as_bytes(), None),
            Err(StrictJsonError::DepthExceeded)
        );

        let mut ok_obj = String::new();
        for _ in 0..32 {
            ok_obj.push_str("{\"a\":");
        }
        ok_obj.push('1');
        for _ in 0..32 {
            ok_obj.push('}');
        }
        assert!(decode_strict(ok_obj.as_bytes(), None).is_ok());

        let bad_obj = format!("{{\"a\":{ok_obj}}}");
        assert_eq!(
            decode_strict(bad_obj.as_bytes(), None),
            Err(StrictJsonError::DepthExceeded)
        );
    }

    #[test]
    fn canonical_json_is_key_order_invariant() {
        let a = decode_strict(br#"{"b":2,"a":{"y":1,"x":0}}"#, None).unwrap();
        let b = decode_strict(br#"{"a":{"x":0,"y":1},"b":2}"#, None).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":{"x":0,"y":1},"b":2}"#);
    }

    #[test]
    fn rejects_out_of_range_integer_literals_and_preserves_64bit_bounds() {
        assert_eq!(
            decode_strict(br#"{"item":18446744073709551617}"#, None),
            Err(StrictJsonError::IntegerOutOfRange)
        );
        assert_eq!(
            decode_strict(br#"{"item":-9223372036854775809}"#, None),
            Err(StrictJsonError::IntegerOutOfRange)
        );
        assert!(
            decode_strict(
                br#"{"max":18446744073709551615,"min":-9223372036854775808}"#,
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn strict_i64_rejects_floats_exponents_negative_zero_overflow_and_non_numbers() {
        for (raw, expected) in [
            (r#"0"#, Some(0i64)),
            (r#"42"#, Some(42)),
            (r#"-7"#, Some(-7)),
            (r#"9223372036854775807"#, Some(i64::MAX)),
            (r#"-9223372036854775808"#, Some(i64::MIN)),
            (r#"-0"#, None),
            (r#"9223372036854775808"#, None),
            (r#"18446744073709551615"#, None),
            (r#"1.0"#, None),
            (r#"1e0"#, None),
            (r#"-0.0"#, None),
            (r#""1""#, None),
            (r#"true"#, None),
            (r#"null"#, None),
            (r#"[]"#, None),
            (r#"{}"#, None),
        ] {
            let v = decode_strict(raw.as_bytes(), None).unwrap();
            assert_eq!(strict_i64(&v), expected, "input={raw}");
        }
    }
}
