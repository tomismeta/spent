#![forbid(unsafe_code)]

use crate::json_strict::{
    SecretGuard, canonical_json, decode_strict, json_pointer, sha256_hex_parts,
};
use crate::os::{euid, open_dir_nofollow, openat_nofollow_rdonly_nonblock};
use crate::route::{AuthScheme, TargetConfig};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use ureq::http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use zeroize::Zeroizing;

pub const MAX_CREDENTIAL_BYTES: usize = 8 * 1024;
pub const MIN_CREDENTIAL_SECRET_BYTES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialSourceKind {
    PrivateFile,
    SystemdCredential,
}

impl CredentialSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateFile => "private_file",
            Self::SystemdCredential => "systemd_credential",
        }
    }
}

enum CredentialMaterial {
    Header {
        name: HeaderName,
        value: HeaderValue,
        secret_offset: usize,
    },
    Basic {
        raw: Zeroizing<Vec<u8>>,
        value: HeaderValue,
    },
    QueryParam {
        name: String,
        raw: Zeroizing<Vec<u8>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialFileStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

impl CredentialFileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

pub struct LoadedCredential {
    material: CredentialMaterial,
    generation: String,
    source_kind: CredentialSourceKind,
    file_stamp: CredentialFileStamp,
}

impl LoadedCredential {
    pub fn authentication_header(&self) -> Option<(HeaderName, HeaderValue)> {
        match &self.material {
            CredentialMaterial::Header { name, value, .. } => Some((name.clone(), value.clone())),
            CredentialMaterial::Basic { value, .. } => Some((AUTHORIZATION, value.clone())),
            CredentialMaterial::QueryParam { .. } => None,
        }
    }

    pub(crate) fn query_param(&self) -> Option<(&str, &[u8])> {
        match &self.material {
            CredentialMaterial::QueryParam { name, raw } => Some((name.as_str(), raw.as_slice())),
            _ => None,
        }
    }

    pub fn echo_guard(&self) -> SecretGuard<'_> {
        match &self.material {
            CredentialMaterial::Header {
                value,
                secret_offset,
                ..
            } => SecretGuard::raw(&value.as_bytes()[*secret_offset..]),
            CredentialMaterial::Basic { raw, value } => {
                SecretGuard::basic(raw.as_slice(), &value.as_bytes()[6..])
            }
            CredentialMaterial::QueryParam { raw, .. } => SecretGuard::query(raw.as_slice()),
        }
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn source_kind(&self) -> CredentialSourceKind {
        self.source_kind
    }

    pub fn file_stamp(&self) -> CredentialFileStamp {
        self.file_stamp
    }
}

impl std::fmt::Debug for LoadedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("LoadedCredential");
        match &self.material {
            CredentialMaterial::Header { name, .. } => {
                s.field("scheme", &"header")
                    .field("header_name", &name.as_str());
            }
            CredentialMaterial::Basic { .. } => {
                s.field("scheme", &"basic");
            }
            CredentialMaterial::QueryParam { name, .. } => {
                s.field("scheme", &"query_param")
                    .field("query_param_name", &name.as_str());
            }
        }
        s.field("source", &self.source_kind.as_str()).finish()
    }
}

pub fn validate_credential_basename(label: &str, name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.bytes().any(|b| b == 0)
    {
        return Err(format!("invalid {label} name: {name:?}"));
    }
    Ok(())
}

fn read_and_build_credential(
    file: &mut File,
    cfg: &TargetConfig,
    source_kind: CredentialSourceKind,
    file_stamp: CredentialFileStamp,
    label: &str,
) -> Result<LoadedCredential, String> {
    let mut raw = Zeroizing::new(Vec::new());
    file.by_ref()
        .take((MAX_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if raw.len() > MAX_CREDENTIAL_BYTES {
        return Err(format!("{label} exceeds {MAX_CREDENTIAL_BYTES} bytes"));
    }

    let mut secret_len = raw.len();
    if secret_len > 0 && raw[secret_len - 1] == b'\n' {
        secret_len -= 1;
        if secret_len > 0 && raw[secret_len - 1] == b'\r' {
            secret_len -= 1;
        }
    }
    let secret_bytes = &raw[..secret_len];
    if secret_bytes.is_empty() {
        return Err(format!("{label} is empty"));
    }
    if secret_bytes.len() < MIN_CREDENTIAL_SECRET_BYTES {
        return Err(format!(
            "{label} must be at least {MIN_CREDENTIAL_SECRET_BYTES} bytes"
        ));
    }
    if secret_bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "{label} contains forbidden control or newline characters"
        ));
    }
    let secret_utf8 =
        std::str::from_utf8(secret_bytes).map_err(|_| format!("{label} is not valid UTF-8"))?;

    match cfg.target.auth.scheme {
        AuthScheme::Header => {
            let header_raw = cfg
                .target
                .auth
                .effective_header()
                .unwrap_or("Authorization");
            let header_name = HeaderName::from_bytes(header_raw.as_bytes())
                .map_err(|_| "invalid configured auth header name".to_owned())?;
            let prefix_bytes = cfg.target.auth.effective_prefix().as_bytes();
            let header_lower = header_raw.to_ascii_lowercase();
            let generation = sha256_hex_parts(&[
                b"spent-cred-v1:",
                header_lower.as_bytes(),
                b":",
                prefix_bytes,
                b":",
                secret_utf8.as_bytes(),
            ]);

            let mut combined =
                Zeroizing::new(Vec::with_capacity(prefix_bytes.len() + secret_bytes.len()));
            combined.extend_from_slice(prefix_bytes);
            combined.extend_from_slice(secret_bytes);
            let secret_offset = prefix_bytes.len();
            drop(raw);

            let shared = Bytes::from_owner(combined);
            let mut value = HeaderValue::from_maybe_shared(shared)
                .map_err(|_| format!("{label} produces invalid HTTP header value"))?;
            value.set_sensitive(true);

            Ok(LoadedCredential {
                material: CredentialMaterial::Header {
                    name: header_name,
                    value,
                    secret_offset,
                },
                generation,
                source_kind,
                file_stamp,
            })
        }
        AuthScheme::Basic => {
            let Some(colon_idx) = secret_utf8.find(':') else {
                return Err(format!(
                    "{label} for basic auth must be formatted as username:password"
                ));
            };
            if colon_idx == 0 {
                return Err(format!(
                    "{label} for basic auth requires a non-empty username before ':'"
                ));
            }
            let generation = sha256_hex_parts(&[b"spent-cred-basic-v1:", secret_utf8.as_bytes()]);
            let encoded_len = base64::encoded_len(secret_bytes.len(), true)
                .ok_or_else(|| format!("{label} encoding length overflow"))?;
            let mut combined = Zeroizing::new(vec![0u8; 6 + encoded_len]);
            combined[..6].copy_from_slice(b"Basic ");
            let written = BASE64_STANDARD
                .encode_slice(secret_bytes, &mut combined[6..])
                .map_err(|_| format!("{label} Basic encoding failed"))?;
            combined.truncate(6 + written);
            let raw_owned = Zeroizing::new(secret_bytes.to_vec());
            drop(raw);

            let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(combined))
                .map_err(|_| format!("{label} produces invalid Basic authorization value"))?;
            value.set_sensitive(true);

            Ok(LoadedCredential {
                material: CredentialMaterial::Basic {
                    raw: raw_owned,
                    value,
                },
                generation,
                source_kind,
                file_stamp,
            })
        }
        AuthScheme::QueryParam => {
            let param_name = cfg
                .target
                .auth
                .query_param_name
                .as_deref()
                .ok_or_else(|| "missing target.auth.query_param_name".to_owned())?;
            let generation = sha256_hex_parts(&[
                b"spent-cred-query-v1:",
                param_name.as_bytes(),
                b":",
                secret_utf8.as_bytes(),
            ]);
            let raw_owned = Zeroizing::new(secret_bytes.to_vec());
            drop(raw);

            Ok(LoadedCredential {
                material: CredentialMaterial::QueryParam {
                    name: param_name.to_owned(),
                    raw: raw_owned,
                },
                generation,
                source_kind,
                file_stamp,
            })
        }
    }
}

pub fn load_credential(
    root_dir: &File,
    cfg: &TargetConfig,
) -> Result<Option<Arc<LoadedCredential>>, String> {
    if let Some(filename) = cfg.target.auth.credential_file.as_deref() {
        validate_credential_basename("credential_file", filename)?;
        let mut file = openat_nofollow_rdonly_nonblock(root_dir, OsStr::new(filename))
            .map_err(|e| format!("cannot open credential_file '{filename}': {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat credential_file '{filename}': {e}"))?;
        if !meta.is_file() {
            return Err(format!(
                "credential_file '{filename}' must be a regular file"
            ));
        }
        let perm = meta.mode() & 0o7777;
        if meta.uid() != euid() || (perm != 0o400 && perm != 0o600) || meta.nlink() != 1 {
            return Err(format!(
                "credential_file '{filename}' must be owned by controller UID, exact mode 0400 or 0600, nlink=1"
            ));
        }
        let stamp = CredentialFileStamp::from_metadata(&meta);
        let loaded = read_and_build_credential(
            &mut file,
            cfg,
            CredentialSourceKind::PrivateFile,
            stamp,
            "credential_file",
        )?;
        return Ok(Some(Arc::new(loaded)));
    }

    if let Some(cred_name) = cfg.target.auth.systemd_credential.as_deref() {
        validate_credential_basename("systemd_credential", cred_name)?;
        let dir_os = std::env::var_os("CREDENTIALS_DIRECTORY")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "systemd_credential configured but CREDENTIALS_DIRECTORY is not set".to_owned()
            })?;
        let cred_dir_path = Path::new(&dir_os);
        if !cred_dir_path.is_absolute() {
            return Err("CREDENTIALS_DIRECTORY must be an absolute path".into());
        }
        let cred_dir = open_dir_nofollow(cred_dir_path)
            .map_err(|e| format!("cannot open CREDENTIALS_DIRECTORY: {e}"))?;
        let dir_meta = cred_dir
            .metadata()
            .map_err(|e| format!("cannot stat CREDENTIALS_DIRECTORY: {e}"))?;
        if !dir_meta.is_dir() || (dir_meta.mode() & 0o007) != 0 {
            return Err("CREDENTIALS_DIRECTORY must be a non-world-accessible directory".into());
        }
        let mut file = openat_nofollow_rdonly_nonblock(&cred_dir, OsStr::new(cred_name))
            .map_err(|e| format!("cannot open systemd_credential '{cred_name}': {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat systemd_credential '{cred_name}': {e}"))?;
        let perm = meta.mode() & 0o7777;
        let owner_ok = meta.uid() == euid() || meta.uid() == 0;
        if !meta.is_file() || !owner_ok || (perm & 0o7007) != 0 || meta.nlink() != 1 {
            return Err(format!(
                "systemd_credential '{cred_name}' failed regular-file, ownership, or permission checks"
            ));
        }
        let stamp = CredentialFileStamp::from_metadata(&meta);
        let loaded = read_and_build_credential(
            &mut file,
            cfg,
            CredentialSourceKind::SystemdCredential,
            stamp,
            "systemd_credential",
        )?;
        return Ok(Some(Arc::new(loaded)));
    }

    Ok(None)
}

pub fn credential_generation(cred: &Option<Arc<LoadedCredential>>) -> String {
    match cred {
        Some(c) => c.generation().to_owned(),
        None => "none".into(),
    }
}

pub fn extract_principal(
    body: &[u8],
    identity_pointer: &str,
    guard: Option<SecretGuard<'_>>,
) -> Result<String, String> {
    let val =
        decode_strict(body, guard).map_err(|e| format!("invalid identity endpoint JSON: {e}"))?;
    let cur = json_pointer(&val, identity_pointer)
        .ok_or_else(|| format!("identity_pointer '{identity_pointer}' missing in response"))?;
    if cur.is_null() {
        return Err("identity_pointer resolved to null".into());
    }
    Ok(canonical_json(cur))
}

pub fn compute_authority_binding(origin: &str, principal_id: &str, scope: &str) -> String {
    sha256_hex_parts(&[
        b"spent-authority-binding-v1:",
        origin.as_bytes(),
        b":",
        principal_id.as_bytes(),
        b":",
        scope.as_bytes(),
    ])
}

pub fn binding_scope_for_target(cfg: &TargetConfig) -> &str {
    cfg.target.identity_path.as_deref().unwrap_or("unprobed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::{open_dir_nofollow, random_uuid_v4};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn extracts_nested_principal_and_rejects_secret_echo() {
        let body = br#"{"user":{"id":4242,"login":"octocat"}}"#;
        let guard = Some(SecretGuard::raw_str("supersecret"));
        let p = extract_principal(body, "/user/id", guard).unwrap();
        assert_eq!(p, "4242");

        let echoed = br#"{"id":4242,"leak":"supersecret"}"#;
        assert!(extract_principal(echoed, "/id", guard).is_err());
    }

    #[test]
    fn credential_file_enforces_exact_mode_single_newline_min_len_and_redacted_debug() {
        let id = random_uuid_v4().unwrap();
        let dir = std::env::temp_dir().join(format!("spent-bind-{}", &id[..8]));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = TargetConfig::parse_str(
            "schema = 1\n\
             [target]\n\
             origin = \"https://api.example.com\"\n\
             [target.auth]\n\
             credential_file = \"credential\"\n\
             [routes.r]\n\
             kind = \"read\"\n\
             safe_read = true\n\
             method = \"GET\"\n\
             path = \"/r\"\n\
             success_statuses = [200]\n\
             response = \"json\"\n",
        )
        .unwrap();
        let root_fd = open_dir_nofollow(&dir).unwrap();
        let cred_path = dir.join("credential");

        std::fs::write(&cred_path, "SENTINEL_CRED_99\r\n").unwrap();
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let loaded = load_credential(&root_fd, &cfg).unwrap().unwrap();
        assert!(loaded.echo_guard().matches_str("SENTINEL_CRED_99"));
        let (hdr_name, hdr_val) = loaded.authentication_header().unwrap();
        assert_eq!(hdr_name.as_str(), "authorization");
        assert!(hdr_val.is_sensitive());
        assert_eq!(hdr_val.as_bytes(), b"Bearer SENTINEL_CRED_99");
        let dbg = format!("{loaded:?}");
        assert!(!dbg.contains("SENTINEL_CRED_99"));
        assert!(!dbg.contains(loaded.generation()));

        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&cred_path, "abc").unwrap();
        assert!(load_credential(&root_fd, &cfg).is_err());

        std::fs::write(&cred_path, "line1\nline2\n").unwrap();
        assert!(load_credential(&root_fd, &cfg).is_err());

        std::fs::write(&cred_path, "SENTINEL_CRED_99\n").unwrap();
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(load_credential(&root_fd, &cfg).is_err());

        let basic_cfg = TargetConfig::parse_str(
            "schema = 1\n\
             [target]\n\
             origin = \"https://api.stripe.com\"\n\
             [target.auth]\n\
             scheme = \"basic\"\n\
             credential_file = \"credential\"\n\
             [routes.r]\n\
             kind = \"read\"\n\
             safe_read = true\n\
             method = \"GET\"\n\
             path = \"/r\"\n\
             success_statuses = [200]\n\
             response = \"json\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        std::fs::write(&cred_path, "user:p:a:s:s\r\n").unwrap();
        let b1 = load_credential(&root_fd, &basic_cfg).unwrap().unwrap();
        let (bn, bv) = b1.authentication_header().unwrap();
        assert_eq!(bn.as_str(), "authorization");
        assert!(bv.is_sensitive());
        assert_eq!(bv.as_bytes(), b"Basic dXNlcjpwOmE6czpz");
        assert!(b1.echo_guard().matches_str("user:p:a:s:s"));
        assert!(b1.echo_guard().matches_str("dXNlcjpwOmE6czpz"));
        assert!(!format!("{b1:?}").contains("user:p:a:s:s"));
        assert!(!format!("{b1:?}").contains("dXNlcjpwOmE6czpz"));

        std::fs::write(&cred_path, "sk_test_1234:\n").unwrap();
        let b2 = load_credential(&root_fd, &basic_cfg).unwrap().unwrap();
        let (_, bv2) = b2.authentication_header().unwrap();
        assert_eq!(bv2.as_bytes(), b"Basic c2tfdGVzdF8xMjM0Og==");
        assert!(b2.echo_guard().matches_str("sk_test_1234"));
        assert!(b2.echo_guard().matches_str("c2tfdGVzdF8xMjM0Og=="));

        for bad_basic in ["nocolon_token", ":emptyuser", "user:bad\x07pass"] {
            std::fs::write(&cred_path, bad_basic).unwrap();
            assert!(
                load_credential(&root_fd, &basic_cfg).is_err(),
                "expected bad basic rejected: {bad_basic:?}"
            );
        }

        let query_cfg = TargetConfig::parse_str(
            "schema = 1\n\
             [target]\n\
             origin = \"https://api.example.com\"\n\
             [target.auth]\n\
             scheme = \"query_param\"\n\
             credential_file = \"credential\"\n\
             query_param_name = \"api_key\"\n\
             allow_query_secret = true\n\
             [routes.r]\n\
             kind = \"read\"\n\
             safe_read = true\n\
             method = \"GET\"\n\
             path = \"/r\"\n\
             success_statuses = [200]\n\
             response = \"json\"\n",
        )
        .unwrap();
        std::fs::write(&cred_path, "qk a+b/c\n").unwrap();
        let q1 = load_credential(&root_fd, &query_cfg).unwrap().unwrap();
        assert!(q1.authentication_header().is_none());
        assert_eq!(q1.query_param(), Some(("api_key", b"qk a+b/c".as_slice())));
        assert!(q1.echo_guard().matches_str("qk%20a%2Bb%2Fc"));
        assert!(q1.echo_guard().matches_str("qk%20a%2bb%2fc"));
        assert!(!format!("{q1:?}").contains("qk a+b/c"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
