//! Self-contained Phase 12 formats: strict parsing, detection, and
//! verification, mirroring `src/hash_cracker/structured.py`.
//!
//! Eighteen formats carry their salt and parameters inside the hash string, so
//! auditing them means parsing the target once and verifying each candidate
//! against it. The contract text lives in
//! `specs/004-hash-format-expansion/contracts/formats.md` §3–§4.
//!
//! The per-format arms live in [`crate::kdf`], [`crate::crypt`],
//! [`crate::windows`], and [`crate::wpa`]; this module owns the shared error
//! type, dispatch, and the per-thread parse cache.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use crate::{crypt, formats, kdf, windows, wpa};

/// The eighteen self-contained formats, in registry order.
pub const STRUCTURED_FORMATS: &[&str] = &[
    "md5crypt",
    "sha256crypt",
    "yescrypt",
    "pbkdf2_sha1",
    "pbkdf2_sha256",
    "pbkdf2_sha512",
    "django_pbkdf2_sha256",
    "django_sha1",
    "drupal7",
    "joomla",
    "aspnet_identity_v3",
    "scrypt",
    "argon2id",
    "netntlmv1",
    "netntlmv2",
    "krb5tgs",
    "krb5asrep",
    "wpa",
];

/// True when `algorithm` is one of the self-contained formats.
pub fn is_structured(algorithm: &str) -> bool {
    STRUCTURED_FORMATS.contains(&algorithm)
}

/// A strict parser's rejection: the format and the contract reason text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    pub algorithm: &'static str,
    pub reason: String,
}

impl FormatError {
    /// The operator-facing message (`The hash value is not a valid … hash: …`).
    pub fn message(&self) -> String {
        let label = formats::format_by_name(self.algorithm)
            .map(|f| f.label)
            .unwrap_or(self.algorithm);
        format!(
            "The hash value is not a valid {label} hash: {}.",
            self.reason
        )
    }
}

/// Parsed parameters for one self-contained target.
#[derive(Debug, Clone)]
pub enum Parsed {
    Kdf(kdf::KdfParams),
    Crypt(crypt::CryptParams),
    Windows(windows::WindowsParams),
    Wpa(wpa::WpaParams),
}

impl Parsed {
    /// Verify one UTF-8 candidate against the parsed target.
    pub fn verify(&self, candidate: &str) -> bool {
        match self {
            Parsed::Kdf(params) => params.verify(candidate),
            Parsed::Crypt(params) => params.verify(candidate),
            Parsed::Windows(params) => params.verify(candidate),
            Parsed::Wpa(params) => params.verify(candidate),
        }
    }
}

fn static_name(algorithm: &str) -> &'static str {
    match formats::format_by_name(algorithm) {
        Some(format) => format.name,
        None => panic!("structured algorithm '{algorithm}' missing from registry"),
    }
}

/// Strictly parse `target` as `algorithm`.
pub fn parse_target(algorithm: &str, target: &str) -> Result<Parsed, FormatError> {
    let name = static_name(algorithm);
    match name {
        "md5crypt" | "sha256crypt" => crypt::parse(name, target).map(Parsed::Crypt),
        "netntlmv1" | "netntlmv2" | "krb5tgs" | "krb5asrep" => {
            windows::parse(name, target).map(Parsed::Windows)
        }
        "wpa" => wpa::parse(target).map(Parsed::Wpa),
        _ => kdf::parse(name, target).map(Parsed::Kdf),
    }
}

/// Cached parse result keyed by `(algorithm, target)`.
type ParseCacheEntry = Result<Arc<Parsed>, FormatError>;

thread_local! {
    /// Parsed targets are cached per thread so a candidate sweep never
    /// re-parses the target (mirrors Python's `lru_cache` on `parse_target`).
    static PARSE_CACHE: RefCell<HashMap<(String, String), ParseCacheEntry>> =
        RefCell::new(HashMap::new());
}

fn cached_target(algorithm: &str, target: &str) -> Result<Arc<Parsed>, FormatError> {
    PARSE_CACHE.with(|cache| {
        let key = (algorithm.to_string(), target.to_string());
        if let Some(cached) = cache.borrow().get(&key) {
            return cached.clone();
        }
        let parsed = parse_target(algorithm, target).map(Arc::new);
        cache.borrow_mut().insert(key, parsed.clone());
        parsed
    })
}

/// Verify `candidate` against a self-contained `target`; `None` when
/// `algorithm` is not one of this module's formats.
pub fn verify_structured(candidate: &str, algorithm: &str, target: &str) -> Option<bool> {
    if !is_structured(algorithm) {
        return None;
    }
    Some(match cached_target(algorithm, target) {
        Ok(parsed) => parsed.verify(candidate),
        Err(_) => false,
    })
}

fn looks_like_joomla(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() > 32 && bytes[32] == b':' && text[..32].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Return the format whose strict parser accepts `text`, or `None`.
///
/// A cheap pre-check routes each string to one parser (contracts/formats.md
/// §3 Step 3); when that parser rejects the string its own error propagates so
/// the operator sees the real reason.
pub fn detect_structured(text: &str) -> Result<Option<&'static str>, FormatError> {
    for (prefix, algorithm) in [
        ("sha256:", "pbkdf2_sha256"),
        ("sha1:", "pbkdf2_sha1"),
        ("sha512:", "pbkdf2_sha512"),
        ("sha1$", "django_sha1"),
    ] {
        if text.starts_with(prefix) {
            parse_target(algorithm, text)?;
            return Ok(Some(algorithm));
        }
    }
    if text.contains("::") {
        match parse_target("netntlmv2", text) {
            Ok(_) => return Ok(Some("netntlmv2")),
            Err(v2_error) => {
                if parse_target("netntlmv1", text).is_ok() {
                    return Ok(Some("netntlmv1"));
                }
                return Err(v2_error);
            }
        }
    }
    if looks_like_joomla(text) {
        parse_target("joomla", text)?;
        return Ok(Some("joomla"));
    }
    if text.starts_with("AQ") {
        parse_target("aspnet_identity_v3", text)?;
        return Ok(Some("aspnet_identity_v3"));
    }
    Ok(None)
}

/// Shared helpers for the per-format modules.
pub(crate) mod util {
    use super::FormatError;

    pub const ITOA64: &[u8; 64] =
        b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    pub fn index64(ch: u8) -> Option<usize> {
        ITOA64.iter().position(|&c| c == ch)
    }

    pub fn is_hex(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit())
    }

    pub fn ascii_digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
    }

    pub fn parse_decimal(text: &str) -> Option<u64> {
        if !ascii_digits(text) {
            return None;
        }
        text.parse::<u64>().ok()
    }

    /// Strict canonical padded standard base64 (mirrors `_b64_standard`).
    pub fn b64_standard(text: &str) -> Option<Vec<u8>> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let raw = engine.decode(text.as_bytes()).ok()?;
        if engine.encode(&raw) != text {
            return None;
        }
        Some(raw)
    }

    /// Strict unpadded standard base64 (mirrors Argon2's `_decode_base64`).
    pub fn b64_unpadded(text: &str) -> Option<Vec<u8>> {
        use base64::Engine;
        if text.is_empty() || text.len() % 4 == 1 {
            return None;
        }
        if !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        {
            return None;
        }
        let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
        let raw = engine.decode(text.as_bytes()).ok()?;
        if engine.encode(&raw) != text {
            return None;
        }
        Some(raw)
    }

    pub fn err(algorithm: &'static str, reason: impl Into<String>) -> FormatError {
        FormatError {
            algorithm,
            reason: reason.into(),
        }
    }
}
