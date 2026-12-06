//! Key-derivation and password-hash formats: PBKDF2 ×3, Django ×2, Drupal 7,
//! Joomla, ASP.NET Identity V3, scrypt, Argon2id, and yescrypt.
//!
//! Parsing messages are pinned by
//! `specs/004-hash-format-expansion/contracts/formats.md` §4.

use digest::Digest;
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::structured::util::{self, err};
use crate::structured::FormatError;

const MAX_ITERATIONS: u64 = 10_000_000;
const MAX_KDF_MEMORY_BYTES: u128 = 1_073_741_824;
const MAX_ARGON2_MEMORY_KIB: u64 = 1_048_576;
const MAX_ARGON2_PARALLELISM: u64 = 32;

/// The PBKDF2 pseudo-random function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prf {
    Sha1,
    Sha256,
    Sha512,
}

impl Prf {
    fn name(self) -> &'static str {
        match self {
            Prf::Sha1 => "sha1",
            Prf::Sha256 => "sha256",
            Prf::Sha512 => "sha512",
        }
    }

    fn derive(self, password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
        match self {
            Prf::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, rounds, out),
            Prf::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, rounds, out),
            Prf::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, rounds, out),
        }
    }
}

/// Decoded Argon2id parameters.
#[derive(Debug, Clone)]
pub struct Argon2Params {
    pub memory_kib: u64,
    pub iterations: u64,
    pub parallelism: u64,
    pub version: u64,
    pub salt: Vec<u8>,
    pub tag: Vec<u8>,
    pub key: Vec<u8>,
    pub data: Vec<u8>,
}

/// Decoded yescrypt parameters.
#[derive(Debug, Clone)]
pub struct YescryptParams {
    pub n: u64,
    pub r: u32,
    pub p: u32,
    pub t: u32,
    pub flags: u32,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
}

/// Decoded parameters for one KDF format.
#[derive(Debug, Clone)]
pub enum KdfParams {
    Pbkdf2 {
        prf: Prf,
        iterations: u32,
        salt: Vec<u8>,
        digest: Vec<u8>,
    },
    DjangoPbkdf2 {
        iterations: u32,
        salt: Vec<u8>,
        digest: Vec<u8>,
    },
    DjangoSha1 {
        salt: Vec<u8>,
        digest: Vec<u8>,
    },
    Drupal7 {
        rounds: u32,
        salt: Vec<u8>,
        stored: String,
    },
    Joomla {
        digest: [u8; 16],
        salt: String,
    },
    AspNet {
        prf: Prf,
        iterations: u32,
        salt: Vec<u8>,
        subkey: Vec<u8>,
    },
    Scrypt {
        n: u64,
        r: u32,
        p: u32,
        salt: Vec<u8>,
        digest: Vec<u8>,
    },
    Argon2id(Argon2Params),
    Yescrypt(YescryptParams),
}

impl KdfParams {
    /// Verify one UTF-8 candidate.
    pub fn verify(&self, candidate: &str) -> bool {
        let password = candidate.as_bytes();
        match self {
            KdfParams::Pbkdf2 {
                prf,
                iterations,
                salt,
                digest,
            } => {
                let mut out = vec![0u8; digest.len()];
                prf.derive(password, salt, *iterations, &mut out);
                out == *digest
            }
            KdfParams::DjangoPbkdf2 {
                iterations,
                salt,
                digest,
            } => {
                let mut out = vec![0u8; digest.len()];
                Prf::Sha256.derive(password, salt, *iterations, &mut out);
                out == *digest
            }
            KdfParams::DjangoSha1 { salt, digest } => {
                let mut h = Sha1::new();
                h.update(salt);
                h.update(password);
                h.finalize().as_slice() == digest.as_slice()
            }
            KdfParams::Drupal7 {
                rounds,
                salt,
                stored,
            } => {
                let mut h = Sha512::new();
                h.update(salt);
                h.update(password);
                let mut digest = h.finalize().to_vec();
                for _ in 0..*rounds {
                    let mut h = Sha512::new();
                    h.update(&digest);
                    h.update(password);
                    digest = h.finalize().to_vec();
                }
                itoa64_encode(&digest)[..43] == *stored
            }
            KdfParams::Joomla { digest, salt } => {
                let mut h = Md5::new();
                h.update(password);
                h.update(salt.as_bytes());
                h.finalize().as_slice() == digest
            }
            KdfParams::AspNet {
                prf,
                iterations,
                salt,
                subkey,
            } => {
                let mut out = vec![0u8; subkey.len()];
                prf.derive(password, salt, *iterations, &mut out);
                out == *subkey
            }
            KdfParams::Scrypt {
                n,
                r,
                p,
                salt,
                digest,
            } => scrypt_verify(password, *n, *r, *p, salt, digest),
            KdfParams::Argon2id(params) => argon2id_verify(password, params),
            KdfParams::Yescrypt(params) => yescrypt_verify(password, params),
        }
    }
}

/// Parse `target` as one of this module's formats.
pub fn parse(algorithm: &'static str, target: &str) -> Result<KdfParams, FormatError> {
    match algorithm {
        "pbkdf2_sha1" => parse_pbkdf2(algorithm, target, Prf::Sha1),
        "pbkdf2_sha256" => parse_pbkdf2(algorithm, target, Prf::Sha256),
        "pbkdf2_sha512" => parse_pbkdf2(algorithm, target, Prf::Sha512),
        "django_pbkdf2_sha256" => parse_django_pbkdf2(algorithm, target),
        "django_sha1" => parse_django_sha1(algorithm, target),
        "drupal7" => parse_drupal7(algorithm, target),
        "joomla" => parse_joomla(algorithm, target),
        "aspnet_identity_v3" => parse_aspnet(algorithm, target),
        "scrypt" => parse_scrypt(algorithm, target),
        "argon2id" => parse_argon2id(algorithm, target),
        "yescrypt" => parse_yescrypt(algorithm, target),
        _ => Err(err(algorithm, "invalid parameter string")),
    }
}

// --- PBKDF2-HMAC-SHA1/256/512 ---------------------------------------------

fn parse_pbkdf2(algorithm: &'static str, text: &str, prf: Prf) -> Result<KdfParams, FormatError> {
    let shape = format!(
        "expected the shape {}:<iterations>:<base64 salt>:<base64 digest>",
        prf.name()
    );
    let fields: Vec<&str> = text.split(':').collect();
    if fields.len() != 4 || fields[0] != prf.name() {
        return Err(err(algorithm, shape));
    }
    if !util::ascii_digits(fields[1]) {
        return Err(err(algorithm, shape));
    }
    let iterations = util::parse_decimal(fields[1]).unwrap_or(0);
    if !(1..=MAX_ITERATIONS).contains(&iterations) {
        return Err(err(
            algorithm,
            "the iteration count must be between 1 and 10000000",
        ));
    }
    let (salt, digest) = match (util::b64_standard(fields[2]), util::b64_standard(fields[3])) {
        (Some(salt), Some(digest)) => (salt, digest),
        _ => return Err(err(algorithm, "the salt or digest is not valid base64")),
    };
    if !(1..=64).contains(&salt.len()) {
        return Err(err(algorithm, "the salt must be 1-64 bytes"));
    }
    if !(1..=64).contains(&digest.len()) {
        return Err(err(algorithm, "the digest must be 1-64 bytes"));
    }
    Ok(KdfParams::Pbkdf2 {
        prf,
        iterations: iterations as u32,
        salt,
        digest,
    })
}

// --- Django (PBKDF2-SHA256; SHA-1) ----------------------------------------

fn parse_django_pbkdf2(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    let shape = "expected the shape pbkdf2_sha256$<iterations>$<salt>$<base64 digest>";
    let fields: Vec<&str> = text.split('$').collect();
    if fields.len() != 4 || fields[0] != "pbkdf2_sha256" {
        return Err(err(algorithm, shape));
    }
    if !util::ascii_digits(fields[1]) {
        return Err(err(algorithm, shape));
    }
    let iterations = util::parse_decimal(fields[1]).unwrap_or(0);
    if !(1..=MAX_ITERATIONS).contains(&iterations) {
        return Err(err(
            algorithm,
            "the iteration count must be between 1 and 10000000",
        ));
    }
    if !(1..=64).contains(&fields[2].chars().count()) || fields[2].contains(':') {
        return Err(err(algorithm, "the salt must be 1-64 characters"));
    }
    let digest = util::b64_standard(fields[3])
        .ok_or_else(|| err(algorithm, "the digest is not valid base64"))?;
    if digest.len() != 32 {
        return Err(err(algorithm, "the digest must be 32 bytes"));
    }
    Ok(KdfParams::DjangoPbkdf2 {
        iterations: iterations as u32,
        salt: fields[2].as_bytes().to_vec(),
        digest,
    })
}

fn parse_django_sha1(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    let fields: Vec<&str> = text.split('$').collect();
    if fields.len() != 3 || fields[0] != "sha1" {
        return Err(err(
            algorithm,
            "expected the shape sha1$<salt>$<40 hexadecimal characters>",
        ));
    }
    if !(1..=64).contains(&fields[1].chars().count()) || fields[1].contains(':') {
        return Err(err(algorithm, "the salt must be 1-64 characters"));
    }
    if fields[2].len() != 40 || !util::is_hex(fields[2]) {
        return Err(err(
            algorithm,
            "the digest must be 40 hexadecimal characters",
        ));
    }
    let digest = hex::decode(fields[2])
        .map_err(|_| err(algorithm, "the digest must be 40 hexadecimal characters"))?;
    Ok(KdfParams::DjangoSha1 {
        salt: fields[1].as_bytes().to_vec(),
        digest,
    })
}

// --- Drupal 7 -------------------------------------------------------------

fn parse_drupal7(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    let shape = "expected the shape $S$<rounds><8-character salt><43-character hash>";
    let bytes = text.as_bytes();
    if bytes.len() != 55
        || !text.starts_with("$S$")
        || !text[3..].bytes().all(|b| util::index64(b).is_some())
    {
        return Err(err(algorithm, shape));
    }
    let log2_rounds = util::index64(bytes[3]).unwrap();
    if log2_rounds > 30 {
        return Err(err(
            algorithm,
            "the iteration character must encode at most 2**30 rounds",
        ));
    }
    Ok(KdfParams::Drupal7 {
        rounds: 1u32 << log2_rounds,
        salt: text.as_bytes()[4..12].to_vec(),
        stored: text[12..].to_string(),
    })
}

fn itoa64_encode(data: &[u8]) -> String {
    let mut out = Vec::with_capacity(data.len() * 4 / 3 + 4);
    let mut i = 0;
    while i < data.len() {
        let mut value = data[i] as u32;
        i += 1;
        out.push(util::ITOA64[(value & 0x3F) as usize]);
        if i < data.len() {
            value |= (data[i] as u32) << 8;
            out.push(util::ITOA64[((value >> 6) & 0x3F) as usize]);
            i += 1;
            if i < data.len() {
                value |= (data[i] as u32) << 16;
                out.push(util::ITOA64[((value >> 12) & 0x3F) as usize]);
                out.push(util::ITOA64[((value >> 18) & 0x3F) as usize]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).expect("itoa64 is ASCII")
}

// --- Joomla ---------------------------------------------------------------

fn parse_joomla(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    let Some((digest_text, salt)) = text.split_once(':') else {
        return Err(err(
            algorithm,
            "expected the shape <32 hexadecimal characters>:<salt>",
        ));
    };
    if digest_text.len() != 32 || !util::is_hex(digest_text) {
        return Err(err(
            algorithm,
            "expected the shape <32 hexadecimal characters>:<salt>",
        ));
    }
    if !(1..=64).contains(&salt.chars().count()) || salt.contains(':') {
        return Err(err(algorithm, "the salt must be 1-64 characters"));
    }
    let bytes = hex::decode(digest_text).map_err(|_| {
        err(
            algorithm,
            "expected the shape <32 hexadecimal characters>:<salt>",
        )
    })?;
    let mut digest = [0u8; 16];
    digest.copy_from_slice(&bytes);
    Ok(KdfParams::Joomla {
        digest,
        salt: salt.to_string(),
    })
}

// --- ASP.NET Identity V3 --------------------------------------------------

fn parse_aspnet(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    if !text.starts_with("AQ") {
        return Err(err(
            algorithm,
            "expected a base64 string starting with AQ (the 0x01 format marker)",
        ));
    }
    let blob = util::b64_standard(text)
        .ok_or_else(|| err(algorithm, "the payload is not valid base64"))?;
    if blob.len() < 13 || blob[0] != 0x01 {
        return Err(err(algorithm, "the format marker must be 0x01"));
    }
    let prf_id = u32::from_be_bytes([blob[1], blob[2], blob[3], blob[4]]);
    let iterations = u32::from_be_bytes([blob[5], blob[6], blob[7], blob[8]]);
    let salt_length = u32::from_be_bytes([blob[9], blob[10], blob[11], blob[12]]) as usize;
    let prf = match prf_id {
        0 => Prf::Sha1,
        1 => Prf::Sha256,
        2 => Prf::Sha512,
        _ => {
            return Err(err(
                algorithm,
                "the pseudo-random function must be 0 (HMAC-SHA1), 1 (HMAC-SHA256), \
                 or 2 (HMAC-SHA512)",
            ))
        }
    };
    if !(1..=MAX_ITERATIONS).contains(&(iterations as u64)) {
        return Err(err(
            algorithm,
            "the iteration count must be between 1 and 10000000",
        ));
    }
    if salt_length < 16 {
        return Err(err(algorithm, "the salt must be at least 16 bytes"));
    }
    if blob.len() < 13 + salt_length {
        return Err(err(
            algorithm,
            "the declared salt length does not fit the payload",
        ));
    }
    if blob.len() - 13 - salt_length < 16 {
        return Err(err(algorithm, "the subkey must be at least 16 bytes"));
    }
    Ok(KdfParams::AspNet {
        prf,
        iterations,
        salt: blob[13..13 + salt_length].to_vec(),
        subkey: blob[13 + salt_length..].to_vec(),
    })
}

// --- scrypt ---------------------------------------------------------------

fn parse_scrypt(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    let shape = "expected the shape SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>";
    let fields: Vec<&str> = text.split(':').collect();
    if fields.len() != 6 || fields[0] != "SCRYPT" {
        return Err(err(algorithm, shape));
    }
    if !fields[1..4].iter().all(|f| util::ascii_digits(f)) {
        return Err(err(algorithm, shape));
    }
    let n = util::parse_decimal(fields[1]).unwrap_or(0);
    let r = util::parse_decimal(fields[2]).unwrap_or(0);
    let p = util::parse_decimal(fields[3]).unwrap_or(0);
    if n < 2 || !n.is_power_of_two() {
        return Err(err(algorithm, "N must be a power of two of at least 2"));
    }
    if r < 1 || p < 1 {
        return Err(err(algorithm, "r and p must be at least 1"));
    }
    let (salt, digest) = match (util::b64_standard(fields[4]), util::b64_standard(fields[5])) {
        (Some(salt), Some(digest)) => (salt, digest),
        _ => return Err(err(algorithm, "the salt or digest is not valid base64")),
    };
    if !(1..=64).contains(&salt.len()) {
        return Err(err(algorithm, "the salt must be 1-64 bytes"));
    }
    if !(1..=64).contains(&digest.len()) {
        return Err(err(algorithm, "the digest must be 1-64 bytes"));
    }
    let memory =
        128u128 * n as u128 * r as u128 + 128u128 * r as u128 * p as u128 + 256u128 * r as u128;
    if memory > MAX_KDF_MEMORY_BYTES {
        return Err(err(
            algorithm,
            format!(
                "the parameters need {memory} bytes of memory, above the \
                 {MAX_KDF_MEMORY_BYTES}-byte limit"
            ),
        ));
    }
    if r > u32::MAX as u64 || p > u32::MAX as u64 {
        return Err(err(algorithm, "r and p must be at least 1"));
    }
    Ok(KdfParams::Scrypt {
        n,
        r: r as u32,
        p: p as u32,
        salt,
        digest,
    })
}

fn scrypt_verify(password: &[u8], n: u64, r: u32, p: u32, salt: &[u8], digest: &[u8]) -> bool {
    let log_n = n.trailing_zeros();
    if log_n > 63 {
        return false;
    }
    let Ok(params) = scrypt::Params::new(log_n as u8, r, p) else {
        return false;
    };
    let mut out = vec![0u8; digest.len()];
    scrypt::scrypt(password, salt, &params, &mut out).is_ok() && out == digest
}

// --- Argon2id -------------------------------------------------------------

fn parse_decimal_strict(text: &str) -> Option<u64> {
    if text.is_empty()
        || text.len() > 10
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

fn parse_argon2id(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    const SHAPE: &str = "expected the shape $argon2id$v=<version>$m=<m>,t=<t>,p=<p>$<salt>$<tag>";
    const VARIANT: &str = "only the Argon2id variant is supported";
    const BASE64: &str = "a base64 field is not valid";

    let parts: Vec<&str> = text.split('$').collect();
    if parts.len() == 6 && parts[0].is_empty() && parts[1] != "argon2id" {
        return Err(err(algorithm, VARIANT));
    }
    if parts.len() != 6 || !parts[0].is_empty() || parts[1] != "argon2id" {
        return Err(err(algorithm, SHAPE));
    }
    let version_field = parts[2];
    let cost_field = parts[3];
    let Some(version_digits) = version_field.strip_prefix("v=") else {
        return Err(err(algorithm, SHAPE));
    };
    let version = parse_decimal_strict(version_digits).ok_or_else(|| err(algorithm, SHAPE))?;

    let items: Vec<&str> = cost_field.split(',').collect();
    let mut names: Vec<&str> = Vec::with_capacity(items.len());
    let mut values: Vec<&str> = Vec::with_capacity(items.len());
    for item in &items {
        let Some((name, value)) = item.split_once('=') else {
            return Err(err(algorithm, SHAPE));
        };
        names.push(name);
        values.push(value);
    }
    let tail = names.get(3..).unwrap_or(&[]);
    let tail_ok = tail.is_empty()
        || tail == ["key"].as_slice()
        || tail == ["data"].as_slice()
        || tail == ["key", "data"].as_slice();
    if names.get(..3) != Some(["m", "t", "p"].as_slice()) || !tail_ok {
        return Err(err(algorithm, SHAPE));
    }
    let memory_kib = parse_decimal_strict(values[0]).ok_or_else(|| err(algorithm, SHAPE))?;
    let iterations = parse_decimal_strict(values[1]).ok_or_else(|| err(algorithm, SHAPE))?;
    let parallelism = parse_decimal_strict(values[2]).ok_or_else(|| err(algorithm, SHAPE))?;
    if iterations > u32::MAX as u64 {
        return Err(err(algorithm, SHAPE));
    }
    let mut key = Vec::new();
    let mut data = Vec::new();
    for (name, value) in names.iter().zip(values.iter()).skip(3) {
        match *name {
            "key" => key = util::b64_unpadded(value).ok_or_else(|| err(algorithm, BASE64))?,
            "data" => data = util::b64_unpadded(value).ok_or_else(|| err(algorithm, BASE64))?,
            _ => return Err(err(algorithm, SHAPE)),
        }
    }
    let salt = util::b64_unpadded(parts[4]).ok_or_else(|| err(algorithm, BASE64))?;
    let tag = util::b64_unpadded(parts[5]).ok_or_else(|| err(algorithm, BASE64))?;

    if version != 16 && version != 19 {
        return Err(err(algorithm, "the version must be 16 or 19"));
    }
    if iterations < 1 {
        return Err(err(algorithm, "the iteration count must be at least 1"));
    }
    if !(1..=MAX_ARGON2_PARALLELISM).contains(&parallelism) {
        return Err(err(
            algorithm,
            format!("the parallelism must be between 1 and {MAX_ARGON2_PARALLELISM}"),
        ));
    }
    if !(4..=64).contains(&(tag.len() as u64)) {
        return Err(err(algorithm, "the tag must be 4-64 bytes"));
    }
    if memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Err(err(
            algorithm,
            format!("the memory {memory_kib} KiB is above the {MAX_ARGON2_MEMORY_KIB} KiB limit"),
        ));
    }
    let memory_blocks = 4 * parallelism * (memory_kib / (4 * parallelism));
    if memory_blocks < 8 * parallelism {
        return Err(err(
            algorithm,
            format!("the memory must be at least {} KiB", 8 * parallelism),
        ));
    }
    if salt.len() < 8 {
        return Err(err(algorithm, "the salt must be at least 8 bytes"));
    }
    Ok(KdfParams::Argon2id(Argon2Params {
        memory_kib,
        iterations,
        parallelism,
        version,
        salt,
        tag,
        key,
        data,
    }))
}

fn argon2id_verify(password: &[u8], params: &Argon2Params) -> bool {
    use argon2::{Algorithm, Argon2, AssociatedData, KeyId, ParamsBuilder, Version};

    if params.key.len() > 8 || params.data.len() > 32 {
        // RustCrypto bounds the PHC secret to 8 bytes and associated data to 32.
        return false;
    }
    let key = match KeyId::new(&params.key) {
        Ok(key) => key,
        Err(_) => return false,
    };
    let data = match AssociatedData::new(&params.data) {
        Ok(data) => data,
        Err(_) => return false,
    };
    let mut builder = ParamsBuilder::new();
    builder
        .m_cost(params.memory_kib as u32)
        .t_cost(params.iterations as u32)
        .p_cost(params.parallelism as u32)
        .output_len(params.tag.len())
        .keyid(key)
        .data(data);
    let Ok(settings) = builder.build() else {
        return false;
    };
    let version = if params.version == 16 {
        Version::V0x10
    } else {
        Version::V0x13
    };
    let context = Argon2::new(Algorithm::Argon2id, version, settings);
    let mut out = vec![0u8; params.tag.len()];
    context
        .hash_password_into(password, &params.salt, &mut out)
        .is_ok()
        && out == params.tag
}

// --- yescrypt -------------------------------------------------------------

const YESCRYPT_WORM: u32 = 0x001;
const YESCRYPT_RW: u32 = 0x002;
const YESCRYPT_DEFAULTS: u32 = YESCRYPT_RW | 0x004 | 0x010 | 0x020 | 0x080;
const RW_FLAVOR_MASK: u32 = 0x3FC;
const SBOX_BYTES: u128 = 3 * (1 << 8) * 2 * 8;

fn decode64_digit(text: &[u8], pos: usize) -> Result<u64, ()> {
    text.get(pos)
        .and_then(|&b| util::index64(b))
        .map(|v| v as u64)
        .ok_or(())
}

fn decode_uint(text: &[u8], mut pos: usize, minimum: u64) -> Result<(u64, usize), ()> {
    let mut start: u64 = 0;
    let mut end: u64 = 47;
    let mut chars = 1usize;
    let mut bits = 0u32;
    let mut digit = decode64_digit(text, pos)?;
    pos += 1;
    let mut value = minimum;
    while digit > end {
        value += (end + 1 - start) << bits;
        start = end + 1;
        end = start + (62 - end) / 2;
        chars += 1;
        bits += 6;
    }
    value += (digit - start) << bits;
    while chars > 1 {
        chars -= 1;
        digit = decode64_digit(text, pos)?;
        pos += 1;
        bits -= 6;
        value += digit << bits;
    }
    Ok((value, pos))
}

fn decode_params(text: &[u8]) -> Result<(u32, u64, u32, u32, u32), &'static str> {
    let (flavor, mut pos) = decode_uint(text, 0, 0).map_err(|_| "invalid")?;
    let flags = if flavor < YESCRYPT_RW as u64 {
        flavor as u32
    } else if flavor <= (YESCRYPT_RW + (RW_FLAVOR_MASK >> 2)) as u64 {
        YESCRYPT_RW + (((flavor - YESCRYPT_RW as u64) << 2) as u32)
    } else {
        return Err("invalid");
    };
    let (n_log2, next) = decode_uint(text, pos, 1).map_err(|_| "invalid")?;
    pos = next;
    if n_log2 > 63 {
        return Err("invalid");
    }
    let (r, next) = decode_uint(text, pos, 1).map_err(|_| "invalid")?;
    pos = next;
    let mut p: u64 = 1;
    let mut t: u64 = 0;
    if pos < text.len() {
        let (have, next) = decode_uint(text, pos, 1).map_err(|_| "invalid")?;
        pos = next;
        if have & !0xF != 0 {
            return Err("invalid");
        }
        if have & 1 != 0 {
            let (value, next) = decode_uint(text, pos, 2).map_err(|_| "invalid")?;
            p = value;
            pos = next;
        }
        if have & 2 != 0 {
            let (value, next) = decode_uint(text, pos, 1).map_err(|_| "invalid")?;
            t = value;
            pos = next;
        }
        if have & 4 != 0 {
            // Hash-upgrade (g) parameters.
            return Err("invalid");
        }
        if have & 8 != 0 {
            // ROM (NROM) parameters.
            return Err("rom");
        }
    }
    if pos != text.len() {
        return Err("invalid");
    }
    if r > u32::MAX as u64 || p > u32::MAX as u64 || t > u32::MAX as u64 {
        return Err("invalid");
    }
    Ok((flags, 1u64 << n_log2, r as u32, p as u32, t as u32))
}

fn validate_yescrypt(n: u64, r: u32, p: u32, t: u32, flags: u32) -> Result<(), &'static str> {
    if !matches!(flags, 0 | YESCRYPT_WORM | YESCRYPT_DEFAULTS) {
        return Err("invalid parameter string");
    }
    if flags == 0 && t != 0 {
        return Err("invalid parameter string");
    }
    if n <= 1 || !n.is_power_of_two() {
        return Err("invalid parameter string");
    }
    if r < 1 || p < 1 {
        return Err("invalid parameter string");
    }
    if r as u64 * p as u64 >= 1 << 30 {
        return Err("invalid parameter string");
    }
    if n > u64::MAX / (t as u64 + 1) {
        return Err("invalid parameter string");
    }
    if flags & YESCRYPT_RW != 0 && n / p as u64 <= 1 {
        return Err("invalid parameter string");
    }
    let mut memory =
        128u128 * n as u128 * r as u128 + 128u128 * r as u128 * p as u128 + 256u128 * r as u128;
    if flags & YESCRYPT_RW != 0 {
        memory += SBOX_BYTES * p as u128;
    }
    if memory > MAX_KDF_MEMORY_BYTES {
        return Err("memory");
    }
    Ok(())
}

fn decode64(text: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        let mut value: u32 = 0;
        let mut bits = 0;
        while pos < text.len() {
            let Some(digit) = util::index64(text[pos]) else {
                return Err(());
            };
            pos += 1;
            value |= (digit as u32) << bits;
            bits += 6;
            if bits >= 24 {
                break;
            }
        }
        if bits < 12 {
            return Err(());
        }
        loop {
            out.push((value & 0xFF) as u8);
            value >>= 8;
            bits -= 8;
            if bits < 8 {
                break;
            }
        }
        if value != 0 {
            return Err(());
        }
    }
    Ok(out)
}

fn parse_yescrypt(algorithm: &'static str, text: &str) -> Result<KdfParams, FormatError> {
    const SHAPE: &str = "expected the shape $y$<params>$<salt>$<digest>";
    const ROM: &str = "ROM (NROM) parameters are not supported";
    const B64: &str = "the salt or digest is not valid crypt base64";
    const INVALID: &str = "invalid parameter string";

    if !text.starts_with("$y$") {
        return Err(err(algorithm, SHAPE));
    }
    let parts: Vec<&str> = text.split('$').collect();
    if parts.len() != 5 {
        return Err(err(algorithm, SHAPE));
    }
    let (_, _, params_text, salt_text, digest_text) =
        (parts[0], parts[1], parts[2], parts[3], parts[4]);
    let params = decode_params(params_text.as_bytes())
        .map_err(|kind| err(algorithm, if kind == "rom" { ROM } else { INVALID }))?;
    let (flags, n, r, p, t) = params;
    match validate_yescrypt(n, r, p, t, flags) {
        Ok(()) => {}
        Err(ROM) => return Err(err(algorithm, ROM)),
        Err("memory") => {
            let mut memory = 128u128 * n as u128 * r as u128
                + 128u128 * r as u128 * p as u128
                + 256u128 * r as u128;
            if flags & YESCRYPT_RW != 0 {
                memory += SBOX_BYTES * p as u128;
            }
            return Err(err(
                algorithm,
                format!(
                    "the parameters need {memory} bytes of memory, above the \
                     {MAX_KDF_MEMORY_BYTES}-byte limit"
                ),
            ));
        }
        Err(_) => return Err(err(algorithm, INVALID)),
    }
    let salt = decode64(salt_text.as_bytes()).map_err(|_| err(algorithm, B64))?;
    let digest = decode64(digest_text.as_bytes()).map_err(|_| err(algorithm, B64))?;
    if !(1..=64).contains(&salt.len()) {
        return Err(err(algorithm, "the salt must be 1-64 bytes"));
    }
    if digest.len() != 32 {
        return Err(err(algorithm, "the digest must be 32 bytes"));
    }
    Ok(KdfParams::Yescrypt(YescryptParams {
        n,
        r,
        p,
        t,
        flags,
        salt,
        digest,
    }))
}

fn yescrypt_verify(password: &[u8], params: &YescryptParams) -> bool {
    use yescrypt::{Mode, Params};

    let mode = if params.flags == YESCRYPT_DEFAULTS {
        Mode::Rw
    } else if params.flags == YESCRYPT_WORM {
        Mode::Worm
    } else {
        Mode::Classic
    };
    let Ok(settings) = Params::new_with_all_params(mode, params.n, params.r, params.p, params.t, 0)
    else {
        return false;
    };
    let mut out = vec![0u8; params.digest.len()];
    yescrypt::yescrypt(password, &params.salt, &settings, &mut out).is_ok() && out == params.digest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(result: Result<KdfParams, FormatError>) -> String {
        result.unwrap_err().reason
    }

    #[test]
    fn pbkdf2_parse_and_verify() {
        let target = "sha256:1000:cGhhc2UxMiBzYWx0:AnfOs1/A1ATQ7fXx3ROsjT6jIFk=";
        let parsed = parse("pbkdf2_sha256", target).unwrap();
        assert!(parsed.verify("Phase12-Secret"));
        assert!(!parsed.verify("hashcat"));
    }

    #[test]
    fn pbkdf2_rejections_match_contract() {
        assert_eq!(
            reason(parse("pbkdf2_sha1", "sha256:1:cw==:r5zwHA==")),
            "expected the shape sha1:<iterations>:<base64 salt>:<base64 digest>"
        );
        assert_eq!(
            reason(parse("pbkdf2_sha1", "sha1:0:cw==:r5zwHA==")),
            "the iteration count must be between 1 and 10000000"
        );
        assert_eq!(
            reason(parse("pbkdf2_sha1", "sha1:1:!!:r5zwHA==")),
            "the salt or digest is not valid base64"
        );
    }
}
