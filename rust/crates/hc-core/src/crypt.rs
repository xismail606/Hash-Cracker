//! crypt(3) formats: md5crypt (`$1$`) and sha256crypt (`$5$`), per
//! `specs/004-hash-format-expansion/contracts/formats.md` §4.

use digest::Digest;
use md5::Md5;

use crate::structured::util::{self, err};
use crate::structured::FormatError;

const MD5CRYPT_SHAPE: &str = "expected $1$<salt of 1-8 characters>$<22-character digest>";
const SHA256CRYPT_SHAPE: &str =
    "expected $5$[rounds=N$]<salt of up to 16 characters>$<43-character digest>";

/// Parsed crypt-format target. The stored string carries the salt and cost.
#[derive(Debug, Clone)]
pub enum CryptParams {
    Md5crypt { stored: String },
    Sha256crypt { stored: String },
}

impl CryptParams {
    pub fn verify(&self, candidate: &str) -> bool {
        match self {
            CryptParams::Md5crypt { stored } => md5crypt(candidate.as_bytes(), stored) == *stored,
            CryptParams::Sha256crypt { stored } => {
                sha_crypt::sha256_check(candidate, stored).is_ok()
            }
        }
    }
}

/// Parse `target` as md5crypt or sha256crypt.
pub fn parse(algorithm: &'static str, text: &str) -> Result<CryptParams, FormatError> {
    match algorithm {
        "md5crypt" => parse_md5crypt(algorithm, text),
        "sha256crypt" => parse_sha256crypt(algorithm, text),
        _ => Err(err(algorithm, MD5CRYPT_SHAPE)),
    }
}

fn parse_md5crypt(algorithm: &'static str, text: &str) -> Result<CryptParams, FormatError> {
    let Some(rest) = text.strip_prefix("$1$") else {
        return Err(err(algorithm, MD5CRYPT_SHAPE));
    };
    let Some((salt, digest)) = rest.split_once('$') else {
        return Err(err(algorithm, MD5CRYPT_SHAPE));
    };
    if !(1..=8).contains(&salt.len())
        || !salt.bytes().all(|b| util::index64(b).is_some())
        || digest.len() != 22
        || !digest.bytes().all(|b| util::index64(b).is_some())
    {
        return Err(err(algorithm, MD5CRYPT_SHAPE));
    }
    Ok(CryptParams::Md5crypt {
        stored: text.to_string(),
    })
}

fn parse_sha256crypt(algorithm: &'static str, text: &str) -> Result<CryptParams, FormatError> {
    let Some(rest) = text.strip_prefix("$5$") else {
        return Err(err(algorithm, SHA256CRYPT_SHAPE));
    };
    let rest = if let Some(after) = rest.strip_prefix("rounds=") {
        let Some((digits, tail)) = after.split_once('$') else {
            return Err(err(algorithm, SHA256CRYPT_SHAPE));
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err(algorithm, SHA256CRYPT_SHAPE));
        }
        tail
    } else {
        rest
    };
    let Some((salt, digest)) = rest.split_once('$') else {
        return Err(err(algorithm, SHA256CRYPT_SHAPE));
    };
    if salt.len() > 16
        || !salt.bytes().all(|b| util::index64(b).is_some())
        || digest.len() != 43
        || !digest.bytes().all(|b| util::index64(b).is_some())
    {
        return Err(err(algorithm, SHA256CRYPT_SHAPE));
    }
    Ok(CryptParams::Sha256crypt {
        stored: text.to_string(),
    })
}

/// Iterated-MD5 `$1$` digest (the FreeBSD/Poul-Henning Kamp construction).
fn md5crypt(secret: &[u8], stored: &str) -> String {
    let bytes = stored.as_bytes();
    let salt = &bytes[3..bytes.len() - 23];
    let mut h = Md5::new();
    h.update(secret);
    h.update(b"$1$");
    h.update(salt);
    let alternate = {
        let mut a = Md5::new();
        a.update(secret);
        a.update(salt);
        a.update(secret);
        a.finalize()
    };
    let mut remaining = secret.len();
    while remaining > 0 {
        let take = remaining.min(16);
        h.update(&alternate[..take]);
        remaining -= take;
    }
    let mut bits = secret.len();
    while bits > 0 {
        if bits & 1 != 0 {
            h.update([0u8]);
        } else {
            h.update(&secret[..1]);
        }
        bits >>= 1;
    }
    let mut digest = h.finalize();
    for i in 0..1000u32 {
        let mut c = Md5::new();
        if i & 1 != 0 {
            c.update(secret);
        } else {
            c.update(digest);
        }
        if i % 3 != 0 {
            c.update(salt);
        }
        if i % 7 != 0 {
            c.update(secret);
        }
        if i & 1 != 0 {
            c.update(digest);
        } else {
            c.update(secret);
        }
        digest = c.finalize();
    }
    let mut out = String::from("$1$");
    out.push_str(std::str::from_utf8(salt).expect("itoa64 salt is ASCII"));
    out.push('$');
    to64(
        &mut out,
        (digest[0] as u32) << 16 | (digest[6] as u32) << 8 | digest[12] as u32,
        4,
    );
    to64(
        &mut out,
        (digest[1] as u32) << 16 | (digest[7] as u32) << 8 | digest[13] as u32,
        4,
    );
    to64(
        &mut out,
        (digest[2] as u32) << 16 | (digest[8] as u32) << 8 | digest[14] as u32,
        4,
    );
    to64(
        &mut out,
        (digest[3] as u32) << 16 | (digest[9] as u32) << 8 | digest[15] as u32,
        4,
    );
    to64(
        &mut out,
        (digest[4] as u32) << 16 | (digest[10] as u32) << 8 | digest[5] as u32,
        4,
    );
    to64(&mut out, digest[11] as u32, 2);
    out
}

fn to64(out: &mut String, mut value: u32, count: usize) {
    for _ in 0..count {
        out.push(util::ITOA64[(value & 0x3f) as usize] as char);
        value >>= 6;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5crypt_known_vector() {
        let stored = "$1$x$3pl0IEnWKlwtSbB0Daajf0";
        let parsed = parse("md5crypt", stored).unwrap();
        assert!(parsed.verify("letmein!"));
        assert!(!parsed.verify("hashcat"));
    }

    #[test]
    fn sha256crypt_known_vector() {
        let stored = "$5$rounds=1000$saltsalt$wGeUSDOE/Uw/jhI33DfDJUXMTHphPI5TR.VgUlwDYF8";
        let parsed = parse("sha256crypt", stored).unwrap();
        assert!(parsed.verify("Phase12-Secret"));
        assert!(!parsed.verify("hashcat"));
    }

    #[test]
    fn shapes_are_enforced() {
        assert_eq!(
            parse("md5crypt", "$1$38652870$DUjsu4TTlTsOe/xxZ05uf")
                .unwrap_err()
                .reason,
            MD5CRYPT_SHAPE
        );
        assert_eq!(
            parse("md5crypt", "$1$0123456789$DUjsu4TTlTsOe/xxZ05uf/")
                .unwrap_err()
                .reason,
            MD5CRYPT_SHAPE
        );
    }
}
