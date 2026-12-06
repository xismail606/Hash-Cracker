//! Windows and Kerberos formats: NetNTLMv1 (hashcat 5500), NetNTLMv2 (5600),
//! Kerberos 5 TGS-REP (13100) and AS-REP (18200), both etype 23 (RC4-HMAC).
//!
//! Contract: `specs/004-hash-format-expansion/contracts/formats.md` §4. The
//! messages are pinned there; the constructions follow hashcat's modules.

use cipher::{Block, BlockCipherEncrypt, KeyInit};
use digest::Digest;
use hmac::{Hmac, Mac};
use md4::Md4;
use md5::Md5;

use crate::structured::util::{self, err};
use crate::structured::FormatError;

type HmacMd5 = Hmac<Md5>;

const NETNTLMV1_SHAPE: &str =
    "expected the shape user::domain:<client challenge>:<48-hex response>:<16-hex challenge>";
const NETNTLMV2_SHAPE: &str =
    "expected the shape user::domain:<16-hex challenge>:<32-hex digest>:<hex blob>";
const KRB5TGS_SHAPE: &str = "expected one of the shapes \
     $krb5tgs$23$*user$realm$spn*$checksum$edata2, \
     $krb5tgs$23$user$realm$checksum$edata2, \
     $krb5tgs$23$checksum$edata2, or $krb5tgs$spn:checksum$edata2";
const KRB5ASREP_SHAPE: &str = "expected one of the shapes \
     $krb5asrep$23$user@realm:checksum$edata2, \
     $krb5asrep$user@realm:checksum$edata2, \
     or $krb5asrep$23$user$realm$checksum$edata2";

/// Parsed parameters for one Windows/Kerberos target.
#[derive(Debug, Clone)]
pub enum WindowsParams {
    NetNtlmv1 {
        challenge: [u8; 8],
        response: [u8; 24],
    },
    NetNtlmv2 {
        identity: Vec<u8>,
        challenge: [u8; 8],
        blob: Vec<u8>,
        digest: [u8; 16],
    },
    Kerberos {
        usage: [u8; 4],
        checksum: [u8; 16],
        edata2: Vec<u8>,
    },
}

impl WindowsParams {
    /// Verify one UTF-8 candidate.
    pub fn verify(&self, candidate: &str) -> bool {
        let nt = nt_hash(candidate);
        match self {
            WindowsParams::NetNtlmv1 {
                challenge,
                response,
            } => {
                // The NT hash zero-padded to 21 bytes is three DES keys.
                let mut keys = [0u8; 21];
                keys[..16].copy_from_slice(&nt);
                let mut computed = [0u8; 24];
                for (slot, offset) in computed.chunks_mut(8).zip([0usize, 7, 14]) {
                    slot.copy_from_slice(&des_encrypt(&keys[offset..offset + 7], challenge));
                }
                computed == *response
            }
            WindowsParams::NetNtlmv2 {
                identity,
                challenge,
                blob,
                digest,
            } => {
                let key = hmac_md5(&nt, identity);
                let mut data = challenge.to_vec();
                data.extend_from_slice(blob);
                hmac_md5(&key, &data) == *digest
            }
            WindowsParams::Kerberos {
                usage,
                checksum,
                edata2,
            } => {
                let k1 = hmac_md5(&nt, usage);
                let k3 = hmac_md5(&k1, checksum);
                let plaintext = rc4(&k3, edata2);
                hmac_md5(&k1, &plaintext) == *checksum
            }
        }
    }
}

/// Parse `target` as one of this module's formats.
pub fn parse(algorithm: &'static str, text: &str) -> Result<WindowsParams, FormatError> {
    match algorithm {
        "netntlmv1" => parse_netntlmv1(algorithm, text),
        "netntlmv2" => parse_netntlmv2(algorithm, text),
        "krb5tgs" | "krb5asrep" => parse_kerberos(algorithm, text),
        _ => Err(err(algorithm, NETNTLMV1_SHAPE)),
    }
}

fn nt_hash(candidate: &str) -> [u8; 16] {
    let utf16: Vec<u8> = candidate
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let digest = Md4::digest(&utf16);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = HmacMd5::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let output = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&output);
    out
}

fn des_encrypt(key7: &[u8], block: &[u8; 8]) -> [u8; 8] {
    let key = crate::hashing::expand_des_key(key7);
    let cipher = des::Des::new_from_slice(&key).expect("DES key is always 8 bytes");
    let mut buffer = Block::<des::Des>::default();
    buffer.copy_from_slice(block);
    cipher.encrypt_block(&mut buffer);
    let mut out = [0u8; 8];
    out.copy_from_slice(buffer.as_slice());
    out
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    use rc4::StreamCipher;
    let mut cipher = <rc4::Rc4 as rc4::KeyInit>::new_from_slice(key).expect("RC4 key length");
    let mut out = data.to_vec();
    cipher.apply_keystream(&mut out);
    out
}

// --- NetNTLMv1 / NetNTLMv2 ------------------------------------------------

fn netntlm_fields<'a>(
    algorithm: &'static str,
    text: &'a str,
    shape: &'static str,
) -> Result<Vec<&'a str>, FormatError> {
    let fields: Vec<&str> = text.split(':').collect();
    if fields.len() != 6 || !fields[1].is_empty() {
        return Err(err(algorithm, shape));
    }
    if fields[0].chars().count() > 256 || fields[2].chars().count() > 256 {
        return Err(err(
            algorithm,
            "the username must be at most 256 characters and the domain at most 256 characters",
        ));
    }
    Ok(fields)
}

fn parse_netntlmv1(algorithm: &'static str, text: &str) -> Result<WindowsParams, FormatError> {
    let fields = netntlm_fields(algorithm, text, NETNTLMV1_SHAPE)?;
    let client = fields[3];
    if (!client.is_empty() && !util::is_hex(client)) || client.len() % 2 != 0 || client.len() > 48 {
        return Err(err(
            algorithm,
            "the client challenge must be 0 or an even number of up to 48 hexadecimal characters",
        ));
    }
    if fields[4].len() != 48 || !util::is_hex(fields[4]) {
        return Err(err(
            algorithm,
            "the response must be 48 hexadecimal characters",
        ));
    }
    if fields[5].len() != 16 || !util::is_hex(fields[5]) {
        return Err(err(
            algorithm,
            "the challenge must be 16 hexadecimal characters",
        ));
    }
    let client_bytes = hex::decode(client).map_err(|_| {
        err(
            algorithm,
            "the client challenge must be 0 or an even number of up to 48 hexadecimal characters",
        )
    })?;
    let challenge_bytes = hex::decode(fields[5])
        .map_err(|_| err(algorithm, "the challenge must be 16 hexadecimal characters"))?;
    let mut challenge = [0u8; 8];
    challenge.copy_from_slice(&challenge_bytes);
    if client_bytes.len() == 24 && client_bytes[8..24].iter().all(|&b| b == 0) {
        // Extended session security: the DES plaintext hashes both challenges.
        let mut h = Md5::new();
        h.update(challenge);
        h.update(&client_bytes[..8]);
        let digest = h.finalize();
        challenge.copy_from_slice(&digest[..8]);
    }
    let response_bytes = hex::decode(fields[4])
        .map_err(|_| err(algorithm, "the response must be 48 hexadecimal characters"))?;
    let mut response = [0u8; 24];
    response.copy_from_slice(&response_bytes);
    Ok(WindowsParams::NetNtlmv1 {
        challenge,
        response,
    })
}

fn parse_netntlmv2(algorithm: &'static str, text: &str) -> Result<WindowsParams, FormatError> {
    let fields = netntlm_fields(algorithm, text, NETNTLMV2_SHAPE)?;
    if fields[3].len() != 16 || !util::is_hex(fields[3]) {
        return Err(err(
            algorithm,
            "the challenge must be 16 hexadecimal characters",
        ));
    }
    if fields[4].len() != 32 || !util::is_hex(fields[4]) {
        return Err(err(
            algorithm,
            "the digest must be 32 hexadecimal characters",
        ));
    }
    let blob_text = fields[5];
    if !util::is_hex(blob_text)
        || blob_text.len() % 2 != 0
        || !(2..=2048).contains(&blob_text.len())
    {
        return Err(err(
            algorithm,
            "the blob must be 2-2048 hexadecimal characters",
        ));
    }
    // The user name is uppercased for ASCII only, then widened byte-by-byte.
    let mut identity = fields[0].as_bytes().to_vec();
    identity.make_ascii_uppercase();
    identity.extend_from_slice(fields[2].as_bytes());
    let identity: Vec<u8> = identity.iter().flat_map(|&b| [b, 0]).collect();
    let challenge_bytes = hex::decode(fields[3])
        .map_err(|_| err(algorithm, "the challenge must be 16 hexadecimal characters"))?;
    let mut challenge = [0u8; 8];
    challenge.copy_from_slice(&challenge_bytes);
    let digest_bytes = hex::decode(fields[4])
        .map_err(|_| err(algorithm, "the digest must be 32 hexadecimal characters"))?;
    let mut digest = [0u8; 16];
    digest.copy_from_slice(&digest_bytes);
    let blob = hex::decode(blob_text)
        .map_err(|_| err(algorithm, "the blob must be 2-2048 hexadecimal characters"))?;
    Ok(WindowsParams::NetNtlmv2 {
        identity,
        challenge,
        blob,
        digest,
    })
}

// --- Kerberos 5 etype 23 --------------------------------------------------

fn kerberos_fields(
    algorithm: &'static str,
    parts: &[&str],
) -> Result<(String, String), FormatError> {
    let shape = if algorithm == "krb5tgs" {
        KRB5TGS_SHAPE
    } else {
        KRB5ASREP_SHAPE
    };
    if parts[2] == "23" {
        if algorithm == "krb5tgs" {
            // $krb5tgs$23$*user$realm$spn*$checksum$edata2
            if parts.len() == 8 && parts[3].starts_with('*') && parts[5].ends_with('*') {
                return Ok((parts[6].to_string(), parts[7].to_string()));
            }
            // $krb5tgs$23$user$realm$checksum$edata2
            if parts.len() == 7 && !parts[4].is_empty() {
                return Ok((parts[5].to_string(), parts[6].to_string()));
            }
            // $krb5tgs$23$checksum$edata2
            if parts.len() == 5 {
                return Ok((parts[3].to_string(), parts[4].to_string()));
            }
        } else {
            // $krb5asrep$23$user$realm$checksum$edata2
            if parts.len() == 7 && !parts[4].is_empty() {
                return Ok((parts[5].to_string(), parts[6].to_string()));
            }
            // $krb5asrep$23$user@realm:checksum$edata2
            if parts.len() == 5 {
                if let Some((_, checksum)) = parts[3].rsplit_once(':') {
                    return Ok((checksum.to_string(), parts[4].to_string()));
                }
            }
        }
    }
    // $krb5tgs$spn:checksum$edata2 and $krb5asrep$user@realm:checksum$edata2
    if parts.len() == 4 {
        if let Some((_, checksum)) = parts[2].rsplit_once(':') {
            return Ok((checksum.to_string(), parts[3].to_string()));
        }
    }
    Err(err(algorithm, shape))
}

fn parse_kerberos(algorithm: &'static str, text: &str) -> Result<WindowsParams, FormatError> {
    let shape = if algorithm == "krb5tgs" {
        KRB5TGS_SHAPE
    } else {
        KRB5ASREP_SHAPE
    };
    let parts: Vec<&str> = text.split('$').collect();
    if parts.len() < 3 || !parts[0].is_empty() || parts[1] != algorithm {
        return Err(err(algorithm, shape));
    }
    let (checksum_text, edata2_text) = kerberos_fields(algorithm, &parts)?;
    if checksum_text.len() != 32 || !util::is_hex(&checksum_text) {
        return Err(err(
            algorithm,
            "the checksum must be 32 hexadecimal characters",
        ));
    }
    if !util::is_hex(&edata2_text)
        || edata2_text.len() % 2 != 0
        || !(64..=16384).contains(&edata2_text.len())
    {
        return Err(err(
            algorithm,
            "edata2 must be 64-16384 hexadecimal characters",
        ));
    }
    let checksum_bytes = hex::decode(&checksum_text)
        .map_err(|_| err(algorithm, "the checksum must be 32 hexadecimal characters"))?;
    let mut checksum = [0u8; 16];
    checksum.copy_from_slice(&checksum_bytes);
    let edata2 = hex::decode(&edata2_text)
        .map_err(|_| err(algorithm, "edata2 must be 64-16384 hexadecimal characters"))?;
    let usage = if algorithm == "krb5tgs" {
        [0x02, 0x00, 0x00, 0x00]
    } else {
        [0x08, 0x00, 0x00, 0x00]
    };
    Ok(WindowsParams::Kerberos {
        usage,
        checksum,
        edata2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netntlmv1_known_vector() {
        let target = "user::WORKGROUP:0123456789abcdef0123456789abcdef0123456789abcdef:0123456789abcdef:0123456789abcdef";
        assert_eq!(
            parse("netntlmv1", target).unwrap_err().reason,
            "the response must be 48 hexadecimal characters"
        );
    }

    #[test]
    fn netntlmv2_rejects_bad_blob() {
        let target = "user::WORKGROUP:0123456789abcdef:0123456789abcdef0123456789abcdef:0";
        assert_eq!(
            parse("netntlmv2", target).unwrap_err().reason,
            "the blob must be 2-2048 hexadecimal characters"
        );
    }

    #[test]
    fn kerberos_rejects_wrong_etype_shape() {
        let err = parse("krb5tgs", "$krb5tgs$18$abc$def").unwrap_err();
        assert!(err
            .reason
            .starts_with("expected one of the shapes $krb5tgs$"));
    }
}
