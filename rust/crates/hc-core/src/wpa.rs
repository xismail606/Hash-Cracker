//! WPA/WPA2 records (hashcat 22000): PMKID (type 01) and EAPOL MIC (type 02).
//!
//! Contract: `specs/004-hash-format-expansion/contracts/formats.md` §4.

use digest::KeyInit as _;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::Sha256;

use crate::structured::util::{self, err};
use crate::structured::FormatError;

const WPA_SHAPE: &str = "expected the shape WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>\
     [*<anonce>*<eapol>*<message pair>]";
const WPA_FT_UNSUPPORTED: &str =
    "802.11r Fast BSS Transition records (types 3 and 4) are not supported";
const WPA_CMAC_UNSUPPORTED: &str = "AES-CMAC (key version 3) EAPOL records are not supported";
const WPA_KEY_VERSION_UNSUPPORTED: &str = "the EAPOL key version must be 1 or 2";
const WPA_ROUNDS: u32 = 4096;

const PMK_NAME: &[u8] = b"PMK Name";
const PAIRWISE: &[u8] = b"Pairwise key expansion\0";

/// Parsed WPA target.
#[derive(Debug, Clone)]
pub struct WpaParams {
    /// True for type 01 (PMKID), false for type 02 (EAPOL MIC).
    pub pmkid: bool,
    pub mic: Vec<u8>,
    pub mac_ap: Vec<u8>,
    pub mac_sta: Vec<u8>,
    pub essid: Vec<u8>,
    pub message_pair: u8,
    pub anonce: Vec<u8>,
    pub frame_nonce: Vec<u8>,
    pub frame: Vec<u8>,
    pub key_version: u8,
}

impl WpaParams {
    /// Verify one UTF-8 candidate.
    pub fn verify(&self, candidate: &str) -> bool {
        let password = candidate.as_bytes();
        if !(8..=63).contains(&password.len()) {
            return false; // WPA passphrases outside 8-63 bytes never match
        }
        let mut pmk = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha1>(password, &self.essid, WPA_ROUNDS, &mut pmk);
        if self.pmkid {
            let mut data = PMK_NAME.to_vec();
            data.extend_from_slice(&self.mac_ap);
            data.extend_from_slice(&self.mac_sta);
            let computed = if self.message_pair & 0x02 != 0 {
                hmac_sha256(&pmk, &data)[..16].to_vec()
            } else {
                hmac_sha1(&pmk, &data)[..16].to_vec()
            };
            return computed == self.mic;
        }
        // The key expansion sorts both pairs, so the nonce roles do not matter.
        let mut macs = [self.mac_sta.clone(), self.mac_ap.clone()];
        macs.sort();
        let mut nonces = [self.frame_nonce.clone(), self.anonce.clone()];
        nonces.sort();
        let mut data = PAIRWISE.to_vec();
        data.extend_from_slice(&macs[0]);
        data.extend_from_slice(&macs[1]);
        data.extend_from_slice(&nonces[0]);
        data.extend_from_slice(&nonces[1]);
        data.push(0);
        let ptk = hmac_sha1(&pmk, &data)[..16].to_vec();
        let computed = if self.key_version == 1 {
            hmac_md5(&ptk, &self.frame)[..16].to_vec()
        } else {
            hmac_sha1(&ptk, &self.frame)[..16].to_vec()
        };
        computed == self.mic
    }
}

/// Parse a `WPA*...` target.
pub fn parse(text: &str) -> Result<WpaParams, FormatError> {
    const ALGORITHM: &str = "wpa";
    let fields: Vec<&str> = text.split('*').collect();
    if fields.len() != 9 || fields[0] != "WPA" {
        return Err(err(ALGORITHM, WPA_SHAPE));
    }
    if fields[1] == "03" || fields[1] == "04" {
        return Err(err(ALGORITHM, WPA_FT_UNSUPPORTED));
    }
    if fields[1] != "01" && fields[1] != "02" {
        return Err(err(ALGORITHM, "the type must be 01 or 02"));
    }
    if fields[2].len() != 32 || !util::is_hex(fields[2]) {
        return Err(err(
            ALGORITHM,
            "the MIC or PMKID must be 32 hexadecimal characters",
        ));
    }
    if [3usize, 4]
        .iter()
        .any(|&i| fields[i].len() != 12 || !util::is_hex(fields[i]))
    {
        return Err(err(
            ALGORITHM,
            "the MAC addresses must be 12 hexadecimal characters each",
        ));
    }
    let essid_text = fields[5];
    if !util::is_hex(essid_text)
        || !essid_text.len().is_multiple_of(2)
        || !(2..=64).contains(&essid_text.len())
    {
        return Err(err(ALGORITHM, "the ESSID must be 1-32 bytes"));
    }
    if !fields[8].is_empty() && (fields[8].len() != 2 || !util::is_hex(fields[8])) {
        return Err(err(ALGORITHM, WPA_SHAPE));
    }
    let message_pair = if fields[8].is_empty() {
        0
    } else {
        u8::from_str_radix(fields[8], 16).map_err(|_| err(ALGORITHM, WPA_SHAPE))?
    };
    let mic = hex::decode(fields[2]).map_err(|_| {
        err(
            ALGORITHM,
            "the MIC or PMKID must be 32 hexadecimal characters",
        )
    })?;
    let mac_ap = hex::decode(fields[3]).map_err(|_| {
        err(
            ALGORITHM,
            "the MAC addresses must be 12 hexadecimal characters each",
        )
    })?;
    let mac_sta = hex::decode(fields[4]).map_err(|_| {
        err(
            ALGORITHM,
            "the MAC addresses must be 12 hexadecimal characters each",
        )
    })?;
    let essid =
        hex::decode(essid_text).map_err(|_| err(ALGORITHM, "the ESSID must be 1-32 bytes"))?;
    if fields[1] == "01" {
        if !fields[6].is_empty() || !fields[7].is_empty() {
            return Err(err(ALGORITHM, WPA_SHAPE));
        }
        return Ok(WpaParams {
            pmkid: true,
            mic,
            mac_ap,
            mac_sta,
            essid,
            message_pair,
            anonce: Vec::new(),
            frame_nonce: Vec::new(),
            frame: Vec::new(),
            key_version: 0,
        });
    }
    if fields[6].len() != 64 || !util::is_hex(fields[6]) {
        return Err(err(
            ALGORITHM,
            "the ANonce must be 64 hexadecimal characters",
        ));
    }
    let frame_text = fields[7];
    if !util::is_hex(frame_text)
        || !frame_text.len().is_multiple_of(2)
        || !(32..=512).contains(&frame_text.len())
    {
        return Err(err(ALGORITHM, "the EAPOL frame must be 16-256 bytes"));
    }
    let mut frame = hex::decode(frame_text)
        .map_err(|_| err(ALGORITHM, "the EAPOL frame must be 16-256 bytes"))?;
    let key_version = (u16::from_be_bytes([frame[5], frame[6]]) & 3) as u8;
    if key_version == 3 {
        return Err(err(ALGORITHM, WPA_CMAC_UNSUPPORTED));
    }
    if key_version == 0 {
        return Err(err(ALGORITHM, WPA_KEY_VERSION_UNSUPPORTED));
    }
    // The MIC is computed over the frame with its MIC field zeroed.
    if frame.len() >= 97 {
        frame[81..97].fill(0);
    }
    let start = 17.min(frame.len());
    let end = 49.min(frame.len());
    let frame_nonce = frame[start..end].to_vec();
    let anonce = hex::decode(fields[6])
        .map_err(|_| err(ALGORITHM, "the ANonce must be 64 hexadecimal characters"))?;
    Ok(WpaParams {
        pmkid: false,
        mic,
        mac_ap,
        mac_sta,
        essid,
        message_pair,
        anonce,
        frame_nonce,
        frame,
        key_version,
    })
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let output = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&output);
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let output = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&output);
    out
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = Hmac::<Md5>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let output = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&output);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_fast_transition_and_unknown_types() {
        let base = "WPA*03*0123456789abcdef0123456789abcdef*aabbccddeeff*112233445566*00***";
        assert_eq!(parse(base).unwrap_err().reason, WPA_FT_UNSUPPORTED);
        let unknown = "WPA*05*0123456789abcdef0123456789abcdef*aabbccddeeff*112233445566*00***";
        assert_eq!(
            parse(unknown).unwrap_err().reason,
            "the type must be 01 or 02"
        );
    }

    #[test]
    fn rejects_short_essid_and_bad_mac() {
        let short = "WPA*01*0123456789abcdef0123456789abcdef*aabbccddeeff*112233445566*0***";
        assert_eq!(
            parse(short).unwrap_err().reason,
            "the ESSID must be 1-32 bytes"
        );
        let bad_mac = "WPA*01*0123456789abcdef0123456789abcdef*aabbccddee*112233445566*00***";
        assert_eq!(
            parse(bad_mac).unwrap_err().reason,
            "the MAC addresses must be 12 hexadecimal characters each"
        );
    }
}
