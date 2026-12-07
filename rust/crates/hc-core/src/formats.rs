//! Format registry: the 43 supported hash formats with their identifiers,
//! labels, kinds, families, hashcat modes, syntax hints, digest lengths,
//! ambiguity groups, and salt/adaptive rules.
//!
//! This catalog is pinned byte-for-byte against the Python backend
//! (`src/hash_cracker/algorithms.py`) — see
//! `specs/004-hash-format-expansion/contracts/formats.md`.
//!
//! The first 23 entries are the Phase 11 registry, unchanged. The 20 Phase 12
//! entries follow in contract order.

/// Kind of format as exposed by `/api/formats`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Fast,
    Salted,
    Adaptive,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Fast => "fast",
            Kind::Salted => "salted",
            Kind::Adaptive => "adaptive",
        }
    }
}

/// Static description of one supported format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    /// Display family: common, salted, password_hashing, windows, linux, web, wireless.
    pub family: &'static str,
    /// Verified hashcat mode number (original numbering), or `None` when
    /// hashcat has no equivalent mode.
    pub hashcat_mode: Option<u32>,
    /// Operator-facing input hint.
    pub syntax: &'static str,
    /// Bare hex-digest lengths used for shape identification (empty for adaptive).
    pub lengths: &'static [usize],
    /// For salted formats: the underlying fast hash name.
    pub base: Option<&'static str>,
    /// For salted formats: true when the digest is over `salt || pass`.
    pub salt_first: Option<bool>,
    /// For the three Phase 11 adaptive formats: the hash-string prefix.
    pub adaptive_prefix: Option<&'static str>,
}

impl Format {
    pub fn is_salted(&self) -> bool {
        self.kind == Kind::Salted
    }
    pub fn is_adaptive(&self) -> bool {
        self.kind == Kind::Adaptive
    }
}

/// Registry order — identifiers used in code, CLI choices, API, hashlist prefixes.
pub const ALGORITHM_NAMES: &[&str] = &[
    "md5",
    "sha256",
    "ntlm",
    "sha1",
    "sha224",
    "sha384",
    "sha512",
    "md4",
    "lm",
    "md5_pass_salt",
    "md5_salt_pass",
    "sha1_pass_salt",
    "sha1_salt_pass",
    "sha256_pass_salt",
    "sha256_salt_pass",
    "sha512_pass_salt",
    "sha512_salt_pass",
    "sha512_224",
    "sha512_256",
    "ripemd160",
    "bcrypt",
    "sha512crypt",
    "phpass",
    "sha3_256",
    "sha3_512",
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

const fn fast(
    name: &'static str,
    label: &'static str,
    lengths: &'static [usize],
    family: &'static str,
    hashcat_mode: Option<u32>,
    syntax: &'static str,
) -> Format {
    Format {
        name,
        label,
        kind: Kind::Fast,
        family,
        hashcat_mode,
        syntax,
        lengths,
        base: None,
        salt_first: None,
        adaptive_prefix: None,
    }
}

const fn salted(
    name: &'static str,
    label: &'static str,
    base: &'static str,
    salt_first: bool,
    lengths: &'static [usize],
    hashcat_mode: Option<u32>,
    syntax: &'static str,
) -> Format {
    Format {
        name,
        label,
        kind: Kind::Salted,
        family: "salted",
        hashcat_mode,
        syntax,
        lengths,
        base: Some(base),
        salt_first: Some(salt_first),
        adaptive_prefix: None,
    }
}

const L32: &[usize] = &[32];
const L40: &[usize] = &[40];
const L64: &[usize] = &[64];
const L128: &[usize] = &[128];

const fn adaptive(
    name: &'static str,
    label: &'static str,
    prefix: &'static str,
    family: &'static str,
    hashcat_mode: Option<u32>,
    syntax: &'static str,
) -> Format {
    Format {
        name,
        label,
        kind: Kind::Adaptive,
        family,
        hashcat_mode,
        syntax,
        lengths: &[],
        base: None,
        salt_first: None,
        adaptive_prefix: Some(prefix),
    }
}

/// A self-contained Phase 12 format: adaptive, but recognized by a prefix
/// table (or a structure detector) rather than the legacy `adaptive_prefix`.
const fn structured(
    name: &'static str,
    label: &'static str,
    family: &'static str,
    hashcat_mode: Option<u32>,
    syntax: &'static str,
) -> Format {
    Format {
        name,
        label,
        kind: Kind::Adaptive,
        family,
        hashcat_mode,
        syntax,
        lengths: &[],
        base: None,
        salt_first: None,
        adaptive_prefix: None,
    }
}

/// Registry in the pinned order.
pub const FORMATS: &[Format] = &[
    fast(
        "md5",
        "MD5",
        &[32],
        "common",
        Some(0),
        "32 hexadecimal characters",
    ),
    fast(
        "sha256",
        "SHA-256",
        &[64],
        "common",
        Some(1400),
        "64 hexadecimal characters",
    ),
    fast(
        "ntlm",
        "NTLM",
        &[32],
        "windows",
        Some(1000),
        "32 hexadecimal characters",
    ),
    fast(
        "sha1",
        "SHA-1",
        &[40],
        "common",
        Some(100),
        "40 hexadecimal characters",
    ),
    fast(
        "sha224",
        "SHA-224",
        &[56],
        "common",
        Some(1300),
        "56 hexadecimal characters",
    ),
    fast(
        "sha384",
        "SHA-384",
        &[96],
        "common",
        Some(10800),
        "96 hexadecimal characters",
    ),
    fast(
        "sha512",
        "SHA-512",
        &[128],
        "common",
        Some(1700),
        "128 hexadecimal characters",
    ),
    fast(
        "md4",
        "MD4",
        &[32],
        "common",
        Some(900),
        "32 hexadecimal characters",
    ),
    fast(
        "lm",
        "LM",
        &[16, 32],
        "windows",
        Some(3000),
        "16 or 32 hexadecimal characters",
    ),
    salted(
        "md5_pass_salt",
        "md5($pass.$salt)",
        "md5",
        false,
        L32,
        Some(10),
        "32 hexadecimal characters + salt",
    ),
    salted(
        "md5_salt_pass",
        "md5($salt.$pass)",
        "md5",
        true,
        L32,
        Some(20),
        "32 hexadecimal characters + salt",
    ),
    salted(
        "sha1_pass_salt",
        "sha1($pass.$salt)",
        "sha1",
        false,
        L40,
        Some(110),
        "40 hexadecimal characters + salt",
    ),
    salted(
        "sha1_salt_pass",
        "sha1($salt.$pass)",
        "sha1",
        true,
        L40,
        Some(120),
        "40 hexadecimal characters + salt",
    ),
    salted(
        "sha256_pass_salt",
        "sha256($pass.$salt)",
        "sha256",
        false,
        L64,
        Some(1410),
        "64 hexadecimal characters + salt",
    ),
    salted(
        "sha256_salt_pass",
        "sha256($salt.$pass)",
        "sha256",
        true,
        L64,
        Some(1420),
        "64 hexadecimal characters + salt",
    ),
    salted(
        "sha512_pass_salt",
        "sha512($pass.$salt)",
        "sha512",
        false,
        L128,
        Some(1710),
        "128 hexadecimal characters + salt",
    ),
    salted(
        "sha512_salt_pass",
        "sha512($salt.$pass)",
        "sha512",
        true,
        L128,
        Some(1720),
        "128 hexadecimal characters + salt",
    ),
    fast(
        "sha512_224",
        "SHA-512/224",
        &[56],
        "common",
        None,
        "56 hexadecimal characters",
    ),
    fast(
        "sha512_256",
        "SHA-512/256",
        &[64],
        "common",
        None,
        "64 hexadecimal characters",
    ),
    fast(
        "ripemd160",
        "RIPEMD-160",
        &[40],
        "common",
        Some(600),
        "40 hexadecimal characters",
    ),
    adaptive(
        "bcrypt",
        "bcrypt",
        "$2",
        "password_hashing",
        Some(3200),
        "$2… full stored hash",
    ),
    adaptive(
        "sha512crypt",
        "sha512crypt",
        "$6$",
        "linux",
        Some(1800),
        "$6$… full stored hash",
    ),
    adaptive(
        "phpass",
        "phpass",
        "$P$",
        "web",
        Some(400),
        "$P$… full stored hash",
    ),
    fast(
        "sha3_256",
        "SHA3-256",
        &[64],
        "common",
        Some(17400),
        "64 hexadecimal characters",
    ),
    fast(
        "sha3_512",
        "SHA3-512",
        &[128],
        "common",
        Some(17600),
        "128 hexadecimal characters",
    ),
    structured(
        "md5crypt",
        "md5crypt",
        "linux",
        Some(500),
        "$1$<salt>$<digest>",
    ),
    structured(
        "sha256crypt",
        "sha256crypt",
        "linux",
        Some(7400),
        "$5$[rounds=N$]<salt>$<digest>",
    ),
    structured(
        "yescrypt",
        "yescrypt",
        "linux",
        Some(36100),
        "$y$<params>$<salt>$<digest>",
    ),
    structured(
        "pbkdf2_sha1",
        "PBKDF2-HMAC-SHA1",
        "password_hashing",
        Some(12000),
        "sha1:<iterations>:<base64 salt>:<base64 digest>",
    ),
    structured(
        "pbkdf2_sha256",
        "PBKDF2-HMAC-SHA256",
        "password_hashing",
        Some(10900),
        "sha256:<iterations>:<base64 salt>:<base64 digest>",
    ),
    structured(
        "pbkdf2_sha512",
        "PBKDF2-HMAC-SHA512",
        "password_hashing",
        Some(12100),
        "sha512:<iterations>:<base64 salt>:<base64 digest>",
    ),
    structured(
        "django_pbkdf2_sha256",
        "Django (PBKDF2-SHA256)",
        "web",
        Some(10000),
        "pbkdf2_sha256$<iterations>$<salt>$<base64 digest>",
    ),
    structured(
        "django_sha1",
        "Django (SHA-1)",
        "web",
        Some(124),
        "sha1$<salt>$<hex digest>",
    ),
    structured(
        "drupal7",
        "Drupal 7",
        "web",
        Some(7900),
        "$S$<rounds><salt><hash>",
    ),
    structured("joomla", "Joomla", "web", Some(11), "<md5 hex>:<salt>"),
    // No native hashcat mode: the AQ blob is PBKDF2-HMAC-SHA512, which
    // hashcat cracks with mode 12100 after conversion to
    // `sha512:<iterations>:<base64 salt>:<base64 subkey>`.
    structured(
        "aspnet_identity_v3",
        "ASP.NET Identity V3",
        "web",
        Some(12100),
        "base64 string starting with AQ",
    ),
    structured(
        "scrypt",
        "scrypt",
        "password_hashing",
        Some(8900),
        "SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>",
    ),
    structured(
        "argon2id",
        "Argon2id",
        "password_hashing",
        Some(34000),
        "$argon2id$v=19$m=…,t=…,p=…$<salt>$<tag>",
    ),
    structured(
        "netntlmv1",
        "NetNTLMv1",
        "windows",
        Some(5500),
        "user::domain:<client challenge>:<response>:<challenge>",
    ),
    structured(
        "netntlmv2",
        "NetNTLMv2",
        "windows",
        Some(5600),
        "user::domain:<challenge>:<digest>:<blob>",
    ),
    structured(
        "krb5tgs",
        "Kerberos 5 TGS-REP (etype 23)",
        "windows",
        Some(13100),
        "$krb5tgs$23$*user$realm$spn*$checksum$edata2",
    ),
    structured(
        "krb5asrep",
        "Kerberos 5 AS-REP (etype 23)",
        "windows",
        Some(18200),
        "$krb5asrep$23$user@realm:checksum$edata2",
    ),
    structured(
        "wpa",
        "WPA/WPA2 (PMKID/EAPOL)",
        "wireless",
        Some(22000),
        "WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*…]",
    ),
];

/// Families in display order: `(name, label)`.
pub const FAMILIES: &[(&str, &str)] = &[
    ("common", "Common hashes"),
    ("salted", "Salted fast hashes"),
    ("password_hashing", "Password hashing (KDF)"),
    ("windows", "Windows"),
    ("linux", "Linux / Unix"),
    ("web", "Web applications"),
    ("wireless", "Wi-Fi"),
];

/// Shape-identification ambiguity groups by hex length.
pub const ALGORITHMS_BY_LENGTH: &[(usize, &[&str])] = &[
    (16, &["lm"]),
    (32, &["md5", "ntlm", "md4", "lm"]),
    (40, &["sha1", "ripemd160"]),
    (56, &["sha224", "sha512_224"]),
    (64, &["sha256", "sha512_256", "sha3_256"]),
    (96, &["sha384"]),
    (128, &["sha512", "sha3_512"]),
];

/// Self-contained formats recognized by their leading literal, in the order
/// the prefixes are tried (contracts/formats.md §3 Step 2).
pub const PREFIX_SIGNATURES: &[(&str, &str)] = &[
    ("$argon2id$", "argon2id"),
    ("$y$", "yescrypt"),
    ("$krb5tgs$", "krb5tgs"),
    ("$krb5asrep$", "krb5asrep"),
    ("WPA*", "wpa"),
    ("SCRYPT:", "scrypt"),
    ("pbkdf2_sha256$", "django_pbkdf2_sha256"),
    ("$S$", "drupal7"),
    ("$2", "bcrypt"),
    ("$6$", "sha512crypt"),
    ("$P$", "phpass"),
    ("$1$", "md5crypt"),
    ("$5$", "sha256crypt"),
];

/// Lookup a format by its registry identifier.
pub fn format_by_name(name: &str) -> Option<&'static Format> {
    FORMATS.iter().find(|f| f.name == name)
}

/// Compatible algorithms for a bare hex length, or `None` when unsupported.
pub fn ambiguity_for_length(len: usize) -> Option<&'static [&'static str]> {
    ALGORITHMS_BY_LENGTH
        .iter()
        .find(|(l, _)| *l == len)
        .map(|(_, group)| *group)
}

/// The registry format whose Phase 11 adaptive prefix matches `probe`, if any.
pub fn adaptive_by_prefix(probe: &str) -> Option<&'static Format> {
    FORMATS
        .iter()
        .find(|f| f.adaptive_prefix.is_some() && probe.starts_with(f.adaptive_prefix.unwrap()))
}

/// The format recognized by a Phase 12 prefix signature, if any.
pub fn prefix_signature(probe: &str) -> Option<&'static Format> {
    PREFIX_SIGNATURES
        .iter()
        .find(|(prefix, _)| probe.starts_with(prefix))
        .and_then(|(_, name)| format_by_name(name))
}

/// `salted_by_length` map content for `/api/formats`: salted format ids grouped
/// by their bare digest length.
pub fn salted_by_length() -> Vec<(usize, Vec<&'static str>)> {
    let mut out: Vec<(usize, Vec<&'static str>)> = Vec::new();
    for f in FORMATS {
        if f.is_salted() {
            let len = f.lengths[0];
            match out.iter_mut().find(|(l, _)| *l == len) {
                Some((_, ids)) => ids.push(f.name),
                None => out.push((len, vec![f.name])),
            }
        }
    }
    out
}

/// Registry order preserved: index of a format name, or `None`.
pub fn index_of(name: &str) -> Option<usize> {
    ALGORITHM_NAMES.iter().position(|n| *n == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_forty_three_formats_in_pinned_order() {
        assert_eq!(ALGORITHM_NAMES.len(), 43);
        assert_eq!(FORMATS.len(), 43);
        for f in FORMATS {
            assert_eq!(f.name, ALGORITHM_NAMES[index_of(f.name).unwrap()]);
        }
        assert_eq!(FORMATS[23].name, "sha3_256");
        assert_eq!(FORMATS[42].name, "wpa");
    }

    #[test]
    fn ambiguity_groups_match_python() {
        assert_eq!(ambiguity_for_length(16), Some(&["lm"][..]));
        assert_eq!(
            ambiguity_for_length(32),
            Some(&["md5", "ntlm", "md4", "lm"][..])
        );
        assert_eq!(ambiguity_for_length(40), Some(&["sha1", "ripemd160"][..]));
        assert_eq!(
            ambiguity_for_length(56),
            Some(&["sha224", "sha512_224"][..])
        );
        assert_eq!(
            ambiguity_for_length(64),
            Some(&["sha256", "sha512_256", "sha3_256"][..])
        );
        assert_eq!(ambiguity_for_length(96), Some(&["sha384"][..]));
        assert_eq!(ambiguity_for_length(128), Some(&["sha512", "sha3_512"][..]));
        assert_eq!(ambiguity_for_length(12), None);
    }

    #[test]
    fn salted_map_groups_by_base_length() {
        let map = salted_by_length();
        assert_eq!(map.len(), 4);
        assert_eq!(map[0], (32, vec!["md5_pass_salt", "md5_salt_pass"]));
        assert_eq!(map[1], (40, vec!["sha1_pass_salt", "sha1_salt_pass"]));
        assert_eq!(map[2], (64, vec!["sha256_pass_salt", "sha256_salt_pass"]));
        assert_eq!(map[3], (128, vec!["sha512_pass_salt", "sha512_salt_pass"]));
    }

    #[test]
    fn adaptive_prefixes_are_pinned() {
        assert_eq!(adaptive_by_prefix("$2ab$").map(|f| f.name), Some("bcrypt"));
        assert_eq!(
            adaptive_by_prefix("$6$salt").map(|f| f.name),
            Some("sha512crypt")
        );
        assert_eq!(adaptive_by_prefix("$P$Sx").map(|f| f.name), Some("phpass"));
        assert_eq!(adaptive_by_prefix("$5$salt"), None);
        assert_eq!(adaptive_by_prefix("deadbeef"), None);
    }

    #[test]
    fn prefix_signatures_are_ordered() {
        assert_eq!(
            prefix_signature("$argon2id$v=19$x").map(|f| f.name),
            Some("argon2id")
        );
        assert_eq!(
            prefix_signature("$y$j9T$x").map(|f| f.name),
            Some("yescrypt")
        );
        assert_eq!(
            prefix_signature("$krb5tgs$23$x").map(|f| f.name),
            Some("krb5tgs")
        );
        assert_eq!(
            prefix_signature("$krb5asrep$23$x").map(|f| f.name),
            Some("krb5asrep")
        );
        assert_eq!(prefix_signature("WPA*01*x").map(|f| f.name), Some("wpa"));
        assert_eq!(
            prefix_signature("SCRYPT:16:1:1:x").map(|f| f.name),
            Some("scrypt")
        );
        assert_eq!(
            prefix_signature("pbkdf2_sha256$1$x").map(|f| f.name),
            Some("django_pbkdf2_sha256")
        );
        assert_eq!(prefix_signature("$S$abc").map(|f| f.name), Some("drupal7"));
        assert_eq!(prefix_signature("$2b$12$x").map(|f| f.name), Some("bcrypt"));
        assert_eq!(
            prefix_signature("$6$salt").map(|f| f.name),
            Some("sha512crypt")
        );
        assert_eq!(prefix_signature("$P$Sx").map(|f| f.name), Some("phpass"));
        assert_eq!(
            prefix_signature("$1$salt").map(|f| f.name),
            Some("md5crypt")
        );
        assert_eq!(
            prefix_signature("$5$salt").map(|f| f.name),
            Some("sha256crypt")
        );
        assert_eq!(prefix_signature("deadbeef"), None);
    }

    #[test]
    fn catalog_metadata_is_pinned() {
        let sha3 = format_by_name("sha3_256").unwrap();
        assert_eq!(sha3.kind, Kind::Fast);
        assert_eq!(sha3.family, "common");
        assert_eq!(sha3.hashcat_mode, Some(17400));
        assert_eq!(sha3.syntax, "64 hexadecimal characters");

        let wpa = format_by_name("wpa").unwrap();
        assert_eq!(wpa.kind, Kind::Adaptive);
        assert_eq!(wpa.family, "wireless");
        assert_eq!(wpa.hashcat_mode, Some(22000));
        assert_eq!(
            wpa.syntax,
            "WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*…]"
        );

        assert_eq!(format_by_name("bcrypt").unwrap().family, "password_hashing");
        assert_eq!(format_by_name("md5_salt_pass").unwrap().family, "salted");
        assert_eq!(format_by_name("sha512_224").unwrap().hashcat_mode, None);
        assert_eq!(
            format_by_name("aspnet_identity_v3").unwrap().hashcat_mode,
            Some(12100)
        );
    }

    #[test]
    fn kinds_are_pinned() {
        assert_eq!(format_by_name("bcrypt").unwrap().kind, Kind::Adaptive);
        assert_eq!(format_by_name("argon2id").unwrap().kind, Kind::Adaptive);
        assert!(format_by_name("argon2id").unwrap().is_adaptive());
        assert_eq!(format_by_name("md5_salt_pass").unwrap().kind, Kind::Salted);
        assert_eq!(format_by_name("ripemd160").unwrap().kind, Kind::Fast);
        assert!(format_by_name("lm").unwrap().lengths.contains(&16));
        assert!(format_by_name("lm").unwrap().lengths.contains(&32));
        assert!(format_by_name("bcrypt").unwrap().lengths.is_empty());
    }
}
