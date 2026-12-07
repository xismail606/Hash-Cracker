# Contract: Hash-format catalog and input rules (Phase 12)

This contract is **additive** to `specs/003-rust-backend/contracts/api.md` (§formats, §identify) and `contracts/cli.md`; the Phase 11 files are left untouched and this file supersedes only the sections it names. Both backends MUST implement it byte-for-byte: same identifiers, same order, same messages.

## 1. Catalog order (43 entries)

The first 23 entries are the Phase 11 registry, unchanged. The 20 new entries follow in this order:

| # | name | label | kind | family | hashcat_mode |
|---|---|---|---|---|---|
| 24 | `sha3_256` | SHA3-256 | fast | common | 17400 |
| 25 | `sha3_512` | SHA3-512 | fast | common | 17600 |
| 26 | `md5crypt` | md5crypt | adaptive | linux | 500 |
| 27 | `sha256crypt` | sha256crypt | adaptive | linux | 7400 |
| 28 | `yescrypt` | yescrypt | adaptive | linux | 36100 |
| 29 | `pbkdf2_sha1` | PBKDF2-HMAC-SHA1 | adaptive | password_hashing | 12000 |
| 30 | `pbkdf2_sha256` | PBKDF2-HMAC-SHA256 | adaptive | password_hashing | 10900 |
| 31 | `pbkdf2_sha512` | PBKDF2-HMAC-SHA512 | adaptive | password_hashing | 12100 |
| 32 | `django_pbkdf2_sha256` | Django (PBKDF2-SHA256) | adaptive | web | 10000 |
| 33 | `django_sha1` | Django (SHA-1) | adaptive | web | 124 |
| 34 | `drupal7` | Drupal 7 | adaptive | web | 7900 |
| 35 | `joomla` | Joomla | adaptive | web | 11 |
| 36 | `aspnet_identity_v3` | ASP.NET Identity V3 | adaptive | web | 12100 |
| 37 | `scrypt` | scrypt | adaptive | password_hashing | 8900 |
| 38 | `argon2id` | Argon2id | adaptive | password_hashing | 34000 |
| 39 | `netntlmv1` | NetNTLMv1 | adaptive | windows | 5500 |
| 40 | `netntlmv2` | NetNTLMv2 | adaptive | windows | 5600 |
| 41 | `krb5tgs` | Kerberos 5 TGS-REP (etype 23) | adaptive | windows | 13100 |
| 42 | `krb5asrep` | Kerberos 5 AS-REP (etype 23) | adaptive | windows | 18200 |
| 43 | `wpa` | WPA/WPA2 (PMKID/EAPOL) | adaptive | wireless | 22000 |

`aspnet_identity_v3` has no native hashcat mode. Its payload is PBKDF2 with
the PRF stored inside the blob: the catalog reports the mode for the default
HMAC-SHA512 PRF, 12100 (hashcat 8.x: 40034), reached by converting the AQ blob
to `sha512:<iterations>:<base64 salt>:<base64 subkey>`. PRF 1 (HMAC-SHA256)
and PRF 0 (HMAC-SHA1) convert to `sha256:` / `sha1:` and use modes 10900 /
12000. `sha512_224` and `sha512_256` have no hashcat equivalent and stay
`null`.

Family and hashcat mode of the existing 23:

| name | family | hashcat_mode | | name | family | hashcat_mode |
|---|---|---|---|---|---|---|
| md5 | common | 0 | | md5_salt_pass | salted | 20 |
| sha256 | common | 1400 | | sha1_pass_salt | salted | 110 |
| ntlm | windows | 1000 | | sha1_salt_pass | salted | 120 |
| sha1 | common | 100 | | sha256_pass_salt | salted | 1410 |
| sha224 | common | 1300 | | sha256_salt_pass | salted | 1420 |
| sha384 | common | 10800 | | sha512_pass_salt | salted | 1710 |
| sha512 | common | 1700 | | sha512_salt_pass | salted | 1720 |
| md4 | common | 900 | | sha512_224 | common | `null` |
| lm | windows | 3000 | | sha512_256 | common | `null` |
| md5_pass_salt | salted | 10 | | ripemd160 | common | 600 |
| bcrypt | password_hashing | 3200 | | sha512crypt | linux | 1800 |
| phpass | web | 400 | | | | |

Families in display order, with their labels: `common` "Common hashes", `salted` "Salted fast hashes", `password_hashing` "Password hashing (KDF)", `windows` "Windows", `linux` "Linux / Unix", `web` "Web applications", `wireless` "Wi-Fi".

## 2. Syntax hints (the `syntax` field, registry order)

| name | syntax | name | syntax |
|---|---|---|---|
| md5 | 32 hexadecimal characters | md5_salt_pass | 32 hexadecimal characters + salt |
| sha256 | 64 hexadecimal characters | sha1_pass_salt | 40 hexadecimal characters + salt |
| ntlm | 32 hexadecimal characters | sha1_salt_pass | 40 hexadecimal characters + salt |
| sha1 | 40 hexadecimal characters | sha256_pass_salt | 64 hexadecimal characters + salt |
| sha224 | 56 hexadecimal characters | sha256_salt_pass | 64 hexadecimal characters + salt |
| sha384 | 96 hexadecimal characters | sha512_pass_salt | 128 hexadecimal characters + salt |
| sha512 | 128 hexadecimal characters | sha512_salt_pass | 128 hexadecimal characters + salt |
| md4 | 32 hexadecimal characters | sha512_224 | 56 hexadecimal characters |
| lm | 16 or 32 hexadecimal characters | sha512_256 | 64 hexadecimal characters |
| md5_pass_salt | 32 hexadecimal characters + salt | ripemd160 | 40 hexadecimal characters |
| bcrypt | $2… full stored hash | sha512crypt | $6$… full stored hash |
| phpass | $P$… full stored hash | sha3_256 | 64 hexadecimal characters |
| sha3_512 | 128 hexadecimal characters | md5crypt | $1$<salt>$<digest> |
| sha256crypt | $5$[rounds=N$]<salt>$<digest> | yescrypt | $y$<params>$<salt>$<digest> |
| pbkdf2_sha1 | sha1:<iterations>:<base64 salt>:<base64 digest> | pbkdf2_sha256 | sha256:<iterations>:<base64 salt>:<base64 digest> |
| pbkdf2_sha512 | sha512:<iterations>:<base64 salt>:<base64 digest> | django_pbkdf2_sha256 | pbkdf2_sha256$<iterations>$<salt>$<base64 digest> |
| django_sha1 | sha1$<salt>$<hex digest> | drupal7 | $S$<rounds><salt><hash> |
| joomla | <md5 hex>:<salt> | aspnet_identity_v3 | base64 string starting with AQ |
| scrypt | SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest> | argon2id | $argon2id$v=19$m=…,t=…,p=…$<salt>$<tag> |
| netntlmv1 | user::domain:<client challenge>:<response>:<challenge> | netntlmv2 | user::domain:<challenge>:<digest>:<blob> |
| krb5tgs | $krb5tgs$23$*user$realm$spn*$checksum$edata2 | krb5asrep | $krb5asrep$23$user@realm:checksum$edata2 |
| wpa | WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*…] | | |

## 3. Identification (`assess_hash`)

Let `t` be the submitted value with outer whitespace removed. Steps run in this order and stop at the first hit.

**Step 1 — neighbour errors (raise `HashInputError` with exactly this text):**

| trigger | message |
|---|---|
| `t` starts with `$argon2d$`, `$argon2i$`, or `$argon2` (any other variant) | `Only the Argon2id variant ($argon2id$) is supported.` |
| `t` starts with `$gy$` | `gost-yescrypt ($gy$) is not supported.` |
| `t` starts with `$krb5tgs$` or `$krb5asrep$` and the etype field (the text between the 2nd and 3rd `$`) is present and is not `23` | `Kerberos etype {etype} is not supported; only etype 23 is.` |
| `t` starts with `$krb5` and any other kind (`$krb5pa$`, `$krb5db$`, …) | `Only Kerberos 5 TGS-REP and AS-REP tickets (etype 23) are supported.` |

**Step 2 — prefix signatures (identified by prefix alone, no structural check):** first match in this order wins: `$argon2id$` → argon2id, `$y$` → yescrypt, `$krb5tgs$` → krb5tgs, `$krb5asrep$` → krb5asrep, `WPA*` → wpa, `SCRYPT:` → scrypt, `pbkdf2_sha256$` → django_pbkdf2_sha256, `$S$` → drupal7, `$2` → bcrypt, `$6$` → sha512crypt, `$P$` → phpass, `$1$` → md5crypt, `$5$` → sha256crypt. The result is `{compatible: [name], ambiguous: false, normalized: t}`.

**Step 3 — structure detectors (the strict parser is the detector).** A cheap pre-check routes the value to one parser; if that parser rejects it the error is the parser's own (§4), not a hex error.

| pre-check on `t` | parser tried |
|---|---|
| starts with `sha256:` | pbkdf2_sha256 |
| starts with `sha1:` | pbkdf2_sha1 |
| starts with `sha512:` | pbkdf2_sha512 |
| starts with `sha1$` | django_sha1 |
| contains `::` | netntlmv2; if it fails, netntlmv1; if both fail the netntlmv2 error is raised |
| 32 hex characters followed by `:` | joomla |
| starts with `AQ` | aspnet_identity_v3 |

A successful parse gives `{compatible: [name], ambiguous: false, normalized: t}`.

**Step 4 — bare hex.** Unchanged rules. The 64-hex group is now `sha256, sha512_256, sha3_256` (ambiguous) and the 128-hex group `sha512, sha3_512` (ambiguous). Every other group, the lowercase normalization, and the existing messages are unchanged.

**Explicit selection** (`select_algorithm(value, algorithm)`): for the 18 new adaptive formats the value is parsed strictly whatever it looks like; a parse failure raises `HashInputError` with `The hash value is not a valid {label} hash: {reason}.` and nothing is audited. With no explicit algorithm, Step 2/3's format is used. The behavior of the three existing adaptive formats (no structural check) is unchanged.

## 4. Per-format rules

Common vocabulary: `hex` means `[0-9a-fA-F]`; `itoa64` is `./0-9A-Za-z`; `crypt-b64` is itoa64 used without `=` padding; **standard base64** is `A-Za-z0-9+/` with mandatory correct `=` padding and no whitespace (canonical: re-encoding the decoded bytes reproduces the text); **unpadded base64** is the same alphabet with no `=`. Numbers appear in messages without separators (e.g. `1073741824`). A failed rule raises `The hash value is not a valid {label} hash: {reason}.` with the reason text listed.

### sha3_256, sha3_512 (fast)
Bare hex digests of 64 and 128 characters over the UTF-8 bytes of the candidate; hashlist- and benchmark-eligible like SHA-256.

### md5crypt
Shape: `$1$` + 1–8 crypt-b64 characters + `$` + 22 crypt-b64 characters, end to end.
Reason: `expected $1$<salt of 1-8 characters>$<22-character digest>`.
Verify: the crypt(3) md5crypt algorithm on the UTF-8 candidate.

### sha256crypt
Shape: `$5$` + optional `rounds=` + decimal + `$` + 0–16 crypt-b64 characters + `$` + 43 crypt-b64 characters, end to end.
Reason: `expected $5$[rounds=N$]<salt of up to 16 characters>$<43-character digest>`.
Verify: the crypt(3) sha256crypt algorithm, honoring a `rounds=` prefix.

### yescrypt
Shape: `$y$` + parameter string + `$` + crypt-b64 salt + `$` + crypt-b64 digest, decoded exactly like the yescrypt reference's `$y$` flavour. N a power of two, r ≥ 1, p ≥ 1, t ≥ 0, no NROM, salt 1–64 bytes, digest exactly 32 bytes, working set ≤ 1073741824 bytes, where the working set is the reference's allocation: `128 * N * r + 128 * r * p + 256 * r`, plus `12288 * p` for the s-boxes when the flags include RW (the default flags); classic scrypt flags (`$y$/`) and WORM take no s-boxes.
Reasons: `expected the shape $y$<params>$<salt>$<digest>` · `invalid parameter string` · `ROM (NROM) parameters are not supported` · `the salt must be 1-64 bytes` · `the digest must be 32 bytes` · `the salt or digest is not valid crypt base64` · `the parameters need {X} bytes of memory, above the 1073741824-byte limit`.
Verify: the yescrypt key derivation on the UTF-8 candidate.

### pbkdf2_sha1, pbkdf2_sha256, pbkdf2_sha512
Shape: algorithm name (`sha1`, `sha256`, `sha512` — the field must match the format) + `:` + decimal iterations + `:` + standard base64 salt + `:` + standard base64 digest; exactly four fields. Iterations 1–10000000; salt 1–64 bytes; digest 1–64 bytes.
Reasons: `expected the shape {alg}:<iterations>:<base64 salt>:<base64 digest>` · `the iteration count must be between 1 and 10000000` · `the salt must be 1-64 bytes` · `the digest must be 1-64 bytes` · `the salt or digest is not valid base64`.
Verify: `PBKDF2-HMAC-{alg}(UTF-8 candidate, salt, iterations, len(digest)) == digest`.

### django_pbkdf2_sha256
Shape: `pbkdf2_sha256$` + decimal iterations + `$` + salt + `$` + standard base64 digest; exactly four `$`-fields. Iterations 1–10000000; salt 1–64 characters without `$` or `:`; digest exactly 32 bytes.
Reasons: `expected the shape pbkdf2_sha256$<iterations>$<salt>$<base64 digest>` · `the iteration count must be between 1 and 10000000` · `the salt must be 1-64 characters` · `the digest must be 32 bytes` · `the digest is not valid base64`.
Verify: `PBKDF2-HMAC-SHA256(UTF-8 candidate, salt bytes, iterations, 32) == digest`.

### django_sha1
Shape: `sha1$` + salt + `$` + 40 hex characters; exactly three `$`-fields; salt 1–64 characters without `$` or `:`.
Reasons: `expected the shape sha1$<salt>$<40 hexadecimal characters>` · `the salt must be 1-64 characters` · `the digest must be 40 hexadecimal characters`.
Verify: `SHA-1(salt bytes || UTF-8 candidate)` equals the digest (case-insensitive).

### drupal7
Shape: `$S$` + one itoa64 character + 8 itoa64 characters (salt) + 43 itoa64 characters (hash); 55 characters in total. The first character's itoa64 index is log2 of the iteration count and must be ≤ 30.
Reasons: `expected the shape $S$<rounds><8-character salt><43-character hash>` · `the iteration character must encode at most 2**30 rounds`.
Verify: `h = SHA-512(salt || candidate)`, then `iterations` times `h = SHA-512(h || candidate)`; the first 43 characters of the little-endian itoa64 encoding of `h` must equal the stored hash.

### joomla
Shape: 32 hex characters + `:` + salt (1–64 characters, no `:`); exactly one `:`.
Reasons: `expected the shape <32 hexadecimal characters>:<salt>` · `the salt must be 1-64 characters`.
Verify: `MD5(candidate || salt)` equals the hex part (case-insensitive).

### aspnet_identity_v3
Shape: one standard base64 string. Decoded: byte 0 is the marker `0x01`; bytes 1–4 are the PRF as a big-endian uint32 (0 = HMAC-SHA1, 1 = HMAC-SHA256, 2 = HMAC-SHA512); bytes 5–8 the iteration count (big-endian uint32); bytes 9–12 the salt length (big-endian uint32); then the salt and the subkey. Iterations 1–10000000; salt ≥ 16 bytes; subkey ≥ 16 bytes; `13 + salt length + subkey length` equals the payload length.
Reasons: `expected a base64 string starting with AQ (the 0x01 format marker)` · `the payload is not valid base64` · `the format marker must be 0x01` · `the pseudo-random function must be 0 (HMAC-SHA1), 1 (HMAC-SHA256), or 2 (HMAC-SHA512)` · `the iteration count must be between 1 and 10000000` · `the salt must be at least 16 bytes` · `the subkey must be at least 16 bytes` · `the declared salt length does not fit the payload`.
Verify: `PBKDF2-HMAC-{prf}(candidate UTF-8 bytes, salt, iterations, len(subkey)) == subkey`.

### scrypt
Shape: `SCRYPT:` + decimal N + `:` + decimal r + `:` + decimal p + `:` + standard base64 salt + `:` + standard base64 digest; exactly six fields. N a power of two ≥ 2; r ≥ 1; p ≥ 1; salt 1–64 bytes; digest 1–64 bytes; the working set `128 * N * r + 128 * r * p + 256 * r` (V, B, and the two scratch blocks) ≤ 1073741824.
Reasons: `expected the shape SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>` · `N must be a power of two of at least 2` · `r and p must be at least 1` · `the salt must be 1-64 bytes` · `the digest must be 1-64 bytes` · `the salt or digest is not valid base64` · `the parameters need {X} bytes of memory, above the 1073741824-byte limit`.
Verify: scrypt(UTF-8 candidate, salt, N, r, p) of length `len(digest)`.

### argon2id
Shape: `$argon2id$` + `v=` (16 or 19) + `$` + `m=` memory KiB + `,t=` iterations + `,p=` parallelism, optionally followed by `,key=` or `,data=` (unpadded base64) + `$` + unpadded base64 salt + `$` + unpadded base64 tag; nothing after the tag. Iterations ≥ 1; parallelism 1–32; `4 * p * floor(m / (4 * p)) >= 8 * p`; salt ≥ 8 bytes; tag 4–64 bytes; `1024 * m` ≤ 1073741824.
Reasons: `expected the shape $argon2id$v=<version>$m=<m>,t=<t>,p=<p>$<salt>$<tag>` · `only the Argon2id variant is supported` · `the version must be 16 or 19` · `the iteration count must be at least 1` · `the parallelism must be between 1 and 32` · `the memory must be at least {8 * p} KiB` · `the salt must be at least 8 bytes` · `the tag must be 4-64 bytes` · `a base64 field is not valid` · `the memory {m} KiB is above the 1048576 KiB limit`.
Verify: Argon2id (RFC 9106) on the UTF-8 candidate.

### netntlmv1
Shape: six `:`-separated fields `user`, empty, `domain`, A, response, challenge. `user` 0–256 characters, `domain` 0–256 characters; A is 0–48 hex characters of even length; response exactly 48 hex characters; challenge exactly 16 hex characters.
Reasons: `expected the shape user::domain:<client challenge>:<48-hex response>:<16-hex challenge>` · `the username must be at most 256 characters and the domain at most 256 characters` · `the client challenge must be 0 or an even number of up to 48 hexadecimal characters` · `the response must be 48 hexadecimal characters` · `the challenge must be 16 hexadecimal characters`.
Verify: let `NT = MD4(UTF-16LE candidate)`, padded with five zero bytes to 21. The effective challenge is `MD5(challenge || A[:8])[:8]` when A is 48 hex characters and its bytes 8–23 are zero (the extended session security layout: 8 client-challenge bytes then 16 zero bytes), otherwise `challenge`. The response is `DES(k1, ch) || DES(k2, ch) || DES(k3, ch)` with the three DES keys taken from the 21-byte NT value seven bytes each (the same expansion the LM implementation uses).

### netntlmv2
Shape: six `:`-separated fields `user`, empty, `domain`, challenge, digest, blob. `user` 0–256 characters, `domain` 0–256 characters; challenge exactly 16 hex characters; digest exactly 32 hex characters; blob 2–2048 hex characters of even length.
Reasons: `expected the shape user::domain:<16-hex challenge>:<32-hex digest>:<hex blob>` · `the username must be at most 256 characters and the domain at most 256 characters` · `the challenge must be 16 hexadecimal characters` · `the digest must be 32 hexadecimal characters` · `the blob must be 2-2048 hexadecimal characters`.
Verify: `NT = MD4(UTF-16LE candidate)`; `key = HMAC-MD5(NT, UTF-16LE(ASCII-uppercase(user) + domain))`; `HMAC-MD5(key, challenge || blob)` equals the digest. The username is upper-cased byte-wise for ASCII only; everything is case-sensitive as written.

### krb5tgs
Accepted shapes (checksum 32 hex characters; edata2 64–16384 hex characters of even length):
- `$krb5tgs$23$*user$realm$spn*$checksum$edata2`
- `$krb5tgs$23$user$realm$checksum$edata2`
- `$krb5tgs$23$checksum$edata2`
- `$krb5tgs$spn:checksum$edata2`

Reasons: `expected one of the shapes $krb5tgs$23$*user$realm$spn*$checksum$edata2, $krb5tgs$23$user$realm$checksum$edata2, $krb5tgs$23$checksum$edata2, or $krb5tgs$spn:checksum$edata2` · `the checksum must be 32 hexadecimal characters` · `edata2 must be 64-16384 hexadecimal characters`.
Verify (etype 23, RC4-HMAC): `NT = MD4(UTF-16LE candidate)`; `k1 = HMAC-MD5(NT, 02 00 00 00)`; `k3 = HMAC-MD5(k1, checksum)`; `plaintext = RC4(k3, edata2)`; accepted iff `HMAC-MD5(k1, plaintext) == checksum`. `user`, `realm`, and `spn` are metadata only.

### krb5asrep
Accepted shapes (same checksum and edata2 rules):
- `$krb5asrep$23$user@realm:checksum$edata2`
- `$krb5asrep$user@realm:checksum$edata2`
- `$krb5asrep$23$user$realm$checksum$edata2`

Reasons: `expected one of the shapes $krb5asrep$23$user@realm:checksum$edata2, $krb5asrep$user@realm:checksum$edata2, or $krb5asrep$23$user$realm$checksum$edata2` · `the checksum must be 32 hexadecimal characters` · `edata2 must be 64-16384 hexadecimal characters`.
Verify: as krb5tgs with the key usage bytes `08 00 00 00`.

### wpa
Shape: `WPA*` + two-hex type + `*` + 32 hex (MIC or PMKID) + `*` + 12 hex (AP MAC) + `*` + 12 hex (station MAC) + `*` + even hex (ESSID, 1–32 bytes), then for type 02: `*` + 64 hex (ANonce) + `*` + even hex (EAPOL frame, 16–256 bytes) + `*` + two hex (message pair, may be empty). Type 01 lines carry three empty trailing fields and an optional message pair.
Reasons: `expected the shape WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*<anonce>*<eapol>*<message pair>]` · `802.11r Fast BSS Transition records (types 3 and 4) are not supported` · `AES-CMAC (key version 3) EAPOL records are not supported` · `the EAPOL key version must be 1 or 2` · `the ESSID must be 1-32 bytes` · `the EAPOL frame must be 16-256 bytes` · `the MAC addresses must be 12 hexadecimal characters each` · `the MIC or PMKID must be 32 hexadecimal characters` · `the ANonce must be 64 hexadecimal characters` · `the type must be 01 or 02`.
Verify: `PMK = PBKDF2-HMAC-SHA1(candidate, ESSID, 4096, 32)`.
- Type 01: `PMKID = HMAC-{SHA256 if message pair bit 0x02 else SHA1}(PMK, "PMK Name" || AP MAC || station MAC)[:16]`.
- Type 02: key version = bits 0–1 of the big-endian `key_info` at frame bytes 5–6; `frame nonce = frame[17:49]`. With message-pair low three bits 3 or 4 the frame nonce is the ANonce and the line's nonce is the SNonce, otherwise the line's nonce is the ANonce. `PTK = HMAC-SHA1(PMK, "Pairwise key expansion\0" || min(MACs) || max(MACs) || min(nonces) || max(nonces) || "\0")[:16]`. `MIC = HMAC-{MD5 | SHA1}(PTK, frame with bytes 81–96 zeroed)[:16]` must equal the stored MIC. A candidate whose UTF-8 length is outside 8–63 bytes never matches.

## 5. Resource allowances

| limit | value | applies to |
|---|---|---|
| key-derivation memory | 1073741824 bytes | scrypt, yescrypt, argon2id |
| Argon2id memory | 1048576 KiB | argon2id |
| iteration count | 10000000 | pbkdf2_*, django_pbkdf2_sha256, aspnet_identity_v3 |
| Drupal rounds | 2**30 | drupal7 |
| Kerberos edata2 | 16384 hex characters | krb5tgs, krb5asrep |
| NetNTLMv2 blob | 2048 hex characters | netntlmv2 |
| WPA EAPOL frame | 256 bytes | wpa |

## 6. Hashlist line resolution

Each non-empty, non-`#` line (stripped) is resolved by the first matching rule:

1. **Neighbour error** (§3 Step 1) → `Invalid hashlist: Hashlist line {n}: {message}`.
2. **Prefix signature** on the whole line (§3 Step 2) → that format, the whole line is the target. The new formats are validated strictly here (failure → `Invalid hashlist: Hashlist line {n}: The hash value is not a valid …`); bcrypt, sha512crypt, and phpass are taken as written, as in single-target mode.
3. **Structure detector** on the whole line (§3 Step 3) → that format, the whole line is the target.
4. **Explicit prefix**: the text before the first `:` is a format name → that format, the rest of the line is the target and is validated with `select_algorithm`. A salted format name is refused with the unchanged message `Hashlist line {n}: format {alg} is not supported in hashlists.`
5. **Bare hex**: `select_algorithm(line, None)` with the unchanged messages (ambiguous shapes refused).

Salted formats remain the only ones refused. Per-target `hash` values keep the line's exact case.
