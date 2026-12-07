# Contract: Web API — Phase 12 delta

This file records only what Phase 12 changes. Everything not named here is exactly as pinned in `specs/003-rust-backend/contracts/api.md` (status codes, CSRF, static serving, job control, history, export). Both backends serve the same contract.

## GET /api/formats → 200

```json
{
  "algorithms": [
    {"name": "md5", "label": "MD5", "kind": "fast", "family": "common", "hashcat_mode": 0, "syntax": "32 hexadecimal characters"},
    "... 43 entries in the registry order of contracts/formats.md §1 ...",
    {"name": "aspnet_identity_v3", "label": "ASP.NET Identity V3", "kind": "adaptive", "family": "web", "hashcat_mode": 12100, "syntax": "base64 string starting with AQ"}
  ],
  "labels": {"md5": "MD5", "...": "43 entries ..."},
  "families": [
    {"name": "common", "label": "Common hashes"},
    {"name": "salted", "label": "Salted fast hashes"},
    {"name": "password_hashing", "label": "Password hashing (KDF)"},
    {"name": "windows", "label": "Windows"},
    {"name": "linux", "label": "Linux / Unix"},
    {"name": "web", "label": "Web applications"},
    {"name": "wireless", "label": "Wi-Fi"}
  ],
  "salted_by_length": {"32": ["md5_pass_salt", "md5_salt_pass"], "40": ["sha1_pass_salt", "sha1_salt_pass"], "64": ["sha256_pass_salt", "sha256_salt_pass"], "128": ["sha512_pass_salt", "sha512_salt_pass"]},
  "charset_presets": ["unchanged"],
  "rules_presets": ["unchanged"],
  "max_workers": 8, "default_workers": 4,
  "hard_max_candidates": 10000000, "default_budget": 1000000
}
```

- `algorithms` grows from 23 to 43 entries; the first 23 keep their `name`, `label`, and `kind` and gain the three new keys. `hashcat_mode` is an integer or `null`. `aspnet_identity_v3` reports `12100`, the generic PBKDF2 mode for its default HMAC-SHA512 PRF: its AQ blob has no native hashcat mode and must first be converted to `sha512:<iterations>:<base64 salt>:<base64 subkey>` (PRF 1 and 0 convert to `sha256:` / `sha1:` and use modes 10900 / 12000). `sha512_224` and `sha512_256` remain `null`.
- `families` is new and lists the seven families in display order. Every format's `family` is one of them.
- Key order inside each algorithm object: `name`, `label`, `kind`, `family`, `hashcat_mode`, `syntax` (Python builds dicts in this order; the Rust serializer must emit the same order).

## POST /api/identify (CSRF-exempt)

Body and the non-adaptive behavior are unchanged. Additions:

- **Signature prefix** (contracts/formats.md §3 Step 2) → 200 `{"valid": true, "submitted": <trimmed>, "normalized": <trimmed>, "compatible_algorithms": ["<one>"], "ambiguous": false}`. Applies to the 13 prefix formats (the three existing ones plus argon2id, yescrypt, krb5tgs, krb5asrep, wpa, scrypt, django_pbkdf2_sha256, drupal7, md5crypt, sha256crypt).
- **Structure detector** (Step 3) → the same 200 shape for pbkdf2_sha1/256/512, django_sha1, joomla, netntlmv1, netntlmv2, aspnet_identity_v3.
- **Neighbour error** (Step 1) → 400 `{"error": "<exact message from contracts/formats.md>", "valid": false}`.
- **Malformed look-alike** (a Step 3 pre-check matched but the parser rejected) → 400 `{"error": "The hash value is not a valid {label} hash: {reason}.", "valid": false}`.
- **64 hex** → `["sha256", "sha512_256", "sha3_256"]`, `ambiguous: true`. **128 hex** → `["sha512", "sha3_512"]`, `ambiguous: true`. The other groups and the `Unsupported hash shape` message are unchanged.

## POST /api/audits (multipart/form-data, CSRF)

- `algorithm`: one of the 43 identifiers. The unchanged error lists all 43.
- `hash` in one of the 18 new adaptive formats is parsed strictly before the job is accepted; a parse failure → 400 `{"error": "The hash value is not a valid {label} hash: {reason}."}`. `salt` stays "required iff a salted algorithm".
- `hashlist` parsing follows contracts/formats.md §6: self-contained formats are accepted (bare by signature or detector, or with a `name:` prefix); salted formats and ambiguous bare hex are still refused. Any failure keeps the wrapper `400 "Invalid hashlist: <reason>"` with `Hashlist line {n}: …` reasons.
- Everything else (single job, 409, pause/resume/cancel, result shapes, per-target records) is unchanged. A per-target `hash` for a self-contained format is the full stored string.

## History and export

Unchanged shape. `target_hash` holds the full hash string for the new formats, as it does for bcrypt today; `salt` is `null` for them.
