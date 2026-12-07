# Data Model: Hash Format Expansion (Phase 12)

No storage schema changes. The round adds catalog metadata, one new value type (a parsed self-contained target), and one new resolution rule. The audit store, the paused-job sidecar, and the export shapes are exactly those of `specs/003-rust-backend/data-model.md`.

## Entities

### HashFormat (catalog entry; exists in both backends, pinned byte-for-byte)

| field | type | rule |
|---|---|---|
| `name` | string | registry identifier; unique; 43 entries in the order of `contracts/formats.md` §1 |
| `label` | string | display label |
| `kind` | `fast` \| `salted` \| `adaptive` | `fast` = bare digest; `salted` = digest + separate salt; `adaptive` = verify-only, full string is the target |
| `family` | string | one of the seven families |
| `hashcat_mode` | integer \| null | verified hashcat mode number, or the generic mode the target converts to; `null` where hashcat has no equivalent |
| `syntax` | string | operator-facing input hint |
| (internal) `lengths` | list of int | bare-digest lengths; empty for `adaptive` |
| (internal) `signature` | prefix \| detector \| none | how a pasted string is recognized |
| (internal) `hashlist` | bool | fast and adaptive formats yes; salted no |

The first 23 entries are the Phase 11 registry with unchanged `name`, `label`, `kind`, `lengths`, and position; they only gain `family`, `hashcat_mode`, and `syntax`.

### Family

`name` (identifier) and `label`. Seven in display order: common, salted, password_hashing, windows, linux, web, wireless.

### ParsedTarget (in memory only, never persisted)

The result of strictly parsing a self-contained target. One variant per format family:

| variant | fields |
|---|---|
| Crypt (md5crypt, sha256crypt) | the stored string (delegated to the crypt implementation) |
| Yescrypt | N, r, p, t, flags, salt, digest |
| PBKDF2 | prf, iterations, salt, digest |
| DjangoPBKDF2 / Drupal7 / Joomla / DjangoSHA1 | salt, digest (and iterations for the first two) |
| ASP.NET | prf, iterations, salt, subkey |
| Scrypt | N, r, p, salt, digest |
| Argon2id | memory, iterations, parallelism, version, salt, tag, key, data |
| NetNTLMv1 | effective challenge (8 bytes), response (24 bytes) |
| NetNTLMv2 | NTLMv2 key input (user + domain), server challenge, blob, digest |
| Kerberos | usage bytes (4), checksum (16), edata2 |
| WPA | type, ESSID, MACs, PMKID or (ANonce, SNonce, frame, key version, message pair), MIC |

A `ParsedTarget` is created once per target string and cached per process (keyed by the exact string) so verification never re-parses per candidate.

### AmbiguityGroup

Hex length → ordered format names. Two groups change: `64 → (sha256, sha512_256, sha3_256)` and `128 → (sha512, sha3_512)`.

### HashlistLineResolution

The ordered rule of `contracts/formats.md` §6 producing, per line, `{id, algorithm, hash, line}` where `hash` keeps the line's exact case for self-contained formats and is the lower-cased digest for bare hex.

## Validation rules (parity-critical)

- Catalog order, labels, families, hashcat modes, and syntax strings are identical on both backends (checked by the parity suite).
- `ParsedTarget` construction follows `contracts/formats.md` §4 for every field, limit, and message text.
- The memory allowance (1073741824 bytes) and the iteration cap (10000000) are shared constants.
- A self-contained target never carries a salt; passing one is an error with the existing message.

## State transitions

No new states. Audit run states (`validating, running, paused, match, no_match, cancelled, budget_exhausted, interrupted, storage_error`) and per-target statuses (`match, no_match, paused`) apply unchanged. A malformed target is rejected in `validating`/up front, exactly like an invalid bare hash today.
