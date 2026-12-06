# Implementation Plan: Hash Format Expansion (Phase 12)

**Branch**: none — working tree only (no git operations this round, per the operator's standing practice) | **Date**: 2026-12-06 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/004-hash-format-expansion/spec.md`

## Summary

Add 20 hash formats to the tool's catalog on both backends at once (43 total): SHA3-256/512; md5crypt, sha256crypt, yescrypt; PBKDF2-HMAC-SHA1/256/512, Django PBKDF2-SHA256, Django SHA-1, Drupal 7, Joomla, ASP.NET Identity V3, scrypt, Argon2id; NetNTLMv1, NetNTLMv2, Kerberos 5 TGS-REP and AS-REP (etype 23); WPA/WPA2. The 23 existing formats stay byte-for-byte as they are; the new ones are appended. Self-contained formats are recognized by signature (prefix table plus strict-parser detectors), malformed targets are refused with format-specific messages, and hashlist mode now accepts every self-contained format. Input syntax is hashcat-compatible wherever hashcat defines a mode. The Python backend gains no new dependency (Argon2id and yescrypt are in-package implementations); the Rust backend adds five crates on its existing digest line. Phase 12 continues the established numbering: tasks run from **T116**.

## Technical Context

**Language/Version**: Python 3.11+ (existing package, standard library + passlib); Rust stable, edition 2021 (existing workspace).

**Primary Dependencies**: Python — `hashlib` (sha3, pbkdf2_hmac, scrypt, hmac), `passlib` md5_crypt/sha256_crypt (already required), in-crate RC4, in-package `argon2.py` and `yescrypt.py` (ports of the public references). Rust — new crates `sha3` 0.12, `pbkdf2` 0.13, `argon2` 0.6, `yescrypt` 0.1.0, `rc4` 0.2 (all on the workspace's digest 0.11 wave); existing `scrypt`, `sha-crypt`, `des`, `hmac`, `md-5`, `sha1`, `sha2`, `base64`.

**Storage**: unchanged — the shared SQLite store, paused-job sidecar, and export shapes of Phase 11. Self-contained targets are stored as their full string in `target_hash`, as bcrypt is today.

**Testing**: pytest with one shared vector file (`tests/fixtures/hash_format_vectors.json`), the cross-backend parity shim (`tests/test_rust_parity.py`), `cargo test` per crate with the same vector file compiled in via `include_str!`. Expensive pure-Python vectors run under `HASHCRACK_SLOW_VECTORS=1`.

**Target Platform**: Windows and Linux/macOS (Git Bash) — unchanged.

**Project Type**: CLI + local web service with two coexisting backends (existing).

**Performance Goals**: no regression on the 23 existing formats; verification speed for the official Argon2id and yescrypt examples measured per backend and recorded in `quickstart.md` (SC-307).

**Constraints**: exact cross-backend parity (catalog, identification, messages, outcomes); existing 23 formats unchanged; hashcat-compatible input syntax; offline tool; loopback-only server; existing budget/worker/upload limits; key-derivation memory ≤ 1 GiB and iterations ≤ 10,000,000; no new Python runtime dependency; no git operations.

**Scale/Scope**: 43 formats (20 new), 7 families, 13 prefix signatures, 7 structure detectors, 4 neighbour-error messages, 1 new vector file, 2 in-package implementations, 5 new Rust crates, 1 dashboard component change.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

The project constitution file is the unfilled Spec Kit template (no ratified principles). Gates therefore fall back to the project's established working practices (documented in the v1/v2/Phase 11 plans and the operator's standing instructions):

- **Test-first**: every format lands with its official example vectors before engine integration; one vector file feeds both backends so parity is tested, not assumed. PASS.
- **Safety boundaries unchanged**: local-only processing, loopback-only dashboard, bounded candidate work, honest identification, retention warning — all preserved. New: explicit refusals for unsupported neighbouring notations and a hard 1 GiB memory allowance so a hostile parameter string cannot exhaust memory. PASS.
- **No git operations** (standing operator instruction; FR-315): branch creation skipped; all artifacts in the working tree. Documented deviation from the default speckit flow. PASS.
- **Operator decisions honored**: nothing removed; ASP.NET Identity V3 included; hashlists accept self-contained formats; the Argon2 accelerator is deferred. PASS.
- **Guard skills**: clean-code-guard, test-guard, docs-guard run on the produced code/tests/docs during implementation. PASS.

Post-Phase-1 re-check: the design stays additive — catalog entries appended, API keys added, one CLI wording fix applied uniformly to both CLIs. The one intentional behavior change beyond "add formats" (hashlist mode accepting the three existing adaptive formats) is recorded in `research.md` D8 and follows from the operator's hashlist decision. PASS.

## Project Structure

### Documentation (this feature)

```text
specs/004-hash-format-expansion/
├── plan.md              # This file ($speckit-plan command output)
├── research.md          # Phase 0 output: mode numbers, constructions, crates, decisions
├── data-model.md        # Phase 1 output: catalog entry, ParsedTarget, line resolution
├── quickstart.md        # Phase 1 output: end-to-end validation guide
├── contracts/           # Phase 1 output
│   ├── formats.md       # THE catalog contract: order, labels, signatures, rules, messages
│   ├── api.md           # delta on the Phase 11 REST contract
│   └── cli.md           # delta on the Phase 11 CLI contract
└── tasks.md             # Phase 2 output ($speckit-tasks command)
```

### Source Code (repository root)

```text
src/hash_cracker/
├── algorithms.py        # MODIFIED — registry (+20), families, signatures, assess/select
├── structured.py        # NEW — parse/verify for the 16 formats that need no port
├── yescrypt.py          # NEW — in-package yescrypt (port of the BSD reference)
├── argon2.py            # NEW — in-package Argon2id (RFC 9106)
├── hashing.py           # MODIFIED — dispatch to the new formats, sha3 digests
├── candidates.py        # MODIFIED — hashlist line resolution
├── engine.py            # MODIFIED — verify-only targets in the hashlist worker
├── cli.py               # MODIFIED — identify wording for signature formats
└── web.py               # MODIFIED — /api/formats metadata
rust/                    # MODIFIED (5 crates added to the workspace)
├── Cargo.toml
└── crates/
    ├── hc-core/src/     # formats.rs, identify.rs, hashing.rs, adaptive.rs (+ new modules), candidates.rs, engine.rs
    ├── hc-cli/src/      # identify wording
    └── hc-server/src/   # routes.rs (/api/formats), jobs.rs (hashlist rules)
frontend/src/components/dashboard/IdentifyCard.jsx   # MODIFIED — grouped advanced picker + syntax hint
tests/
├── fixtures/hash_format_vectors.json                # NEW — shared by both backends
├── test_structured.py, test_yescrypt.py, test_argon2.py   # NEW
└── test_algorithms.py, test_candidates.py, test_engine.py, test_web.py, test_rust_parity.py   # MODIFIED
README.md, CHANGELOG.md, frontend/src/data/changelog.js, version files        # MODIFIED
```

**Structure Decision**: each new format family lives in one module per backend, mirroring how `hashing.py`/`hashing.rs` and `adaptive.rs` already split digest adapters from verify-only formats. `contracts/formats.md` is the single source both backends implement from; nothing is derived from one backend's code, so parity is enforced by the shared vector file rather than by copying.

## Complexity Tracking

> No constitution violations. The one intentional deviation — skipping git branch creation — is the operator's standing instruction, not a design complexity.
