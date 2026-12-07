# Tasks: Hash Format Expansion (Phase 12)

**Input**: Design documents from `/specs/004-hash-format-expansion/`

**Prerequisites**: plan.md (required), spec.md (required for user stories), research.md, data-model.md, contracts/ (formats, api, cli), quickstart.md

**Tests**: Included — FR-308 and FR-314 require a shared vector set and automated suites on both backends. Vector tests land with the code they cover.

**Organization**: Tasks are grouped by user story (US1–US6 from spec.md) so each story can be implemented and validated independently. Task numbering continues the project convention (v1 = T001–T033, v2 = T034–T076, Phase 11 = T077–T115) from **T116**.

**Constraint**: **No git operations anywhere in this round** (FR-315) — no branch, commit, or push steps exist in this plan; all work stays in the working tree. **Nothing in `specs/001`, `specs/002`, or `specs/003` is edited.**

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (US1–US6)
- Include exact file paths in descriptions

## Path Conventions

- Python backend: `src/hash_cracker/` (algorithms.py, structured.py, yescrypt.py, argon2.py, hashing.py, candidates.py, engine.py, cli.py, web.py)
- Rust workspace: `rust/` (crates `hc-core`, `hc-history`, `hc-server`, `hc-cli`)
- Frontend: `frontend/src/components/dashboard/IdentifyCard.jsx`
- Tests: `tests/` (pytest) and `rust/crates/*/tests/` (cargo); shared vectors `tests/fixtures/hash_format_vectors.json`
- Contract of record for every rule: `specs/004-hash-format-expansion/contracts/formats.md`

---

## Phase 12.1: Setup (Shared Infrastructure)

**Purpose**: Dependencies, the shared vector set, and the two in-package implementations everything else builds on

- [X] T116 Create `tests/fixtures/hash_format_vectors.json`: per new format the official example (password `hashcat`, or `hashcat!` for WPA), at least one extra low-cost example, failing passwords, and the invalid strings with their exact expected messages from contracts/formats.md §3–§4; include an `identification` block (input → expected compatible algorithms or error) and a `catalog` block (43 names, labels, kinds, families, modes, syntax)
- [X] T117 [P] Add workspace crates `sha3` 0.12, `pbkdf2` 0.13, `argon2` 0.6, `yescrypt` 0.1.0, `rc4` 0.2 to `rust/Cargo.toml` and to `rust/crates/hc-core/Cargo.toml`; make `cargo check` pass
- [X] T118 [P] Implement the in-package Argon2id (RFC 9106, PHC parsing per contracts/formats.md §4) in `src/hash_cracker/argon2.py` with `tests/test_argon2.py` (RFC test vector, version 0x10 vectors, round trips, rejections, the official hashcat example gated by `HASHCRACK_SLOW_VECTORS`)
- [X] T119 [P] Implement the in-package yescrypt (port of the BSD-2-Clause reference, `$y$` flavour per contracts/formats.md §4) in `src/hash_cracker/yescrypt.py` with the reference copyright notice retained, and `tests/test_yescrypt.py` (the 25 reference KAT lines, round trips, rejections, the official hashcat example gated by `HASHCRACK_SLOW_VECTORS`)

---

## Phase 12.2: Foundational (Blocking Prerequisites)

**Purpose**: The 43-entry catalog on both backends and the Python identification path

- [X] T120 Extend the Python registry in `src/hash_cracker/algorithms.py`: append the 20 identifiers in the contracts/formats.md §1 order with labels, `family`, `hashcat_mode`, and `syntax` for all 43; add `sha3_256` to the 64-hex and `sha3_512` to the 128-hex ambiguity group; add the `signature` flag to `HashAssessment`
- [X] T121 Implement Python identification in `src/hash_cracker/algorithms.py` per contracts/formats.md §3: neighbour errors, the ordered prefix table, the structure detectors (parser-as-detector with the pre-check table), strict validation of the 18 new adaptive formats in `select_algorithm`; update `tests/test_algorithms.py` (new signature cases, neighbour messages, the grown hex groups, existing cases unchanged)

### Implementation for Foundational
- Files: `src/hash_cracker/algorithms.py`, `tests/test_algorithms.py`, `rust/crates/hc-core/src/formats.rs`
- `is_adaptive()` must return True for the 18 new formats so the existing engine paths (no salt, full-string target) apply without further change.

---

## Phase 12.3: User Story 1 — Audit the new formats (Priority: P1) — MVP

**Goal**: every one of the 20 formats verifies correctly on both backends

**Independent Test**: the shared vectors pass — every example verifies its password and rejects the others on both backends, and every invalid string yields the contract message.

- [X] T122 [P] [US1] Implement PBKDF2-HMAC-SHA1/256/512, Django PBKDF2-SHA256, Django SHA-1, Drupal 7, Joomla, and ASP.NET Identity V3 (parse + verify + messages) in `src/hash_cracker/structured.py` with `tests/test_structured.py`
- [X] T123 [P] [US1] Implement scrypt, md5crypt, and sha256crypt (parse + verify + messages, 1 GiB memory allowance) in `src/hash_cracker/structured.py` with tests in `tests/test_structured.py`
- [X] T124 [P] [US1] Implement NetNTLMv1 (ESS rule), NetNTLMv2, Kerberos 5 TGS-REP and AS-REP etype 23, with an in-crate RC4, in `src/hash_cracker/structured.py` with tests in `tests/test_structured.py`
- [X] T125 [P] [US1] Implement WPA/WPA2 types 01 and 02 (PMKID + EAPOL, explicit refusals for 802.11r and AES-CMAC) in `src/hash_cracker/structured.py` with tests in `tests/test_structured.py`
- [X] T126 [US1] Wire the Python engine: `src/hash_cracker/hashing.py` gains the SHA3 digests and routes `verify_candidate` to the new modules (with a per-process parse cache), including the no-Passlib fallback; single-target dictionary and brute-force audits pass for every vector
- [X] T127 [P] [US1] Implement the Rust registry in `rust/crates/hc-core/src/formats.rs`: 43 `FORMATS` entries with family, hashcat mode, and syntax; update the pinned-order unit tests
- [X] T128 [P] [US1] Implement PBKDF2 ×3, Django ×2, Drupal 7, Joomla, ASP.NET, scrypt, md5crypt, sha256crypt, Argon2id, and yescrypt in `rust/crates/hc-core/src/` (new `kdf.rs` and `crypt.rs`) with the contract messages
- [X] T129 [P] [US1] Implement NetNTLMv1/v2 and Kerberos TGS-REP/AS-REP in `rust/crates/hc-core/src/windows.rs` (RC4 via the `rc4` crate, DES via the existing `des` crate) with the contract messages
- [X] T130 [P] [US1] Implement WPA types 01/02 in `rust/crates/hc-core/src/wpa.rs` with the contract messages
- [X] T131 [US1] Implement Rust identification in `rust/crates/hc-core/src/identify.rs` (neighbour errors, prefix table, detectors, strict validation) and route `adaptive.rs::verify_adaptive` to the new modules with a per-thread parse cache; extend `rust/crates/hc-core/tests/vectors.rs` to read the shared vector file with `include_str!`

---

## Phase 12.4: User Story 2 — Identify the new formats on sight (Priority: P1)

**Goal**: the dashboard and both CLIs identify every new format and refuse the neighbours explicitly

**Independent Test**: `/api/identify` and `identify` return the contract results for every entry of the vector file's `identification` block, on both backends.

- [X] T132 [US2] Expose the catalog in `src/hash_cracker/web.py` (`/api/formats` with `family`, `hashcat_mode`, `syntax`, and `families`; `/api/identify` signature/detector/neighbour results; `/api/audits` strict validation) and update `tests/test_web.py`
- [X] T133 [P] [US2] Mirror the same in the Rust server: `rust/crates/hc-server/src/routes.rs` (`/api/formats`) and `jobs.rs` (strict validation of new-format targets) and extend `rust/crates/hc-server/tests/api.rs`

---

## Phase 12.5: User Story 3 — Same behavior on both backends (Priority: P1)

**Goal**: cross-backend parity proven on identical inputs

**Independent Test**: `tests/test_rust_parity.py` passes: identical verdicts for every vector, identical messages for every invalid string, identical catalog (names, labels, kinds, families, modes, syntax) and identical identification results.

- [X] T134 [US3] Extend `tests/test_rust_parity.py` with the shared vectors: a verdict test (verify + reject per format), a message test (invalid strings), a catalog-parity test (`hashcrack-rs` format registry vs. the Python registry), and an identification test

---

## Phase 12.6: User Story 4 — Hashlists containing the new formats (Priority: P2)

**Goal**: hashlist mode audits every self-contained format in one run

**Independent Test**: a mixed hashlist (fast formats, bare and prefixed self-contained lines) audits to the right per-target results on both backends; salted names and ambiguous bare hex are still refused with the unchanged messages.

- [X] T135 [US4] Implement the line-resolution rule of contracts/formats.md §6 in `src/hash_cracker/candidates.py` and add verify-only targets to the hashlist worker in `src/hash_cracker/engine.py` (per-candidate verify against unmatched self-contained targets, early exit, pause/resume unchanged); update `tests/test_candidates.py` and `tests/test_engine.py`
- [X] T136 [US4] Mirror both in Rust: `rust/crates/hc-core/src/candidates.rs` and `engine.rs`, with tests

---

## Phase 12.7: User Story 5 — Finding and choosing a format (Priority: P2)

**Goal**: grouped, syntax-hinted format choice in the dashboard and the CLIs

**Independent Test**: the dashboard's advanced picker lists the seven families with every format under its family and shows the syntax hint; `audit --help` lists 43 choices; `identify` prints `Hash signature: …` for signature formats on both CLIs.

- [X] T137 [US5] Change the `identify` wording for signature formats in `src/hash_cracker/cli.py` (contracts/cli.md) and add its test to `tests/test_cli.py`
- [X] T138 [P] [US5] Mirror the `identify` wording in the Rust CLI (`rust/crates/hc-cli/src/`)
- [X] T139 [US5] Generalize the dashboard's advanced format select in `frontend/src/components/dashboard/IdentifyCard.jsx` into a family-grouped picker with the syntax hint, rendered from `/api/formats`; update `frontend/src/components/AuditDashboard.test.jsx`; rebuild the static bundle

---

## Phase 12.8: User Story 6 — Documentation that matches the tool (Priority: P3)

**Goal**: README, changelog, release-notes page, and version describe the released catalog

**Independent Test**: every format and mode number quoted in the docs matches the running catalog; the version is 3.2.0 on every surface.

- [X] T140 [US6] Update `README.md` (43-format table with families and verified hashcat modes, usage guide for the new notations, hashlist rules, Python-backend speed note for Argon2id/yescrypt), `CHANGELOG.md` (Phase 12 entry: Added / Changed / Fixed / Tests), and `frontend/src/data/changelog.js`
- [X] T141 [US6] Bump the version to 3.2.0 on all surfaces (`pyproject.toml`, `src/hash_cracker/__init__.py`, `frontend/package.json`, `rust/Cargo.toml`) and rebuild the release binaries

---

## Phase 12.9: Polish & Cross-Cutting Concerns (delivery hygiene)

**Purpose**: Guards, full verification, and the recorded measurements

- [X] T142 Run the guard skills on the produced code, tests, and docs (clean-code-guard, test-guard, docs-guard) and fix every finding
- [X] T143 Full verification sweep: `pytest` (plus `HASHCRACK_SLOW_VECTORS=1`), `cargo test`, `cargo clippy`, `cargo fmt --check`, frontend `lint` and `test`, the `quickstart.md` scenarios on both backends; record the measured Argon2id/yescrypt speeds in `quickstart.md` §8
- [X] T144 Post-release correction (2026-12-07): report ASP.NET Identity V3 as hashcat mode 12100 (PBKDF2-HMAC-SHA512 equivalent; hashcat 8.x: 40034) in both registries, the shared fixture, the README/CHANGELOG/release notes, and the Phase 12 contracts; record the conversion rationale in `research.md` and `spec.md`
- [X] T145 Post-release polish (2026-12-07): surface "no hashcat mode" instead of a silent dash — README table cells read `none` for `sha512_224`/`sha512_256` with the Python/Rust-only note, and the dashboard format picker renders a **Py/Rust only** badge when `hashcat_mode` is `null` (test added)
- [X] T146 Guard-fix pass (2026-12-07): correct the two stale "no hashcat mode" comments, document the ASP.NET PRF caveat (PRF 2 → 12100, PRF 1/0 → 10900/12000) across README/CHANGELOG/contracts/research/spec, parametrize the parity reject/message tests per format, cover the ETA guard branches, and fix the review nits (test name, README wording, quickstart slow-gate count, `updateEta` length, JSX consistency, readiness diagnostics)

---

## Dependencies & Execution Order

### Phase Dependencies

- Phase 12.1 (Setup): independent of everything; T116 and T117 block later phases (vectors and crates)
- Phase 12.2 (Foundational): T120 → T121; T121 blocks every Python story task
- Phase 12.3 (US1): T127 blocks T128–T131; T122–T126 depend on T121 (registry) and T118/T119 for the Argon2id/yescrypt arms
- Phase 12.4 (US2): after 12.2 (Python) and T131 (Rust identification)
- Phase 12.5 (US3): after US1 and US2
- Phase 12.6 (US4): after T126 (Python dispatch) and T131 (Rust dispatch)
- Phase 12.7 (US5): after 12.2 / 12.4
- Phase 12.8 (US6): last, after everything it documents
- Phase 12.9 (Polish): last

### User Story Dependencies

- US1 (audit) needs the foundational registry and the two in-package implementations.
- US2 (identify) needs the Python and Rust identification paths.
- US3 (parity) needs US1 + US2.
- US4 (hashlists) needs the US1 dispatch on both backends.
- US5 (choice) needs the catalog on both backends.
- US6 (docs) needs all previous stories.

### Within Each Story
Tests first where the file already exists (extend), then implementation, then integration.

### Parallel Opportunities
- T118 ∥ T119 ∥ T117 (different files, no shared state)
- T122 ∥ T123 ∥ T124 ∥ T125 (one module, distinct sections — merge in order)
- T128 ∥ T129 ∥ T130 (distinct Rust modules)
- T133 ∥ T138 (Rust server vs Rust CLI); T139 ∥ T137 (frontend vs Python CLI)

## Parallel Example: Phase 12.1

```
T116 (vectors) ──┐
T117 (crates)  ──┼──> all independent, start together
T118 (argon2)  ──┤
T119 (yescrypt)──┘
```

## Implementation Strategy

### MVP First (US1 + US2 on one backend, then mirrored)
1. Phase 12.1 + 12.2 → vectors, crates, registry, Python identification
2. Phase 12.3 Python arms (T122–T126) → **STOP and VALIDATE**: every vector passes on Python
3. Phase 12.3 Rust arms (T127–T131) → **STOP and VALIDATE**: the same vectors pass on Rust
4. Phase 12.4 → API/CLI identification on both → Phase 12.5 parity green

### Incremental Delivery
1. Vectors + registry + identification
2. US1 on Python, then on Rust → US2 → US3 (parity green)
3. US4 hashlists → US5 picker and wording → US6 docs and version → Polish

### Notes
- [P] tasks = different files, no dependencies
- [Story] label maps task to spec user story for traceability
- **No git operations at any step** (FR-315)
- **Never edit `specs/001`, `specs/002`, `specs/003`** — this round's contract deltas live in `specs/004-hash-format-expansion/contracts/`
- Any vector that fails is reported, never skipped without a stated reason
