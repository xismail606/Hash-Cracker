# Feature Specification: Hash Format Expansion (Phase 12)

**Feature Branch**: `004-hash-format-expansion` (speckit feature id; no git branch is created — all work stays in the working tree until the operator commits)

**Created**: 2026-12-06

**Status**: Implemented

**Input**: Operator request (2026-12-06): add the twenty hash formats that are missing from the tool, keep every existing format exactly as it is, and record the new work as **Phase 12** in a new spec folder without modifying the earlier plans and tasks.

## Purpose

At the start of Phase 12, the tool audited 23 hash formats. This round adds **20 formats** to the catalog (43 in total), including Linux shadow formats beyond sha512crypt, key-derivation functions, web-application password stores, Windows network-authentication material, and Wi-Fi handshakes. It uses hashcat-compatible input syntax where defined and extends multi-target hashlist auditing. The Python and Rust implementations share the format, identification, validation, and audit contracts. This is **Phase 12**, continuing the numbering established by Phase 11; its tasks are numbered from **T116**.

## User Scenarios & Testing

### User Story 1 — Audit the new formats (Priority: P1)

An operator has a stored hash in one of the 20 new formats — SHA3-256/512; md5crypt, sha256crypt, yescrypt; PBKDF2-HMAC-SHA1/256/512, Django PBKDF2-SHA256, Django SHA-1, Drupal 7, Joomla, ASP.NET Identity V3, scrypt, Argon2id; NetNTLMv1, NetNTLMv2, Kerberos 5 TGS-REP and AS-REP (etype 23); WPA/WPA2 — pastes it as the target, picks dictionary or brute-force mode, and runs the audit exactly as for any existing format. A malformed target is refused up front with a message that says what is wrong with it.

**Why this priority**: the formats themselves are the point of the round; everything else supports them.

**Independent test**: for every new format, feed its published example hash and a wordlist containing the published plaintext; the audit ends in `match` with that plaintext, and a wordlist without it ends in `no_match`.

**Acceptance Scenarios**:

1. **Given** the published example hash of any of the 20 formats, **When** a dictionary audit runs with a wordlist holding the published plaintext, **Then** the run ends `match` and reports that plaintext.
2. **Given** a string that looks like a supported format but is malformed (wrong digest length, invalid base64, inconsistent lengths), **When** the audit is submitted, **Then** it is rejected before any candidate work with a message naming the problem.
3. **Given** a parameter-heavy hash whose cost exceeds the tool's memory allowance, **When** it is submitted, **Then** it is rejected with a message stating the required memory and the limit.

---

### User Story 2 — Identify the new formats on sight (Priority: P1)

An operator pastes a hash into the dashboard's identify field or runs `identify` on the CLI. Self-contained formats — those that carry their salt and parameters inside the string — are recognized by their signature and reported as a single unambiguous format, on the dashboard and on both CLIs. Bare hexadecimal digests keep today's behavior; the only change is that the 64-hex and 128-hex shapes now list the SHA3 alternatives next to the existing ones.

**Why this priority**: identification is the first thing every operator does; a format that cannot be recognized is a format nobody finds.

**Independent test**: run identification on the published example of every new format; each returns exactly that format with `ambiguous: false`. Run it on the existing formats' examples; results are unchanged except for the two grown hex groups.

**Acceptance Scenarios**:

1. **Given** a `$y$…` string, **When** identification runs, **Then** yescrypt is reported as the only compatible format.
2. **Given** a 64-character hex digest, **When** identification runs, **Then** SHA-256, SHA-512/256, and SHA3-256 are listed and the shape is marked ambiguous.
3. **Given** a neighbouring string the tool does not support (for example an `$argon2i$` hash or a Kerberos etype 17 ticket), **When** identification runs, **Then** the response says explicitly that only the supported variant is handled.

---

### User Story 3 — Same behavior on both backends (Priority: P1)

The operator may run either backend. The new catalog, the identification results, the validation messages, and the audit outcomes are the same on both, and the 23 existing formats keep their identifiers, their order, and their behavior.

**Why this priority**: cross-backend parity is the standing promise of the tool; a format that behaves differently per backend would be a regression of that promise.

**Independent test**: run the same vectors and the same invalid inputs through both backends; every verdict and every message matches, and the existing format list is a prefix of the new one.

**Acceptance Scenarios**:

1. **Given** the shared format vectors, **When** each backend verifies them, **Then** both accept the same passwords and reject the same non-passwords.
2. **Given** the same malformed target, **When** each backend validates it, **Then** both print the same message.
3. **Given** the format catalog exposed to the dashboard, **When** either backend serves it, **Then** the first 23 entries are identical to the previous release and the 20 new entries follow in the documented order.

---

### User Story 4 — Hashlists containing the new formats (Priority: P2)

An operator holds many hashes at once — a shadow file, a dump of web-application password columns, a capture of handshakes. Hashlist mode now accepts every self-contained format: a line is matched to its format by signature, or prefixed explicitly with the format name. Salted formats that need a separate salt are still refused in hashlists, and bare ambiguous hex still needs the explicit prefix.

**Why this priority**: real audits are multi-target; without this, each new format would need one run per hash.

**Independent test**: a hashlist mixing fast formats and at least five self-contained formats, some bare and some prefixed, audits every target to the right result in one run.

**Acceptance Scenarios**:

1. **Given** a hashlist with bare `$2b$…`, `$y$…`, `WPA*…`, and `user::domain:…` lines, **When** a hashlist audit runs, **Then** each line is matched to its format and audited.
2. **Given** a hashlist line whose notation itself contains colons (PBKDF2, NetNTLMv2), **When** it is written with an explicit `name:` prefix, **Then** the prefix selects the format and the rest of the line is the target.
3. **Given** a hashlist line for a salted format, **When** the file is parsed, **Then** it is rejected with today's message, as before.

---

### User Story 5 — Finding and choosing a format (Priority: P2)

With 43 formats in the catalog, the dashboard and the CLI group them by family (common hashes, salted fast hashes, password hashing, Windows, Linux, web applications, Wi-Fi), show each format's input syntax, and state its hashcat mode number so the operator can cross-reference other tooling. The dashboard reads the catalog from the server; nothing is hard-coded twice.

**Why this priority**: a catalog this size is only usable if it is organized.

**Independent test**: open the dashboard against either backend and the format picker lists the families in order with every format under its family; the CLI's `--algorithm` help lists all 43 identifiers.

**Acceptance Scenarios**:

1. **Given** the dashboard, **When** the advanced format picker opens, **Then** formats are grouped by family and each shows its syntax hint.
2. **Given** the CLI, **When** `audit --help` runs, **Then** the `--algorithm` choices list all 43 identifiers.

---

### User Story 6 — Documentation that matches the tool (Priority: P3)

The README, the changelog, the dashboard's release-notes page, and the version number describe the 43-format catalog, including corrected hashcat mode numbers for the operator's reference list, and state plainly which formats are impractically slow on the Python backend.

**Why this priority**: documentation follows the working feature; it matters but it cannot lead.

**Independent test**: every format and mode number written in the README exists in the running tool, and the changelog entry lists the same 20 formats as the spec.

**Acceptance Scenarios**:

1. **Given** the README's format table, **When** each row is checked against the running catalog, **Then** every name and hashcat mode matches.
2. **Given** the changelog, **When** the Phase 12 entry is read, **Then** it names the 20 added formats, the hashlist change, and the deferred Argon2 accelerator.

### Edge Cases

- A string with a supported prefix but invalid structure (wrong number of fields, bad base64, a checksum that is not 32 hex characters) is rejected with a format-specific reason; nothing is audited against it.
- Neighbouring notations are refused explicitly instead of being mistaken for the supported one: `$argon2d$`/`$argon2i$`, Kerberos etypes other than 23 (`$krb5tgs$17$`, `$krb5tgs$18$`, …), gost-yescrypt `$gy$`, and WPA 802.11r records (types 3 and 4) or key version 3 (AES-CMAC).
- Key-derivation parameters larger than the 1 GiB memory allowance are refused before any allocation.
- Case-sensitive material keeps its case: usernames and domains in NetNTLMv2, realms in Kerberos, base64 payloads. The existing lower-casing applies only to bare hex digests.
- A hashlist line that begins with a format name but is itself a complete self-contained hash (for example a PBKDF2 line starting with `sha1:`) is resolved by its signature first; a bare ambiguous hex line still requires the `name:` prefix.
- Wordlist blank lines remain empty-string candidates; where a format forbids an empty or oversized secret (WPA passphrases are 8–63 bytes) such candidates never match and are still counted as attempts.
- Pause, resume, cancel, budget accounting, plaintext withholding, and encryption behave exactly as before for the new formats.
- Audit records written by earlier releases stay readable; the stored target is the full hash string, as for today's adaptive formats.
- Two SHA3 formats join existing hex shapes: 64 hex becomes a three-way ambiguity and 128 hex a two-way ambiguity; identification reports every member.

## Requirements

- **FR-301**: The tool MUST support the 20 formats listed in `contracts/formats.md` for dictionary and brute-force auditing, with the identifiers, labels, families, and input syntax pinned there.
- **FR-302**: The 23 existing formats MUST keep their identifiers, registry order, input rules, and behavior; the new formats are appended after them.
- **FR-303**: Identification MUST recognize every self-contained format by its signature and return it as a single compatible format; bare hex identification MUST list the SHA3 alternatives in the 64- and 128-character groups.
- **FR-304**: A target in a new format that does not parse MUST be rejected before any candidate work with a message that names the format and the problem.
- **FR-305**: Unsupported neighbouring notations (other Argon2 variants, other Kerberos etypes, gost-yescrypt, WPA 802.11r and AES-CMAC records) MUST produce an explicit "not supported" message rather than a generic one.
- **FR-306**: Hashlist mode MUST accept every self-contained format — the 18 new verify-only formats and the existing bcrypt, sha512crypt, and phpass — resolved per line by signature or by an explicit `name:` prefix; salted formats MUST remain rejected.
- **FR-307**: Both backends MUST expose the same 43-format catalog and MUST produce the same identification results, the same validation messages, and the same audit outcomes for identical inputs.
- **FR-308**: Every verification MUST follow the published construction for the format and MUST reproduce the published example vectors; both backends MUST be tested against a shared vector set.
- **FR-309**: Hashes whose key-derivation memory exceeds 1 GiB MUST be refused with a message giving the required memory and the limit.
- **FR-310**: The format catalog exposed to the dashboard MUST carry, for every format, its family, its hashcat mode number (where one exists), and an input-syntax hint; the dashboard MUST render its format choices from that catalog grouped by family.
- **FR-311**: The CLI MUST list all 43 identifiers as algorithm choices; `benchmark` MUST cover the two new fast formats and continue to skip verify-only formats.
- **FR-312**: The README, the changelog, the dashboard release-notes page, and the version number MUST describe the released catalog; hashcat mode numbers quoted in the documentation MUST be the verified ones recorded in `research.md`.
- **FR-313**: The Python backend MUST gain no new runtime dependency: Argon2id and yescrypt are implemented inside the package.
- **FR-314**: Both backends MUST ship automated tests covering the shared vectors, identification, validation messages, and hashlist parsing.
- **FR-315**: No git operation is part of this round's workflow; all work stays in the working tree.

### Key Entities

- **Hash format (catalog entry)**: identifier, label, kind (fast, salted, or verify-only), family, hashcat mode number or none, signature by which a pasted string is recognized, and an input-syntax hint.
- **Self-contained target**: the full stored hash string, including its embedded salt and parameters; it is the audit target and the value recorded in history.
- **Ambiguity group**: the set of bare-digest formats sharing one hex length; two groups grow in this round.
- **Hashlist line resolution**: the ordered rule that assigns each hashlist line to one format — signature first, then explicit prefix, then unambiguous bare hex.
- **Memory allowance**: the largest key-derivation working memory the tool will allocate.

## Success Criteria

- **SC-301**: Every one of the 43 formats audits its published example to the published plaintext on both backends, and a wrong candidate never matches.
- **SC-302**: Identification of each new format's example returns exactly that format; the existing formats' identification results are unchanged apart from the two grown hex groups.
- **SC-303**: A hashlist mixing fast formats and at least five self-contained formats, bare and prefixed, audits every target to the correct result in a single run on both backends.
- **SC-304**: The cross-backend parity suite passes: identical verdicts on the shared vectors and identical messages on identical invalid inputs.
- **SC-305**: Every format and hashcat mode number quoted in the README, the changelog, and the release-notes page matches the running catalog.
- **SC-306**: The Python suite and the Rust suite pass on Windows after the round.
- **SC-307**: Verification time for the published Argon2id and yescrypt examples is measured on each backend and recorded in `quickstart.md`.

## Assumptions

- Operator decisions of 2026-12-06: no existing format is removed; ASP.NET Identity V3 is included although hashcat has no native mode for it; hashlists accept self-contained formats; an optional Argon2 accelerator for the Python backend is deferred to a later round.
- Hashcat mode numbers were verified against the hashcat repository and wiki on 2026-12-06; the operator's list had three entries to correct (yescrypt is 36100, Django's SHA-1 mode is 124, and ASP.NET Identity V3 has no native mode). The numbers in `research.md` are authoritative for documentation.
- Input syntax follows hashcat wherever a hashcat mode exists; ASP.NET Identity V3 uses the framework's native base64 string.
- Operator decision of 2026-12-07: the catalog reports ASP.NET Identity V3 as hashcat mode 12100 (PBKDF2-HMAC-SHA512; hashcat 8.x: 40034), the mode for its default PRF, because a PRF-2 AQ blob converts losslessly to `sha512:<iterations>:<base64 salt>:<base64 subkey>`; PRF 1 and 0 convert to `sha256:` / `sha1:` and use modes 10900 / 12000. SHA-512/224 and SHA-512/256 remain `null`; there is still no native AQ mode.
- Kerberos support is etype 23 (RC4) only; WPA support is PSK records of types 1 and 2 with key versions 1 and 2, plus the SHA-256 PMKID variant; everything else in those families is out of scope.
- yescrypt follows the reference implementation for every `$y$` parameter set that does not need a ROM.
- The in-package Argon2id and yescrypt implementations are correct but slow by nature; the Rust backend is the practical choice for them. Their measured speeds are documented rather than hidden.
- The built dashboard is served identically by both backends; the catalog additions are additive, so the previous release's entries are unchanged.
