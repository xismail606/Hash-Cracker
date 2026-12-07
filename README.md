<!-- ===================== HEADER ===================== -->
<div align="center">
  <img 
    src="https://capsule-render.vercel.app/api?type=waving&color=gradient&text=Hash%20Cracker&height=140&section=header"
    alt="Hash Cracker Header"
    width="100%"
  />
</div>

# Hash Cracker

[![CI](https://github.com/xismail606/hash-cracker/actions/workflows/ci.yml/badge.svg)](https://github.com/xismail606/hash-cracker/actions/workflows/ci.yml)

An offline hash-cracking and password-auditing project with **two coexisting backends — Python and Rust**. It identifies supported hash formats, compares a target against either a supplied dictionary or a bounded brute-force search, provides both a CLI and local web dashboard, and stores audit results in SQLite. You choose which backend to install and which one serves the dashboard; both share the same audit history.

> **Project status: Implemented through Phase 12.** The Python and Rust backends support 43 formats, with shared format vectors and matching identification and audit behavior. See the [Phase 12 quickstart](specs/004-hash-format-expansion/quickstart.md) for validation commands and scenarios.

## Project Overview

The project demonstrates hash structure analysis, candidate generation, multiprocessing, CLI and web interface development, and local audit reporting. It is designed for authorized assessment of hashes and candidate inputs controlled by the operator. Hash checks run locally; the application does not attempt logins or contact remote targets.

Each backend provides the same audit features through its own engine and exposes them through the CLI and local dashboard:

- **Dictionary mode**: compare the target against each entry in a finite local wordlist, with optional mutation rules (leetspeak, digit suffixes, …).
- **Hashlist mode**: audit many targets (one per line in a hashlist file) against one candidate stream in a single pass.
- **Benchmark**: per-algorithm candidates/second on this machine (`benchmark` command).
- **Pause/resume** dashboard jobs, **ETA** display, CSV/JSON **export from the dashboard**, and an option to **withhold plaintext** or **encrypt it at rest** (passphrase-based).
- **Brute-force mode**: generate candidates from a selected character set and length range, stopping at a configured candidate budget.
- **Dashboard Auto-fit**: fills charset, length, and budget fields with a complete search space within the 10,000,000-candidate hard limit. It cannot infer the plaintext length; ambiguous algorithms still require a manual choice.

## Supported Hashes

| Algorithm         | Format                                          | Family          | hashcat | Shape                                    |
| ----------------- | ----------------------------------------------- | --------------- | ------- | ---------------------------------------- |
| md5               | MD5                                             | common          | 0       | 32 hexadecimal characters                |
| sha256            | SHA-256                                         | common          | 1400    | 64 hexadecimal characters                |
| ntlm              | NTLM                                            | windows         | 1000    | 32 hexadecimal characters                |
| sha1              | SHA-1                                           | common          | 100     | 40 hexadecimal characters                |
| sha224            | SHA-224                                         | common          | 1300    | 56 hexadecimal characters                |
| sha384            | SHA-384                                         | common          | 10800   | 96 hexadecimal characters                |
| sha512            | SHA-512                                         | common          | 1700    | 128 hexadecimal characters               |
| md4               | MD4                                             | common          | 900     | 32 hexadecimal characters                |
| lm                | LM                                              | windows         | 3000    | 16 or 32 hexadecimal characters          |
| md5_pass_salt     | md5($pass.$salt)                                | salted          | 10      | 32 hexadecimal characters + salt         |
| md5_salt_pass     | md5($salt.$pass)                                | salted          | 20      | 32 hexadecimal characters + salt         |
| sha1_pass_salt    | sha1($pass.$salt)                               | salted          | 110     | 40 hexadecimal characters + salt         |
| sha1_salt_pass    | sha1($salt.$pass)                               | salted          | 120     | 40 hexadecimal characters + salt         |
| sha256_pass_salt  | sha256($pass.$salt)                             | salted          | 1410    | 64 hexadecimal characters + salt         |
| sha256_salt_pass  | sha256($salt.$pass)                             | salted          | 1420    | 64 hexadecimal characters + salt         |
| sha512_pass_salt  | sha512($pass.$salt)                             | salted          | 1710    | 128 hexadecimal characters + salt        |
| sha512_salt_pass  | sha512($salt.$pass)                             | salted          | 1720    | 128 hexadecimal characters + salt        |
| sha512_224        | SHA-512/224                                     | common          | none    | 56 hexadecimal characters                |
| sha512_256        | SHA-512/256                                     | common          | none    | 64 hexadecimal characters                |
| ripemd160         | RIPEMD-160                                      | common          | 600     | 40 hexadecimal characters                |
| bcrypt            | bcrypt                                          | password_hashing| 3200    | $2… full stored hash string              |
| sha512crypt       | sha512crypt                                     | linux           | 1800    | $6$… full stored hash string             |
| phpass            | phpass                                          | web             | 400     | $P$… full stored hash string             |
| sha3_256          | SHA3-256                                        | common          | 17400   | 64 hexadecimal characters                |
| sha3_512          | SHA3-512                                        | common          | 17600   | 128 hexadecimal characters               |
| md5crypt          | md5crypt                                        | linux           | 500     | $1$<salt>$<digest>                       |
| sha256crypt       | sha256crypt                                     | linux           | 7400    | $5$[rounds=N$]<salt>$<digest>            |
| yescrypt          | yescrypt                                        | linux           | 36100   | $y$<params>$<salt>$<digest>              |
| pbkdf2_sha1       | PBKDF2-HMAC-SHA1                                | password_hashing| 12000   | sha1:<iterations>:<base64 salt>:<digest> |
| pbkdf2_sha256     | PBKDF2-HMAC-SHA256                              | password_hashing| 10900   | sha256:<iterations>:<base64 salt>:<digest> |
| pbkdf2_sha512     | PBKDF2-HMAC-SHA512                              | password_hashing| 12100   | sha512:<iterations>:<base64 salt>:<digest> |
| django_pbkdf2_sha256 | Django (PBKDF2-SHA256)                        | web             | 10000   | pbkdf2_sha256$<iterations>$<salt>$<digest> |
| django_sha1       | Django (SHA-1)                                  | web             | 124     | sha1$<salt>$<hex digest>                 |
| drupal7           | Drupal 7                                        | web             | 7900    | $S$<rounds><salt><hash>                  |
| joomla            | Joomla                                          | web             | 11      | <md5 hex>:<salt>                         |
| aspnet_identity_v3| ASP.NET Identity V3                             | web             | 12100   | base64 string starting with AQ           |
| scrypt            | scrypt                                          | password_hashing| 8900    | SCRYPT:<N>:<r>:<p>:<base64 salt>:<digest> |
| argon2id          | Argon2id                                        | password_hashing| 34000   | $argon2id$v=19$m=…,t=…,p=…$<salt>$<tag>   |
| netntlmv1         | NetNTLMv1                                       | windows         | 5500    | user::domain:<client challenge>:<response>:<challenge> |
| netntlmv2         | NetNTLMv2                                       | windows         | 5600    | user::domain:<challenge>:<digest>:<blob> |
| krb5tgs           | Kerberos 5 TGS-REP (etype 23)                   | windows         | 13100   | $krb5tgs$23$*user$realm$spn*$checksum$edata2 |
| krb5asrep         | Kerberos 5 AS-REP (etype 23)                    | windows         | 18200   | $krb5asrep$23$user@realm:checksum$edata2 |
| wpa               | WPA/WPA2 (PMKID/EAPOL)                          | wireless        | 22000   | WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*…] |

ASP.NET Identity V3 has no native hashcat mode. The catalog reports the PBKDF2 mode for its default PRF, HMAC-SHA512: 12100 (hashcat 8.x: 40034). The `AQ` blob stores its own PRF, and the conversion follows it - `sha512:<iterations>:<base64 salt>:<base64 subkey>` for PRF 2 (HMAC-SHA512), `sha256:...` for PRF 1 (mode 10900), and `sha1:...` for PRF 0 (mode 12000). SHA-512/224 and SHA-512/256 are different algorithms from SHA2-224/256 and have no hashcat mode at all: their table cell reads `none` and the dashboard labels them **Py/Rust only**, because hashcat cannot verify them and this tool's Python and Rust engines can.

Hash length and character structure help identify a format, but do not always prove the algorithm. MD5, NTLM, MD4, and the full 32-hex LM digest share the same 32-character hexadecimal shape. The tool reports all four and requires an explicit selection. NTLM uses Passlib's `nthash`; LM uses Passlib's `lmhash` — a 16-hex LM target compares only the first 8-byte DES block (matching hashcat mode 3000, identifying passwords by their first seven characters) while a 32-hex LM target compares both blocks (first fourteen characters). MD5, SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512 use Python's `hashlib`; MD4 reuses the pure-Python MD4 implementation from the NTLM fallback (validated against RFC 1320 test vectors). SHA3-256 and SHA3-512 use Python's `hashlib` `sha3_256`/`sha3_512` constructors. RIPEMD-160 is a dependency-free pure-Python implementation validated against the official test vectors.

Adaptive formats (bcrypt, sha512crypt, phpass) verify against the full stored hash string via Passlib and are extremely slow — keep their brute-force budgets small (the `benchmark` command reports real per-algorithm throughput).

Eight salted fast-hash formats are also supported (`md5($pass.$salt)`, `md5($salt.$pass)`, `sha1($pass.$salt)`, `sha1($salt.$pass)`, `sha256($pass.$salt)`, `sha256($salt.$pass)`, `sha512($pass.$salt)`, `sha512($salt.$pass)`) — pass the known salt with `--salt` (CLI) or the dashboard salt field.

### Phase 12 formats (usage guide)

The 20 Phase 12 formats carry their salt, cost, and parameters inside the target string itself, so no separate `--salt` is needed — pass the full stored hash as the target:

- **SHA3-256 / SHA3-512** — bare 64-/128-hex digests, hashcat modes 17400 / 17600.
- **md5crypt / sha256crypt** — `$1$<salt>$<digest>` and `$5$[rounds=N$]<salt>$<digest>` crypt(3) strings, hashcat modes 500 / 7400.
- **yescrypt** — `$y$<params>$<salt>$<digest>`, hashcat mode 36100.
- **PBKDF2-HMAC-SHA1/256/512** — `sha1|sha256|sha512:<iterations>:<base64 salt>:<base64 digest>`, hashcat modes 12000 / 10900 / 12100.
- **Django PBKDF2-SHA256 / SHA-1** — `pbkdf2_sha256$<iterations>$<salt>$<base64 digest>` (mode 10000) and `sha1$<salt>$<hex digest>` (mode 124).
- **Drupal 7** — `$S$<rounds><salt><hash>` (55 chars, mode 7900).
- **Joomla** — `<md5 hex>:<salt>` (mode 11).
- **ASP.NET Identity V3** — base64 blob starting with `AQ`; no native hashcat mode. The blob is PBKDF2 and stores its own PRF: PRF 2 (HMAC-SHA512) converts to `sha512:<iterations>:<base64 salt>:<base64 subkey>` for mode 12100 (8.x: 40034), PRF 1 (HMAC-SHA256) to `sha256:...` for mode 10900, and PRF 0 (HMAC-SHA1) to `sha1:...` for mode 12000.
- **scrypt** — `SCRYPT:<N>:<r>:<p>:<base64 salt>:<base64 digest>` (mode 8900).
- **Argon2id** — `$argon2id$v=19$m=…,t=…,p=…$<salt>$<tag>` (mode 34000).
- **NetNTLMv1 / NetNTLMv2** — `user::domain:…` challenge/response strings (modes 5500 / 5600).
- **Kerberos 5 TGS-REP / AS-REP** (etype 23) — `$krb5tgs$23$…` / `$krb5asrep$23$…` (modes 13100 / 18200).
- **WPA/WPA2 PMKID / EAPOL MIC** — `WPA*<type>*<mic>*<ap mac>*<station mac>*<essid>[*…]` (mode 22000).

**Python-backend speed note:** Argon2id and yescrypt use pure-Python implementations and can be very slow. In the measurements recorded in the [Phase 12 quickstart](specs/004-hash-format-expansion/quickstart.md), the official Argon2id example took about 141 seconds per verification and yescrypt took about 18 seconds. Use the Rust backend for these formats when available, and use `benchmark` to measure the parameters on your machine.

### Hashlist rules

Each non-empty, non-`#` line in a hashlist file is one target, resolved by the first matching rule:

1. **Neighbour error** — neighbouring notations the tool cannot audit are refused explicitly (`$argon2d$`/`$argon2i$` → only `$argon2id$` is supported; `$gy$` → gost-yescrypt is not supported; wrong Kerberos etype/kind → only etype 23 TGS-REP/AS-REP).
2. **Prefix signature** — the whole line is matched by its leading literal (`$argon2id$`, `$y$`, `$krb5tgs$`, `$krb5asrep$`, `WPA*`, `SCRYPT:`, `pbkdf2_sha256$`, `$S$`, `$2`, `$6$`, `$P$`, `$1$`, `$5$`). Self-contained formats are validated strictly; bcrypt/sha512crypt/phpass are taken as written.
3. **Structure detector** — `sha256:`/`sha1:`/`sha512:`/`sha1$` prefix, `::` (NetNTLM), 32-hex:` (Joomla), `AQ` prefix (ASP.NET).
4. **Explicit prefix** — `algorithm:hash` where `algorithm` is a fast format name; salted formats are refused with `format X is not supported in hashlists`.
5. **Bare hex** — `select_algorithm(line)`; ambiguous shapes (32-hex, 40-hex, 64-hex, 128-hex) require an explicit algorithm.

Salted formats remain the only ones refused in hashlists. Per-target `hash` values keep the line's exact case.

## Features in Scope

- Automatic structure-based hash assessment with explicit selection for ambiguous shapes.
- Dictionary and bounded brute-force candidate modes.
- Multiprocessing to use multiple CPU cores, with a user-visible worker limit from 1 through 8.
- Candidate progress, total attempts, elapsed time, worker count, match/no-match status, and recovered plaintext.
- Both a CLI and local web dashboard.
- SQLite history including successful `plaintext : hash` pairs, attempts, elapsed time, algorithm, mode, workers, status, and timestamp.
- CSV/JSON export of local audit history.
- Local-only web application and local-only input processing.

## Workload Limits and Safety

- Brute-force runs require an explicit character set and minimum/maximum lengths.
- The default candidate budget is 1,000,000; the hard maximum is 10,000,000 candidates per run.
- Worker count defaults to 4 and cannot exceed 8.
- Wordlist uploads through the web dashboard are limited to 256 MiB; the CLI can use a larger local file.
- The web application binds to `127.0.0.1`, and state-changing browser requests use same-origin/CSRF protection.
- Successful plaintext/hash pairs are saved to local SQLite because the project brief requires them. The operator receives a sensitive-data warning before a run.
- Only hashes and candidate inputs the operator is authorized to assess should be used. The project does not support login attempts, remote targets, or external data transfer.

## Technology Stack

| Technology                       | Role                                                                                                      |
| -------------------------------- | --------------------------------------------------------------------------------------------------------- |
| **Python 3.11+**                 | Hash analysis, audit engine, candidate processing, multiprocessing, CLI, Flask backend, and SQLite access |
| **`hashlib`**                    | MD5, SHA-1/224/256/384/512, SHA-512/224, and SHA-512/256 candidate hashing                                |
| **Passlib**                      | NTLM and LM candidate hashing; bcrypt, sha512crypt, and phpass verification                               |
| **Pure-Python MD4 / RIPEMD-160** | Dependency-free fallback implementations validated against official test vectors                          |
| **Flask**                        | Local web server and JSON API                                                                             |
| **Astro**                        | Build the dashboard as static assets                                                                      |
| **React**                        | Interactive hash, audit, progress, and result components                                                  |
| **JavaScript**                   | Browser-side API requests and progress updates                                                            |
| **Tailwind CSS**                 | Dashboard styling                                                                                         |
| **SQLite**                       | Local audit history and result reporting                                                                  |
| **Node.js/npm**                  | Frontend dependency installation and build                                                                |

### Go and Python

Go and Python can be used together, but the current plan does not use Go. Python already owns the core, CLI, and Flask server; adding a Go backend would introduce a second service and cross-language coordination without a requirement in the assignment.

## How the Application Works

1. The user submits a target hash through the CLI or dashboard.
2. The identifier checks its character structure and length, then lists compatible algorithms. If the shape is ambiguous, the user must select one.
3. The user chooses dictionary, brute-force, or hashlist mode and provides the mode-specific inputs.
4. The Python engine processes candidates with a bounded process pool, reporting progress and attempts.
5. Processing stops on a match, cancellation, or candidate budget.
6. SQLite records the run metadata. A successful run includes the recovered plaintext and target hash for reporting.

```mermaid
flowchart LR
    subgraph backends[Choose a backend at install and serve time]
        PY[Python backend<br>hashcrack CLI + Flask API]
        RS[Rust backend<br>hashcrack-rs CLI + axum API]
    end
    UI[Astro and React dashboard] --> PY
    UI --> RS
    PY --> CORE[Same REST contract<br>Same engine semantics]
    RS --> CORE
    CORE --> DICT[Local wordlist]
    CORE --> BF[Bounded brute-force generator]
    CORE --> DB[(Shared local SQLite history)]
```

## Usage Guide

Every command below works verbatim on both CLIs — `hashcrack` (Python) and `hashcrack-rs` (Rust) — against the same shared history.

After running the setup script on Windows or Linux, the `hashcrack` command
works from any directory. With a manual install, activate `.venv` first.
macOS users can run `.venv/bin/hashcrack` after installing into the venv.
Exit codes:
**0** success, **1** invalid input, **2** cancelled/interrupted, **3** storage
failure. Run `hashcrack --help` for the full option list.

To remove an installation, run `./uninstall.sh` on Linux/macOS or
`powershell -ExecutionPolicy Bypass -File .\uninstall.ps1` on Windows. The
script removes the launcher and installed dependencies after confirmation; it
keeps the project files and audit history in `~/.hash_cracker`.

Examples:

```bash
hashcrack identify 8743b52063cd84097a65d1633f5c74f5
hashcrack audit HASH --algorithm sha256 --mode brute-force --charset lower,digits --min-length 1 --max-length 4
```

The dashboard remains tied to the project: start it from the project folder
with `./serve.sh` on Linux/macOS or `.\serve.ps1` on Windows.

### 1. Identify a hash

```bash
hashcrack identify 8743b52063cd84097a65d1633f5c74f5
# → 32-hex shapes are ambiguous: MD5 / NTLM / MD4 / LM — choose explicitly
hashcrack identify 127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935  # 64-hex: SHA-256 or SHA-512/256
hashcrack identify b89eaac7e61417341b710b727768294d0e6a277b  # 40-hex: SHA-1 or RIPEMD-160
hashcrack identify 299bd128c1101fd6  # 16-hex: LM
hashcrack identify '$2a$05$...'  # prefix-recognized: bcrypt (any $2-prefixed string)
# every command below also works verbatim with the Rust CLI: hashcrack-rs identify ...
```

Supported shapes: LM (16 or 32), MD5/NTLM/MD4 (32, ambiguous), SHA-1/RIPEMD-160 (40,
ambiguous), SHA-224/SHA-512-224 (56, ambiguous), SHA-256/SHA-512-256 (64,
ambiguous), SHA-384 (96), SHA-512 (128). A 32-hex value is ambiguous between
MD5, NTLM, MD4, and the full 32-hex LM digest. Adaptive formats (bcrypt `$2…`,
sha512crypt `$6$…`, phpass `$P$…`) are recognized by prefix — the full stored
hash string is the target.

### 2. Dictionary audit (wordlist)

Create a local UTF-8 wordlist — one candidate per line — and audit a target
against it:

```bash
# words.txt contains: hashcat, password, 123456, ...
hashcrack audit 8743b52063cd84097a65d1633f5c74f5 \
    --algorithm md5 --mode dictionary --wordlist words.txt --workers 4
```

Behavior: only line endings are stripped; duplicates are attempted in order;
blank lines count as attempts; invalid UTF-8 bytes are replaced (never fatal).
A match prints the plaintext/hash pair and stores it in local SQLite after
the retention acknowledgement (`--yes` skips the interactive prompt,
`--no-store-plaintext` records the match without the plaintext).

### 3. Brute-force audit (bounded)

```bash
hashcrack audit 8743b52063cd84097a65d1633f5c74f5 \
    --algorithm md5 --mode brute-force \
    --charset lower,digits --min-length 1 --max-length 4 \
    --max-candidates 10000 --workers 4
```

- `--charset` accepts presets (`lower`, `upper`, `digits`, `symbols`) and
  literal text, comma-separated (e.g. `lower,digits` or `abc123`)
- Stops at a match, the budget (default 1,000,000; hard max 10,000,000), or
  Ctrl+C; a truncated space reports `budget_exhausted`
- Pick a realistic budget with `hashcrack benchmark`

In the dashboard, **Auto-fit** applies its recommendation to the controls: it
selects `lower,digits` (or `upper` for an identified LM target), sets minimum
length to 1, chooses the largest fully covered length range under the
10,000,000 hard cap, and sets the candidate budget to that range's full size.
It does not determine the target plaintext's actual length. If a hash shape
matches multiple algorithms, the algorithm remains unselected until you
choose one.

Brute force does not reverse a hash or consult a wordlist. It enumerates every
string formed from the selected character set, shortest length first, hashes
each candidate with the selected algorithm, and compares the result locally.
The candidates are processed by CPU worker processes. The search covers the
full selected length range only when it fits inside the candidate budget;
otherwise it stops at the budget. The number of possibilities grows
exponentially with the character-set size and maximum length.

### 4. Salted formats

```bash
hashcrack audit 3d83c8e717ff0e7ecfe187f088d69954 \
    --algorithm md5_pass_salt --salt 343141 \
    --mode dictionary --wordlist words.txt
```

Eight salted formats (hashcat modes 10/20/110/120/1410/1420/1710/1720) take
the known salt stored alongside the hash; `--salt` is required for them and
rejected for unsalted formats.

### 5. Hashlist — many targets, one pass

```text
# targets.txt — one per line; bare lines must resolve to exactly one format
# (32-hex and 64-hex shapes are ambiguous — always prefix them)
md5:8743b52063cd84097a65d1633f5c74f5
sha256:127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935
ntlm:b4b9b02e6f09a9bd760f388b67351e2b
```

```bash
hashcrack audit --hashlist targets.txt \
    --mode dictionary --wordlist words.txt
```

Each candidate is hashed once per distinct target algorithm and probed against
all targets; the CLI prints a per-target result table and history stores one
record per target plus a batch summary.

### 6. Rules — wordlist mutations

```bash
hashcrack audit a13b856f261e2a517ed184e777a6128a \
    --algorithm md5 --mode dictionary --wordlist words.txt \
    --rules append_digits_0_99
```

Presets: `capitalize`, `upper`, `lower`, `leetspeak`, `append_digits_0_99`,
`append_years`, `all`. The expanded stream (original word first, then
variants) respects the candidate budget exactly.

### 7. History and reports

```bash
hashcrack history                 # newest first
hashcrack history --limit 10
hashcrack export report.csv --format csv
hashcrack export report.json --format json
```

Successful matches include the plaintext/hash pair. Encrypted rows show
`<encrypted>` until `history --unlock` (or `--passphrase`) is provided.

### 8. Benchmark

```bash
hashcrack benchmark --seconds 1
```

Prints per-algorithm candidates/second on this machine to guide budget
choices (informational; never stored).

### 9. Dashboard

```bash
.\serve.ps1              # Windows; ./serve.sh on Linux/macOS
# both installed? the script asks: [1] Python [2] Rust (Enter=Python)
# .\serve.ps1 -Backend rust   /   ./serve.sh --backend rust   # skip the prompt
```

Open `http://127.0.0.1:8765`. The dashboard offers hash identification with
algorithm chips, salted-format selection with a salt field, hashlist upload,
both audit modes with mutation rules, workers 1–8, live progress with ETA,
pause/resume (single-target, hashlist, and rule-expanded runs), cancellation,
per-target result tables, audit history with CSV/JSON export and clear-all,
and a /changelog release-history page linked in the navbar.

A paused job is written next to the history database
(`<database dir>/paused_jobs/`) together with its uploaded wordlist, so it
survives a server restart and can still be resumed or cancelled afterwards.
Starting a new audit discards such a restored paused job. A run that is
executing at shutdown is not resumable — only jobs that reached `paused`
are. The encryption passphrase is never persisted; re-enter it after a
restart to read encrypted history rows.

> **Always open the dashboard through the Flask server** — the JSON API exists only there. The built page opened through any other server shows a "Flask backend not detected" banner instead of failing silently. For frontend development, start the Flask server first so `npm run dev`/`npm run preview` can proxy `/api` to port 8765.

JSON routes:

- `POST /api/identify` — assess a hash and return compatible algorithms.
- `GET /api/formats` — supported algorithms, labels, salted-format table, charset/rule presets, and worker/budget limits (the dashboard renders from this instead of its own copies).
- `POST /api/audits` — start a dictionary, brute-force, salted, or hashlist audit.
- `GET /api/audits/{job_id}` — retrieve progress, per-target results, and outcome.
- `POST /api/audits/{job_id}/pause` / `resume` — checkpoint and continue a job.
- `POST /api/audits/{job_id}/cancel` — cancel the active job (a paused job is finalized as cancelled and its persisted state is discarded).
- `GET /api/history` — list local audit records.
- `POST /api/history/clear` — permanently delete all local audit records.
- `POST /api/history/unlock` — provide the encryption passphrase.
- `GET /api/export?format=csv|json` — download the full history.
- `GET /api/session` — CSRF token for state-changing requests.

See the [CLI contract](specs/001-offline-password-audit/contracts/cli.md) and
[web contract](specs/001-offline-password-audit/contracts/web.md) for the full
contracts.

## Implementation Plan: Ten Phases

The work is organized into ten phases: the four required v1 phases from the
supplied student project guide (Phases 1–4), followed by six v2 expansion
phases (Phases 5–10). Every task across both plans is implemented and checked
off. The [v1 task plan](specs/001-offline-password-audit/tasks.md) contains
**33 tasks (T001–T033)** and the [v2 task plan](specs/002-feature-expansion/tasks.md)
contains **43 tasks (T034–T076)**, each mapped to files and dependencies.

### Phase 1: Hash Identification & Structure Analysis Module — T001–T007

| Task | Work                                                                                  |
| ---- | ------------------------------------------------------------------------------------- |
| T001 | Configure Python project metadata and Flask/Passlib dependencies.                     |
| T002 | Define supported formats, digest lengths, normalization, and candidate algorithms.    |
| T003 | Implement MD5/SHA-256 with `hashlib` and NTLM with Passlib.                           |
| T004 | Require explicit selection when one input shape matches multiple supported formats.   |
| T005 | Add the CLI `identify` command and input errors.                                      |
| T006 | Add the Flask JSON identification endpoint.                                           |
| T007 | Document supported hash shapes and the MD5/NTLM ambiguity in the interface contracts. |

### Phase 2: Multi-Threaded Dictionary & Brute-Force Cracking Engine — T008–T015

| Task | Work                                                                            |
| ---- | ------------------------------------------------------------------------------- |
| T008 | Stream wordlists and read them in bounded chunks.                               |
| T009 | Generate brute-force candidates from explicit character sets and length limits. |
| T010 | Implement a shared comparison worker for MD5, SHA-256, and NTLM.                |
| T011 | Add bounded multiprocessing, 1–8 workers, cancellation, and chunk scheduling.   |
| T012 | Enforce a 1,000,000 default candidate budget and 10,000,000 hard maximum.       |
| T013 | Track attempts, elapsed time, worker count, progress, state, and match.         |
| T014 | Add CLI arguments for modes and their inputs.                                   |
| T015 | Document input rules and synthetic validation cases.                            |

### Phase 3: CLI / Web Dashboard Interface — T016–T025

| Task | Work                                                                                                                       |
| ---- | -------------------------------------------------------------------------------------------------------------------------- |
| T016 | Connect CLI audits to the shared engine and print progress and results.                                                    |
| T017 | Warn and require acknowledgement before storing successful plaintext/hash pairs.                                           |
| T018 | Implement loopback-only Flask serving and CSRF protection.                                                                 |
| T019 | Add web job start, status, and cancellation routes.                                                                        |
| T020 | Validate wordlist upload limits and clean up temporary files.                                                              |
| T021 | Set up Astro, React, Tailwind, and frontend build scripts.                                                                 |
| T022 | Build dashboard controls for hash identification, algorithm ambiguity, mode, charset, limits, and workers.                 |
| T023 | Connect audit requests, progress polling, cancellation, plaintext/hash results, and the pre-run retention acknowledgement. |
| T024 | Style forms, progress, warnings, and results with Tailwind.                                                                |
| T025 | Build and package static frontend assets served by Flask; document local launch.                                           |

### Phase 4: Result Storage & Audit Logging — T026–T033

| Task | Work                                                                                        |
| ---- | ------------------------------------------------------------------------------------------- |
| T026 | Create SQLite schema and local connection handling.                                         |
| T027 | Save target hash, algorithm, mode, status, worker count, attempts, duration, and timestamp. |
| T028 | Save successful plaintext/hash pairs and show the sensitive-data warning.                   |
| T029 | Connect CLI terminal outcomes to SQLite.                                                    |
| T030 | Add history listing and CSV/JSON export.                                                    |
| T031 | Add dashboard history and successful result display.                                        |
| T032 | Document records, database location, exports, and retention warning.                        |
| T033 | Walk through the phase validation scenarios with synthetic data and refine the quickstart.  |

### Phase 5: Salted Fast Hashes — T034–T042 (v2)

| Task | Work                                                                                                   |
| ---- | ------------------------------------------------------------------------------------------------------ |
| T034 | Add the `SALTED_ALGORITHMS` registry (name → base digest, salt position) and salted-format validation. |
| T035 | Add position-aware salted digest adapters.                                                             |
| T036 | Pass the run salt through `run_audit` and the comparison worker.                                       |
| T037 | Add `--salt` to the audit command and wire it through CLI validation.                                  |
| T038 | Add the salt field to `POST /api/audits` and dashboard validation.                                     |
| T039 | Add the salt input to the dashboard form (shown for salted formats).                                   |
| T040 | Store the salt in `audit_runs` with an additive schema migration.                                      |
| T041 | Update the CLI and web contracts for salted formats.                                                   |
| T042 | Validate salted formats against hashcat example hashes and update the quickstart.                      |

### Phase 6: Hashlist Multi-Target Audits — T043–T051 (v2)

| Task | Work                                                                                                          |
| ---- | ------------------------------------------------------------------------------------------------------------- |
| T043 | Add hashlist parsing (`algorithm:hash` optional prefix, skip blanks and `#` comments, whole-file validation). |
| T044 | Implement the multi-target worker (targets dict keyed by digest, single hashing pass, per-target matches).    |
| T045 | Add `--hashlist PATH` to the audit command (mutually exclusive with a positional hash).                       |
| T046 | Add hashlist upload and per-target result tracking to the web API.                                            |
| T047 | Render the per-target results table (hash, algorithm, status, plaintext) in the dashboard.                    |
| T048 | Add the `audit_batches` table and per-target result rows with an additive migration.                          |
| T049 | Include batch results in CSV/JSON export.                                                                     |
| T050 | Update the CLI and web contracts for hashlist mode.                                                           |
| T051 | Validate the three-target synthetic scenario and update the quickstart.                                       |

### Phase 7: Rules & Mutations — T052–T057 (v2)

| Task | Work                                                                                                  |
| ---- | ----------------------------------------------------------------------------------------------------- |
| T052 | Create `rules.py` with the preset registry (capitalize, upper, lower, leetspeak, digit/year appends). |
| T053 | Wrap dictionary batch sources with rule expansion (budget counts expanded candidates).                |
| T054 | Add `--rules PRESET` to the audit command (dictionary mode).                                          |
| T055 | Add the rules preset select to the dashboard (dictionary mode).                                       |
| T056 | Document rule presets and budget semantics in the contracts.                                          |
| T057 | Validate the mutated-match scenario and update the quickstart.                                        |

### Phase 8: Tooling & UX — T058–T066 (v2)

| Task | Work                                                                                         |
| ---- | -------------------------------------------------------------------------------------------- |
| T058 | Create `benchmark.py` (wall-clock slice per algorithm) and the `benchmark` CLI command.      |
| T059 | Implement pause/resume (offset checkpoint, wordlist byte-position validation, pool release). |
| T060 | Add the pause and resume API routes.                                                         |
| T061 | Add the pause/resume button state machine in the dashboard.                                  |
| T062 | Add `GET /api/export?format=csv\|json` and dashboard download buttons.                       |
| T063 | Compute and display ETA (attempts/second × remaining) in CLI progress and the dashboard.     |
| T064 | Add the `--no-store-plaintext` CLI flag and dashboard checkbox (withheld marker in history). |
| T065 | Make Auto-fit LM-aware (upper-only alphabet suggestion when the identified algorithm is LM). |
| T066 | Update the CLI and web contracts for all phase-8 features.                                   |

### Phase 9: Security & Quality — T067–T073 (v2)

| Task | Work                                                                                                                                          |
| ---- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| T067 | Write `tests/test_algorithms.py` (shape mapping, ambiguity, normalization) and `tests/test_hashing.py` (RFC 1320 vectors + hashcat examples). |
| T068 | Write `tests/test_bruteforce.py` (charset resolution, budget boundaries) and `tests/test_candidates.py` (chunking, hashlist parsing).         |
| T069 | Write `tests/test_engine.py` — golden tests for attempt accounting.                                                                           |
| T070 | Write `tests/test_web.py` (Flask test client: session/CSRF, identify, audit, uploads, history, pause/resume, export).                         |
| T071 | Add the GitHub Actions CI workflow running pytest on Windows and Ubuntu, and the `pytest` dev dependency.                                     |
| T072 | Add optional at-rest encryption of stored plaintexts (Fernet, passphrase-derived key, unlock in CLI and dashboard).                           |
| T073 | Update the README and quickstart for the test suite, CI badge, and encryption mode.                                                           |

### Phase 10: Research — T074–T076 (v2, quarantined)

Research tasks landed only after hashcat-example validation and phase-9 test
coverage; rejected candidates are documented in the [v2 plan](specs/002-feature-expansion/plan.md).

| Task | Work                                                                                                            |
| ---- | --------------------------------------------------------------------------------------------------------------- |
| T074 | Research RIPEMD-160 (pure-Python implementation, 40-hex, adds ambiguity with SHA-1) — merged with validation.   |
| T075 | Research adaptive formats (bcrypt, sha512crypt, phpass via Passlib) with slow-format budget semantics — merged. |
| T076 | Research SHA-512/224 and SHA-512/256 (`hashlib.new` availability check) — merged.                               |

## Repository Layout (implemented)

```text
README.md
CHANGELOG.md
LICENSE.md
pyproject.toml
setup.ps1 / setup.sh          # one-command setup (Windows / Linux-macOS)
serve.ps1 / serve.sh          # dashboard launch shortcuts (ask: Python or Rust backend)
.github/workflows/ci.yml      # pytest (3 OS/Python legs), ruff lint, mypy typecheck, frontend lint/tests/build
rust/                         # Phase 11 Rust backend (Cargo workspace)
├── Cargo.toml
└── crates/
    ├── hc-core/              # engine: formats, hashing, candidates, rules, audits, benchmark
    ├── hc-history/           # shared SQLite store, Fernet encryption, exports, sidecar
    ├── hc-server/            # axum REST server (same contract as the Flask app)
    └── hc-cli/               # hashcrack-rs binary (same CLI surface as hashcrack)
src/hash_cracker/
├── __init__.py
├── __main__.py
├── algorithms.py             # format registry, shapes, salted/adaptive tables
├── hashing.py                # digest adapters (hashlib, Passlib, salted, MD4, RIPEMD-160)
├── ripemd160.py              # pure-Python RIPEMD-160 implementation
├── candidates.py             # wordlist streaming, chunks, hashlist parsing
├── bruteforce.py             # charset/length candidate generator
├── rules.py                  # mutation rule presets
├── benchmark.py              # per-algorithm throughput measurement
├── engine.py                 # multiprocessing audit engine, pause/resume
├── history.py                # SQLite history, exports, encryption
├── cli.py                    # argparse CLI (identify, audit, history, export, benchmark, serve)
├── web.py                    # loopback Flask JSON API + static serving
└── static/                   # Astro output served by Flask (gitignored, built by npm run build)
frontend/
├── package.json
├── astro.config.mjs
└── src/
    ├── layouts/Layout.astro
    ├── pages/
    │   ├── index.astro
    │   └── changelog.astro
    ├── data/changelog.js
    ├── components/
    │   ├── AuditDashboard.jsx
    │   ├── Navbar.jsx
    │   ├── Footer.jsx
    │   └── ParticleBackground.jsx
    └── styles/global.css
tests/                        # pytest suite
specs/
├── 001-offline-password-audit/
│   ├── spec.md
│   ├── plan.md
│   ├── research.md
│   ├── data-model.md
│   ├── quickstart.md
│   ├── tasks.md
│   ├── checklists/
│   └── contracts/
│       ├── cli.md
│       └── web.md
├── 002-feature-expansion/
│   ├── spec.md
│   ├── plan.md
│   └── tasks.md
└── 003-rust-backend/         # Phase 11 (Rust backend, local-only)
    ├── spec.md
    ├── plan.md
    ├── research.md
    ├── data-model.md
    ├── quickstart.md
    ├── tasks.md
    ├── checklists/
    └── contracts/
        ├── api.md
        ├── cli.md
        ├── storage.md
        └── installer.md
```

This layout is implemented; `static/` holds the Astro build output (gitignored) and is created by `npm run build`.

## Setup

Requirements: Python 3.11+, a modern browser, and internet access for the first setup. The setup scripts install the latest Node.js LTS release and npm automatically when the frontend toolchain is missing or too old (using nvm on Linux/macOS and winget on Windows). Windows may request administrator approval for winget; App Installer/winget must be available. Audit operations are designed to run offline. The application runs on **Windows, Linux, and macOS**.

### One-command setup (recommended)

Download the repository and run the setup script for your platform — it asks which backend to install (Python, Rust, or Both; bare Enter = Python), installs Python dependencies (with all extras), Node dependencies, and builds the dashboard:

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File .\setup.ps1
# .\setup.ps1 -Backend both      (python | rust | both; bare Enter = python)
```

```bash
# Linux / macOS / Git Bash
./setup.sh
# ./setup.sh --backend both      (python | rust | both; bare Enter = python)
```

Both scripts are idempotent (safe to re-run), install the frontend toolchain if needed, use the frontend lockfile for a repeatable install, and run the test suite at the end. They install user-local CLI launchers (`hashcrack` and, on Linux, `hashcrack-rs`) so the commands work from any directory without activating `.venv`; open a new terminal if setup added the launcher directory to PATH. If you only need the CLI/backend, `setup.ps1 -SkipFrontend` / `./setup.sh --skip-frontend` skips the frontend installation and build.

**Phase 11 — choose the backend at install time:** the scripts ask which backend to install — Python, Rust, or Both (bare Enter = Python). Pass `--backend python|rust|both` (`-Backend` on PowerShell) to skip the prompt. The Rust path provisions the rustup toolchain automatically when missing and builds the `hashcrack-rs` CLI and server from `rust/`; installing one backend never removes the other.

### Manual setup

#### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
Set-Location frontend
npm install
npm run build
Set-Location ..
```

Shortcut: `.\serve.ps1` starts the dashboard on the venv's interpreter without activating it (`.\serve.ps1 -Port 9000` chooses a port).

### Linux / macOS (bash)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
cd frontend && npm install && npm run build && cd ..
# optional Rust backend: install rustup (https://rustup.rs), then:
# cd rust && cargo build --release
```

Shortcut: `./serve.sh` starts the dashboard on the venv's interpreter without activating it (`./serve.sh 9000` chooses a port).

The canonical CLI command is `hashcrack` on all platforms. On Linux and Windows, setup makes it available from any directory; on macOS, use `.venv/bin/hashcrack` or activate `.venv` first. Use `./serve.sh` or `.\serve.ps1` from the project folder to start the dashboard. See the CLI contract for options and exit codes.

## Performance and Validation

The `benchmark` command measures per-algorithm candidates per second on the current machine so budgets can be sized accordingly. Brute-force search is bounded by its configured candidate budget. The pytest suite checks identification, shared format vectors, dictionary and brute-force matching, hashlists, rules, progress accounting, pause/resume (including restart recovery), export, plaintext withholding, encryption, history behavior, and Python↔Rust interop. The Rust workspace has its own `cargo test` suite, including the same format vectors.

## Current Status

- The specification, design documents, contracts, and both task plans are complete; all 33 v1 tasks and the v2 expansion tasks (T034–T076) are implemented and marked done in their `tasks.md` files.
- The Python package (`src/hash_cracker/`) provides hash identification (including salted, adaptive, RIPEMD-160, and SHA-512/224+/256 formats), dictionary/brute-force/hashlist auditing, mutation rules, multiprocessing, the benchmark command, pause/resume, the CLI, the Flask API, and SQLite history with optional at-rest encryption.
- The Astro/React/Tailwind dashboard builds into `src/hash_cracker/static/` and is served by the selected loopback backend; it adds pause/resume, ETA, CSV/JSON export, plaintext-withholding and encryption controls, and history unlock.
- Behavior is checked by the pytest suite (with a pytest-cov gate at 75%) running on Windows and Ubuntu via GitHub Actions CI, plus ruff, mypy type checking, frontend ESLint/Vitest, a frontend build job, and the Rust `cargo test` suite. Phase 12 adds shared format vectors for all 43 formats on both backends.

## License

The repository includes the [MIT License](LICENSE.md).

## Changelog

See [CHANGELOG.md](CHANGELOG.md) — or the clock icon in the dashboard navbar —
for the full release history (v1.0.0 initial release, v1.1.0 format expansion,
v2.0.0 feature expansion).

## Project Documents

- [Specification](specs/001-offline-password-audit/spec.md)
- [Implementation plan](specs/001-offline-password-audit/plan.md)
- [Technical decisions](specs/001-offline-password-audit/research.md)
- [Data model](specs/001-offline-password-audit/data-model.md)
- [v1 task plan (Phases 1–4)](specs/001-offline-password-audit/tasks.md)
- [Quickstart and validation scenarios](specs/001-offline-password-audit/quickstart.md)
- [CLI contract](specs/001-offline-password-audit/contracts/cli.md)
- [Web contract](specs/001-offline-password-audit/contracts/web.md)
- [DEPI deliverable pack](docs/README.md) — document index and pre-submission checklist

v2 expansion documents:

- [Specification](specs/002-feature-expansion/spec.md)
- [Implementation plan](specs/002-feature-expansion/plan.md)
- [Task breakdown (Phases 5–10)](specs/002-feature-expansion/tasks.md)

## Feature Expansion (v2) — Phases 5–10, Implemented

The v2 round planned in [specs/002-feature-expansion/](specs/002-feature-expansion/) is complete: salted fast-hash formats, hashlist multi-target audits, rule-based mutations, tooling/UX upgrades (benchmark, pause/resume, dashboard export, ETA, plaintext withholding), a pytest suite with CI, optional plaintext encryption at rest, and the researched formats (RIPEMD-160, adaptive bcrypt/sha512crypt/phpass, SHA-512/224 and SHA-512/256). See its [spec](specs/002-feature-expansion/spec.md), [plan](specs/002-feature-expansion/plan.md), and [task breakdown](specs/002-feature-expansion/tasks.md) (T034–T076).

## Maintenance Round (v3) — Implemented

The v3 round fixed nine defects found during a full review: hashlist audits honor the requested worker count; CSV/JSON exports include hashlist batch rows; paused jobs survive a server restart; the dashboard reads the format registries from `GET /api/formats` instead of duplicating them; CI covers Python 3.11–3.13, ruff, and the frontend build; pause/resume works for hashlist and rule-expanded runs; LM accepts the full 32-hex digest as well as the 16-hex first block; the engine's batch wait uses adaptive backoff instead of a fixed 0.1 s poll; and the documentation matches the implementation. See [CHANGELOG.md](CHANGELOG.md) for the itemized list.

## Rust Backend (Phase 11) — Implemented

The Phase 11 round planned in [specs/003-rust-backend/](specs/003-rust-backend/) adds a **second backend written in Rust alongside the Python one** — neither replaces the other; both install side by side and every entry point asks which one to use:

- **Setup**: `./setup.sh --backend python|rust|both` (or the interactive prompt; bare Enter keeps the Python default). The Rust path provisions the rustup toolchain when missing and builds `rust/target/release/hashcrack-rs`.
- **Serve**: `./serve.sh --backend rust` (or the interactive prompt) launches either backend on the same loopback port against the same built dashboard — the REST contract is byte-pinned in `specs/003-rust-backend/contracts/api.md`.
- **CLI**: `hashcrack-rs` mirrors `hashcrack` flag-for-flag (identify, audit, history, export, benchmark, serve) with the same exit codes and output sections.
- **Shared history**: both backends read and write the same SQLite audit store; records carry a `backend` attribution, CSV/JSON exports are byte-identical, and the scrypt+Fernet plaintext encryption unlocks across backends.
- **Parity**: all 43 formats, candidate-level attempt accounting, budget/pause/resume semantics, and hashlist rules match the Python engine; shared vectors and a pytest parity shim validate the seams.

See the [spec](specs/003-rust-backend/spec.md), [plan](specs/003-rust-backend/plan.md), [task breakdown](specs/003-rust-backend/tasks.md) (T077–T115), and the [quickstart](specs/003-rust-backend/quickstart.md).

  <!-- ===================== FOOTER ===================== -->
  <div align="center">
    <img 
      src="https://capsule-render.vercel.app/api?type=waving&color=gradient&height=100&section=footer"
      width="100%"
    />
  </div>
