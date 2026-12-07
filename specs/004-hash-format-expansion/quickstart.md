# Quickstart: Hash Format Expansion (Phase 12) — end-to-end validation

Run from the repository root. `py` below is the project interpreter (`.venv/Scripts/python.exe` on Windows, `.venv/bin/python` elsewhere); `hashcrack-rs` is the built Rust binary (`rust/target/release/hashcrack-rs` after `cargo build --release` in `rust/`).

## 1. Test suites

```bash
py -m pytest -q                                   # Python backend (includes cross-backend parity when the Rust binary exists)
HASHCRACK_SLOW_VECTORS=1 py -m pytest -q          # adds the two expensive pure-Python vectors (Argon2id, yescrypt)
cd rust && cargo test                             # Rust backend
```

Expected: all pass. In the Windows validation environment for this round, the
normal run reported `1325 passed, 6 skipped`; with slow vectors enabled it
reported `1328 passed, 3 skipped`. The three slow-vector gates re-check the
official Argon2id and yescrypt examples - once in the shared fixture and once in
each package's own test; the remaining skip is the POSIX-only web test on
Windows.

## 2. Shared vectors

`tests/fixtures/hash_format_vectors.json` holds, per format, the example strings, verifying passwords, failing passwords, and invalid strings with their exact messages. Both suites read the same file — a verdict or message that differs between backends fails the parity test.

## 3. Identify the new formats (both CLIs)

```bash
hashcrack identify '$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD'
hashcrack-rs identify 'sha256:1000:NjI3MDM3:vVfavLQL9ZWjg8BUMq6/FB8FtpkIGWYk'
hashcrack identify '0UL5G37JOI0SX::6VB1IS0KA74:ebe1afa18b7fbfa6:aab8bf8675658dd2a939458a1077ba08:010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700'
hashcrack identify 'WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4*686173686361742d6573736964***'
hashcrack identify '$argon2i$...'                # → explicit "only Argon2id" message, exit 1
```

Expected: `Hash signature: <NAME> (full stored hash string)` then `Compatible supported format: <NAME>`; both CLIs print identical text.

## 4. Audit the official examples (Rust backend; fast)

With a wordlist that contains `hashcat` and `hashcat!`:

```bash
hashcrack-rs audit 'pbkdf2_sha256$10000$1135411628$bFYX62rfJobJ07VwrUMXfuffLfj2RDM2G6/BrTrUWkE=' --algorithm django_pbkdf2_sha256 --mode dictionary --wordlist words.txt --yes
hashcrack-rs audit '$S$C20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQRh' --mode dictionary --wordlist words.txt --yes
hashcrack-rs audit '$krb5asrep$23$user@domain.com:3e156ada591263b8aab0965f5aebd837$007497cb…' --mode dictionary --wordlist words.txt --yes
hashcrack-rs audit 'WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4*686173686361742d6573736964***' --mode dictionary --wordlist words.txt --yes
```

Expected: `MATCH` with `hashcat` for the first three and `hashcat!` for the WPA line. Repeat a few on the Python backend (`hashcrack`); Argon2id and yescrypt take much longer there (see §8).

## 5. Malformed targets

```bash
hashcrack audit '$krb5tgs$23$deadbeef$00' --mode dictionary --wordlist words.txt --yes
```

Expected: `Invalid hash input: The hash value is not a valid Kerberos 5 TGS-REP (etype 23) hash: the checksum must be 32 hexadecimal characters.` exit 1, identical on both CLIs.

## 6. Hashlist with mixed self-contained formats

A file with bare `$2b$…`, `$y$…`, `WPA*01*…`, `user::domain:…` lines plus `md5:<hex>` and a prefixed `pbkdf2_sha1:sha1:1000:…` line:

```bash
hashcrack-rs audit --hashlist mixed.txt --mode dictionary --wordlist words.txt --yes
```

Expected: one `Batch` record, `Targets   : k/n matched` with correct per-target lines, the same on both backends.

## 7. Dashboard

```bash
./serve.sh   # or serve.ps1 — choose either backend
```

Open http://127.0.0.1:8765. Paste `$1$38652870$DUjsu4TTlTsOe/xxZ05uf/` → identified as md5crypt; open the advanced format picker → formats grouped by family with a syntax hint; run a dictionary audit → match. `GET /api/formats` returns 43 `algorithms` and the 7 `families` from either backend.

## 8. Measured verification speeds

Recorded while validating this round (same machine, official examples):

| backend | Argon2id (m=65536, t=3, p=1) | yescrypt (N=4096, r=32) |
|---|---|---|
| Rust | 0.42s per verify (~2.4 candidates/s) | 0.10s per verify (~10 candidates/s) |
| Python (in-package) | 140.7s per verify (~0.007 candidates/s) | 17.9s per verify (~0.06 candidates/s) |

The Python numbers are expected to be minutes and tens of seconds respectively; they are documented in the README rather than hidden.
