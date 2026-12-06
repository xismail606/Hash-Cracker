# Contract: CLI surface — Phase 12 delta

Both CLIs (`hashcrack` and `hashcrack-rs`) keep the subcommands, flags, exit codes, and output structure pinned in `specs/003-rust-backend/contracts/cli.md`. Phase 12 changes only the items below, identically on both.

## `identify HASH`

- A string identified by **signature prefix or structure detector** prints, instead of the old first line:
  ```
  Hash signature: BCRYPT (full stored hash string)
  Compatible supported format: BCRYPT
  ```
  The second line is unchanged. This replaces the misleading `Hash shape: N hexadecimal characters.` that adaptive strings used to print (N was the whole string length).
- A **neighbour error** or a **malformed look-alike** prints `Invalid hash input: <message>` on stderr and exits 1, with the message text of `contracts/formats.md`.
- Bare hex output is unchanged, including the ambiguous-shape notice; the 64-hex notice now lists `sha256 or sha512_256 or sha3_256` and the 128-hex notice `sha512 or sha3_512`.

## `audit [HASH]`

- `--algorithm` choices are the 43 registry identifiers.
- A target in a new format is validated before the run: a parse failure prints `Invalid hash input: The hash value is not a valid {label} hash: {reason}.` and exits 1.
- `--salt` keeps its rule (required for salted formats, refused for every other format, including all new ones).
- With `--hashlist`, lines resolve by `contracts/formats.md` §6. `--algorithm` and `--salt` stay refused with hashlists. Per-target lines of `hashcrack audit --hashlist` print the stored string as written (case preserved).

## `benchmark`

Unchanged semantics. SHA3-256 and SHA3-512 join the default algorithm list (all non-adaptive formats); the 18 new adaptive formats are not benchmarked, like the existing adaptive ones.

## `history`, `export`, `serve`

Unchanged. A stored target of a new format is shown and exported as its full string.
