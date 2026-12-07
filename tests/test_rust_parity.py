"""Cross-backend parity tests: Python <--> Rust share one history store.

The Phase 11 tests exercise the promise that both backends read and write the
same database with byte-compatible exports and encryption. The Phase 12 tests
drive the built Rust binary against the same shared vector fixture the Python
backend is pinned to (``tests/fixtures/hash_format_vectors.json``) and compare
verdicts, parser messages, the format catalog, and identification results.
They are skipped (with a clear message) when the Rust CLI has not been built.
"""

from __future__ import annotations

import json
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from hash_cracker.algorithms import (
    ALGORITHM_FAMILIES,
    ALGORITHM_LABELS,
    ALGORITHM_NAMES,
    ALGORITHM_SYNTAX,
    FAMILIES,
    HASHCAT_MODES,
    HashInputError,
    assess_hash,
    is_adaptive,
    is_salted,
    select_algorithm,
)
from hash_cracker.hashing import verify_candidate
from hash_cracker.history import connect, list_runs, record_run, utc_now

REPO_ROOT = Path(__file__).resolve().parents[1]
RUST_DIR = REPO_ROOT / "rust"
VECTORS_PATH = REPO_ROOT / "tests" / "fixtures" / "hash_format_vectors.json"

RUST_BINARY_NAMES = ("hashcrack-rs.exe", "hashcrack-rs")


def rust_binary() -> Path | None:
    for profile in ("release", "debug"):
        for name in RUST_BINARY_NAMES:
            candidate = RUST_DIR / "target" / profile / name
            if candidate.is_file():
                return candidate
    return None


RUST_CLI = rust_binary()

pytestmark = pytest.mark.skipif(
    RUST_CLI is None,
    reason=(
        "Rust backend not built; run `cargo build --release` in rust/ "
        "(or cargo build) to enable the parity tests."
    ),
)


def run_rust(*args: str) -> subprocess.CompletedProcess:
    assert RUST_CLI is not None
    return subprocess.run(
        [str(RUST_CLI), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )


@pytest.fixture()
def shared_db(tmp_path: Path) -> Path:
    return tmp_path / "history.db"


def make_wordlist(tmp_path: Path) -> Path:
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("alpha\nbeta\nhashcat\n", encoding="utf-8")
    return wordlist


def test_python_reads_rust_written_run(shared_db: Path, tmp_path: Path) -> None:
    """A run recorded by the Rust CLI is readable through list_runs."""
    wordlist = make_wordlist(tmp_path)
    run_rust(
        "audit",
        "8743b52063cd84097a65d1633f5c74f5",
        "--mode",
        "dictionary",
        "--algorithm",
        "md5",
        "--wordlist",
        str(wordlist),
        "--yes",
        "--database",
        str(shared_db),
    )
    conn = connect(shared_db)
    records = list_runs(conn)
    conn.close()
    assert len(records) == 1
    record = records[0]
    assert record.status == "match"
    assert record.matched_plaintext == "hashcat"
    assert record.backend == "rust"


def test_rust_reads_python_written_run(shared_db: Path, tmp_path: Path) -> None:
    """A run recorded by the Python backend is visible to the Rust CLI."""
    conn = connect(shared_db)
    record_run(
        conn,
        target_hash="8743b52063cd84097a65d1633f5c74f5",
        algorithm="md5",
        mode="dictionary",
        status="match",
        attempts=3,
        elapsed_ms=5,
        worker_count=4,
        started_at=utc_now(),
        matched_plaintext="hashcat",
    )
    conn.close()
    result = run_rust("history", "--database", str(shared_db))
    assert "match" in result.stdout
    assert "hashcat" in result.stdout
    # Pre-Phase-11 rows carry NULL backend; the Rust export displays "python".
    export_path = tmp_path / "export.json"
    run_rust(
        "export",
        str(export_path),
        "--format",
        "json",
        "--database",
        str(shared_db),
    )
    import json

    payload = json.loads(export_path.read_text(encoding="utf-8"))
    assert payload["runs"][0]["backend"] == "python"


def test_exports_are_byte_identical(shared_db: Path, tmp_path: Path) -> None:
    """Both backends export the same database to identical CSV bytes."""
    conn = connect(shared_db)
    record_run(
        conn,
        target_hash="a9993e364706816aba3e25717850c26c9cd0d89d",
        algorithm="sha1",
        mode="dictionary",
        status="no_match",
        attempts=9,
        elapsed_ms=42,
        worker_count=2,
        started_at=utc_now(),
        salt=None,
    )
    conn.close()
    from hash_cracker.history import export_csv

    py_csv = tmp_path / "py.csv"
    export_csv(connect(shared_db), py_csv)
    rs_csv = tmp_path / "rs.csv"
    run_rust("export", str(rs_csv), "--database", str(shared_db))
    assert py_csv.read_bytes() == rs_csv.read_bytes()


def test_cross_backend_unlock(shared_db: Path, tmp_path: Path) -> None:
    """A record encrypted by one backend unlocks with the other."""
    wordlist = make_wordlist(tmp_path)
    run_rust(
        "audit",
        "8743b52063cd84097a65d1633f5c74f5",
        "--mode",
        "dictionary",
        "--algorithm",
        "md5",
        "--wordlist",
        str(wordlist),
        "--yes",
        "--encrypt",
        "--passphrase",
        "parity-passphrase",
        "--database",
        str(shared_db),
    )
    # Rust-side: stored value is ciphertext.
    conn = connect(shared_db)
    records = list_runs(conn)
    conn.close()
    assert records[0].matched_plaintext.startswith("enc1:")
    # Rust-side unlock shows plaintext.
    result = run_rust(
        "history",
        "--unlock",
        "--passphrase",
        "parity-passphrase",
        "--database",
        str(shared_db),
    )
    assert "plaintext=hashcat" in result.stdout
    # Python-side unlock shows the same plaintext.
    from hash_cracker.history import init_encryption

    conn = connect(shared_db)
    key = init_encryption(conn, "parity-passphrase")
    records = list_runs(conn)
    from hash_cracker.history import decrypt_stored

    plaintext = decrypt_stored(key, records[0].matched_plaintext)
    conn.close()
    assert plaintext == "hashcat"


# ---------------------------------------------------------------------------
# Phase 12: shared hash-format vectors — catalog, identification, verdicts,
# and parser messages proven equal on both backends from this suite.
# ---------------------------------------------------------------------------

# The CLI prints one line per hashlist target:
#   ``  [MATCH   ] md5crypt         $1$38652870$DUjsu4...  plaintext=hashcat``
# or ``  [no match] ...  plaintext=-``. The hash prefix may itself contain a
# dot, so everything up to the literal ``plaintext=`` is treated as opaque.
_TARGET_ROW = re.compile(
    r"\[(?P<mark>MATCH\s*|no match)\]\s+(?P<algorithm>\S+)\s+.*?plaintext=(?P<plaintext>.*)$"
)
_TARGETS_HEADER = re.compile(r"Targets\s+:\s+(\d+)/(\d+) matched")


def _vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _get_json(url: str, timeout: float = 10.0) -> tuple[int, dict]:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def _post_json(url: str, payload: dict, timeout: float = 10.0) -> tuple[int, dict]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _run_rust_unchecked(*args: str) -> subprocess.CompletedProcess:
    """Run the Rust CLI without asserting success (invalid inputs exit non-zero)."""
    assert RUST_CLI is not None
    return subprocess.run(
        [str(RUST_CLI), *args],
        capture_output=True,
        text=True,
        timeout=120,
    )


def _hashlist_line(name: str, value: str) -> str:
    """Bare self-contained lines resolve by signature/detector; only the two
    ambiguous bare-hex formats (sha3_*) need the explicit ``name:`` prefix."""
    return f"{name}:{value}" if name.startswith("sha3_") else value


def _target_rows(output: str) -> list[tuple[bool, str, str]]:
    rows: list[tuple[bool, str, str]] = []
    for line in output.splitlines():
        match = _TARGET_ROW.search(line)
        if match is not None:
            matched = match.group("mark").strip().upper() == "MATCH"
            rows.append((matched, match.group("algorithm"), match.group("plaintext")))
    return rows


@pytest.fixture(scope="module")
def rust_server(tmp_path_factory: pytest.TempPathFactory) -> str:
    """Start the Rust dashboard once and yield its base URL for the API checks."""
    if RUST_CLI is None:
        pytest.skip("Rust backend not built")
    database = tmp_path_factory.mktemp("parity-server") / "history.db"
    port = _free_port()
    process = subprocess.Popen(
        [str(RUST_CLI), "serve", "--port", str(port), "--database", str(database)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 20.0
    last_error: Exception | None = None
    while time.time() < deadline:
        try:
            _get_json(base_url + "/api/formats", timeout=1.0)
            break
        except OSError as exc:
            last_error = exc
            time.sleep(0.05)
    else:
        process.terminate()
        process.wait(timeout=10)
        pytest.fail(
            f"Rust dashboard did not become ready within 20 seconds: {last_error!r}"
        )
    try:
        yield base_url
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def test_catalog_parity(rust_server: str) -> None:
    """The Rust registry payload matches the Python registry field by field."""
    status, payload = _get_json(rust_server + "/api/formats")
    assert status == 200
    algorithms = payload["algorithms"]
    assert [entry["name"] for entry in algorithms] == list(ALGORITHM_NAMES)
    for entry in algorithms:
        name = entry["name"]
        assert entry["label"] == ALGORITHM_LABELS[name]
        assert entry["family"] == ALGORITHM_FAMILIES[name]
        assert entry["hashcat_mode"] == HASHCAT_MODES[name]
        assert entry["syntax"] == ALGORITHM_SYNTAX[name]
        expected_kind = (
            "salted" if is_salted(name) else "adaptive" if is_adaptive(name) else "fast"
        )
        assert entry["kind"] == expected_kind
    assert [(family["name"], family["label"]) for family in payload["families"]] == list(
        FAMILIES
    )


def test_identification_parity(rust_server: str) -> None:
    """Every shared identification vector returns the same result on both backends."""
    for entry in _vectors()["identification"]:
        value = entry["value"]
        try:
            python_assessment = assess_hash(value)
            python_error = None
        except HashInputError as exc:
            python_assessment = None
            python_error = str(exc)
        status, body = _post_json(rust_server + "/api/identify", {"hash": value})
        if "error" in entry:
            assert python_error == entry["error"], value
            assert status == 400, value
            assert body["error"] == entry["error"], value
            continue
        assert python_assessment is not None, value
        assert list(python_assessment.compatible_algorithms) == entry["algorithms"], value
        assert status == 200, value
        assert list(body["compatible_algorithms"]) == entry["algorithms"], value
        assert body["normalized"] == python_assessment.normalized == entry["normalized"], value
        assert body["signature"] == python_assessment.signature == entry["signature"], value
        assert body["ambiguous"] == python_assessment.ambiguous, value


def test_verdict_examples_parity(tmp_path: Path) -> None:
    """Every published example matches its password on both backends."""
    formats = _vectors()["formats"]
    expected: list[tuple[str, str, str]] = []
    lines: list[str] = []
    for name, block in formats.items():
        for example in block["examples"]:
            lines.append(_hashlist_line(name, example["hash"]))
            expected.append((name, example["hash"], example["password"]))

    hashlist = tmp_path / "examples.txt"
    hashlist.write_text("\n".join(lines) + "\n", encoding="utf-8")
    passwords = sorted({password for _, _, password in expected})
    wordlist = tmp_path / "passwords.txt"
    wordlist.write_text("\n".join(passwords) + "\n", encoding="utf-8")

    result = run_rust(
        "audit",
        "--hashlist",
        str(hashlist),
        "--mode",
        "dictionary",
        "--wordlist",
        str(wordlist),
        "--yes",
        "--database",
        str(tmp_path / "examples.db"),
    )
    rows = _target_rows(result.stdout)
    assert len(rows) == len(expected)
    for (name, target, password), (matched, algorithm, plaintext) in zip(
        expected, rows, strict=True
    ):
        assert verify_candidate(password, name, target) is True
        assert matched, f"{name} did not match"
        assert algorithm == name, f"{name} resolved as {algorithm}"
        assert plaintext == password, f"{name}: {plaintext!r} != {password!r}"


@pytest.mark.parametrize("name", sorted(_vectors()["formats"]))
def test_verdict_rejects_parity(name: str, tmp_path: Path) -> None:
    """A format's own rejects never match its examples on either backend."""
    block = _vectors()["formats"][name]
    rejects = block["rejects"]
    if not rejects:
        pytest.skip("format has no reject vectors")
    for example in block["examples"]:
        for reject in rejects:
            assert verify_candidate(reject, name, example["hash"]) is False
    hashlist = tmp_path / f"{name}-targets.txt"
    hashlist.write_text(
        "\n".join(_hashlist_line(name, example["hash"]) for example in block["examples"])
        + "\n",
        encoding="utf-8",
    )
    wordlist = tmp_path / f"{name}-rejects.txt"
    wordlist.write_text("\n".join(rejects) + "\n", encoding="utf-8")
    result = run_rust(
        "audit",
        "--hashlist",
        str(hashlist),
        "--mode",
        "dictionary",
        "--wordlist",
        str(wordlist),
        "--yes",
        "--database",
        str(tmp_path / f"{name}.db"),
    )
    header = _TARGETS_HEADER.search(result.stdout)
    assert header is not None, result.stdout
    assert int(header.group(1)) == 0, f"{name}: {header.group(0)}"
    assert int(header.group(2)) == len(block["examples"])


@pytest.mark.parametrize("name", sorted(_vectors()["formats"]))
def test_invalid_messages_match_both_backends(name: str, tmp_path: Path) -> None:
    """Every invalid string yields the contract message on both backends."""
    block = _vectors()["formats"][name]
    if not block["invalid"]:
        pytest.skip("format has no invalid vectors")
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("hashcat\n", encoding="utf-8")
    for invalid in block["invalid"]:
        value = invalid["value"]
        with pytest.raises(HashInputError) as raised:
            select_algorithm(value, name)
        assert str(raised.value) == invalid["message"], value
        result = _run_rust_unchecked(
            "audit",
            value,
            "--algorithm",
            name,
            "--mode",
            "dictionary",
            "--wordlist",
            str(wordlist),
        )
        assert result.returncode == 1, value
        assert result.stderr.strip() == f"Invalid hash input: {invalid['message']}", value
