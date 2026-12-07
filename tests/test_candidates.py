"""Wordlist streaming tests: chunking, line handling, encoding resilience."""

import hashlib

import pytest

from hash_cracker.algorithms import HashInputError
from hash_cracker.candidates import count_dictionary_lines, iter_wordlist_batches, parse_hashlist


def write_wordlist(tmp_path, text):
    path = tmp_path / "wordlist.txt"
    path.write_bytes(text.encode("utf-8"))
    return path


class TestIterWordlistBatches:
    def test_batching_respects_batch_size(self, tmp_path):
        path = write_wordlist(tmp_path, "\n".join(f"word{i}" for i in range(10)) + "\n")
        batches = list(iter_wordlist_batches(path, batch_size=3))
        assert [len(b) for b in batches] == [3, 3, 3, 1]
        flattened = [c for batch in batches for c in batch]
        assert flattened == [f"word{i}" for i in range(10)]

    def test_strips_only_line_endings(self, tmp_path):
        path = write_wordlist(tmp_path, "  padded \r\n\ttabbed\nplain")
        candidates = [c for batch in iter_wordlist_batches(path) for c in batch]
        assert candidates == ["  padded ", "\ttabbed", "plain"]

    def test_blank_lines_become_empty_candidates(self, tmp_path):
        path = write_wordlist(tmp_path, "a\n\nb\n")
        candidates = [c for batch in iter_wordlist_batches(path) for c in batch]
        assert candidates == ["a", "", "b"]

    def test_duplicates_preserved(self, tmp_path):
        path = write_wordlist(tmp_path, "x\nx\nx\n")
        candidates = [c for batch in iter_wordlist_batches(path) for c in batch]
        assert candidates == ["x", "x", "x"]

    def test_final_line_without_newline_included(self, tmp_path):
        path = write_wordlist(tmp_path, "a\nb")
        candidates = [c for batch in iter_wordlist_batches(path) for c in batch]
        assert candidates == ["a", "b"]

    def test_invalid_utf8_replaced_not_fatal(self, tmp_path):
        path = tmp_path / "wordlist.txt"
        path.write_bytes(b"good\n\xff\xfebad\ngood2\n")
        candidates = [c for batch in iter_wordlist_batches(path) for c in batch]
        assert candidates[0] == "good"
        assert candidates[2] == "good2"


class TestCountDictionaryLines:
    def test_counts_newlines(self, tmp_path):
        path = write_wordlist(tmp_path, "a\nb\nc\n")
        assert count_dictionary_lines(path) == 3

    def test_unreadable_returns_none(self, tmp_path):
        assert count_dictionary_lines(tmp_path / "missing.txt") is None


class TestParseHashlist:
    def test_joomla_whole_line_is_detected_before_colon_prefix(self, tmp_path):
        stored = hashlib.md5(b"hashcatsalt").hexdigest() + ":salt"
        path = tmp_path / "hashes.txt"
        path.write_text(stored + "\n", encoding="utf-8")

        targets = parse_hashlist(path)

        assert [(target["algorithm"], target["hash"]) for target in targets] == [
            ("joomla", stored)
        ]

    def test_explicit_self_contained_prefix_is_validated(self, tmp_path):
        stored = hashlib.md5(b"hashcatsalt").hexdigest() + ":salt"
        path = tmp_path / "hashes.txt"
        path.write_text(f"joomla:{stored}\n", encoding="utf-8")

        targets = parse_hashlist(path)

        assert targets[0]["algorithm"] == "joomla"
        assert targets[0]["hash"] == stored

    def test_salted_fast_hashlist_prefix_remains_refused(self, tmp_path):
        path = tmp_path / "hashes.txt"
        path.write_text("md5_pass_salt:8743b52063cd84097a65d1633f5c74f5\n", encoding="utf-8")

        with pytest.raises(HashInputError) as error:
            parse_hashlist(path)
        assert str(error.value) == (
            "Hashlist line 1: format md5_pass_salt is not supported in hashlists."
        )

    def test_hashlist_neighbor_error_keeps_line_number(self, tmp_path):
        path = tmp_path / "hashes.txt"
        path.write_text("$argon2i$unsupported\n", encoding="utf-8")

        with pytest.raises(HashInputError) as error:
            parse_hashlist(path)
        assert str(error.value) == (
            "Hashlist line 1: Only the Argon2id variant ($argon2id$) is supported."
        )
