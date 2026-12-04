"""UTF-16 text: the same artifacts, stored the way Windows keeps its strings."""
from __future__ import annotations

import json
import os
import random

from ramnesia import wide
from ramnesia.recover import recover_bytes, recover_file
from ramnesia.scanner import scan_bytes, scan_chunks, scan_file

KEY = "sk-ant-api03-ZmFrZS1hbnRocm9waWMta2V5LWZvci10ZXN0aW5nLW9ubHk"
HEAD = "ANTHROPIC_API_KEY=" + KEY
CHAT = '{"role":"user","content":"Summarise the quarterly numbers for the board please"}'


def noise(n, seed):
    return random.Random(seed).randbytes(n)


def le(text):
    return text.encode("utf-16-le")


def be(text):
    return text.encode("utf-16-be")


def names(findings):
    return {f.detector for f in findings}


def test_little_endian_key_is_found_at_its_real_offset():
    blob = noise(5000, 1) + le(HEAD) + noise(5000, 2)
    found = [f for f in scan_bytes(blob) if f.detector == "anthropic_api_key"]
    assert len(found) == 1
    assert found[0].encoding == "utf-16le"
    assert found[0].offset == blob.index(le(KEY[:12]))


def test_big_endian_key_is_found_at_its_real_offset():
    blob = b"\xff" * 3000 + be(HEAD) + b"\xff" * 3000
    found = [f for f in scan_bytes(blob) if f.detector == "anthropic_api_key"]
    assert len(found) == 1
    assert found[0].encoding == "utf-16be"
    # the key starts after "ANTHROPIC_API_KEY=", and each character is two bytes
    assert found[0].offset == 3000 + 2 * len("ANTHROPIC_API_KEY=")


def test_equal_readings_prefer_little_endian():
    # a zero byte beside a big-endian string makes it readable both ways; the text is the same either way
    blob = b"\xff" * 100 + be(HEAD) + b"\x00" + b"\xff" * 100
    keys = [f for f in scan_bytes(blob) if f.detector == "anthropic_api_key"]
    assert len(keys) == 1 and keys[0].encoding == "utf-16le"
    assert abs(keys[0].offset - (100 + 2 * len("ANTHROPIC_API_KEY="))) <= 1


def test_the_secret_is_never_printed_in_wide_findings():
    blob = noise(2000, 5) + le(HEAD) + noise(2000, 6)
    for f in scan_bytes(blob):
        assert "ZmFrZS1hbnRocm9waWMta2V5LWZvci10ZXN0aW5nLW9ubHk" not in f.match + f.context
        assert "ZmFrZS1hbnRocm9waWMta2V5" not in f.match + f.context


def test_one_string_is_not_reported_twice_as_both_byte_orders():
    for blob in (le(HEAD), be(HEAD)):
        keys = [f for f in scan_bytes(b"\xff" * 64 + blob + b"\xff" * 64) if f.detector == "anthropic_api_key"]
        assert len(keys) == 1, [(f.encoding, f.offset) for f in keys]


def test_ascii_only_switches_it_off():
    blob = noise(1000, 7) + le(HEAD) + noise(1000, 8)
    assert "anthropic_api_key" in names(scan_bytes(blob))
    assert "anthropic_api_key" not in names(scan_bytes(blob, wide=False))


def test_plain_ascii_is_still_reported_as_ascii():
    blob = noise(1000, 9) + HEAD.encode() + noise(1000, 10)
    found = [f for f in scan_bytes(blob) if f.detector == "anthropic_api_key"]
    assert [f.encoding for f in found] == ["ascii"]


def test_a_run_that_crosses_the_read_buffer_is_found_once(tmp_path):
    for size in (1 << 12, 5000, 7777):
        path = tmp_path / f"d{size}.bin"
        data = noise(20000, size) + le(HEAD) + noise(20000, size + 1)
        path.write_bytes(data)
        # try every alignment of the key against the first read boundary
        for shift in (0, 1, 2, 3, 4093, 4094, 4095):
            padded = tmp_path / f"p{size}_{shift}.bin"
            padded.write_bytes(b"\xff" * shift + data)
            keys = [f for f in scan_file(str(padded), chunk_size=size) if f.detector == "anthropic_api_key"]
            assert len(keys) == 1, (size, shift, [(k.encoding, k.offset) for k in keys])
            assert keys[0].offset == shift + data.index(le(KEY[:12]))


def test_scan_chunks_handles_wide_text_split_between_pieces():
    data = noise(100, 11) + le(HEAD) + noise(100, 12)
    cut = len(noise(100, 11)) + 2 * 25          # the middle of the key
    pieces = [(0x1000, data[:cut]), (0x1000 + cut, data[cut:])]
    keys = [f for f in scan_chunks(iter(pieces)) if f.detector == "anthropic_api_key"]
    assert len(keys) == 1 and keys[0].offset == 0x1000 + data.index(le(KEY[:12]))


def test_random_bytes_make_no_findings():
    for seed in range(5):
        assert scan_bytes(noise(2_000_000, 100 + seed)) == []


def test_text_in_a_single_byte_encoding_with_zero_bytes_around_it_is_not_misread():
    # a table of 16-bit counters: small numbers, so every second byte is zero
    table = b"".join(random.Random(1).randrange(32, 127).to_bytes(2, "little") for _ in range(400))
    assert scan_bytes(table) == []


def test_wide_text_with_a_letter_outside_ascii_still_gives_the_ascii_part():
    text = "café " + HEAD
    found = [f for f in scan_bytes(le(text)) if f.detector == "anthropic_api_key"]
    assert len(found) == 1


def test_short_runs_are_ignored():
    assert wide.runs(b"\xff" + le("abc") + b"\xff") == []


def test_conversation_is_recovered_from_wide_text():
    blob = noise(500, 13) + le(CHAT) + noise(500, 14)
    got = recover_bytes(blob)
    assert any("Summarise the quarterly numbers" in c.text and c.encoding == "utf-16le" for c in got)
    ascii_only = recover_bytes(blob, wide=False)
    assert not any("Summarise" in c.text for c in ascii_only)


def test_recover_file_gives_each_conversation_once_across_reads(tmp_path):
    data = noise(30000, 15) + le(CHAT) + noise(30000, 16) + CHAT.encode() + noise(100, 17)
    path = tmp_path / "d.bin"
    path.write_bytes(data)
    got = recover_file(str(path), chunk_size=8192)
    assert sorted(c.encoding for c in got if "Summarise" in c.text) == ["ascii", "utf-16le"]


def test_command_line_reports_the_encoding_and_obeys_the_switch(tmp_path, capsys):
    from ramnesia.cli import main
    path = tmp_path / "d.bin"
    path.write_bytes(noise(800, 18) + le(HEAD) + noise(800, 19))
    assert main(["scan", str(path), "--json", "-", "--quiet"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert any(f["encoding"] == "utf-16le" and f["detector"] == "anthropic_api_key" for f in report["findings"])
    assert main(["scan", str(path), "--json", "-", "--quiet", "--ascii-only"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


# ------------------------------------------------------------------ the fast finder against a plain reference

def _reference_runs(data):
    """The same rule written as regular expressions: slow on real memory, but easy to see is right."""
    import re
    printable = rb"[\x09\x0a\x0d\x20-\x7e]"
    le = re.compile(rb"(?:" + printable + rb"\x00){%d,}" % wide.MIN_CHARS)
    be = re.compile(rb"(?:\x00" + printable + rb"){%d,}" % wide.MIN_CHARS)
    found = [(m.start(), m.end(), "utf-16le") for m in le.finditer(data)]
    found += [(m.start(), m.end(), "utf-16be") for m in be.finditer(data)]
    return found


def _consistent(data):
    """Every run the fast finder gives is a real run of the reference's, and nothing real is lost."""
    fast = wide.runs(data)
    ref = _reference_runs(data)
    for start, narrow, enc in fast:
        end = start + 2 * len(narrow)
        assert any(s <= start and end <= e and (start - s) % 2 == 0 and r == enc for s, e, r in ref) or \
            any(s <= start and end <= e for s, e, r in ref), (start, enc)
        raw = data[start:end]
        assert narrow == (raw[0::2] if enc == "utf-16le" else raw[1::2])
        assert len(narrow) >= wide.MIN_CHARS
    # no character of the reference's longest readings goes unreported
    covered = set()
    for start, narrow, _ in fast:
        covered.update(range(start, start + 2 * len(narrow)))
    for s, e, _ in ref:
        assert sum(1 for i in range(s, e) if i in covered) >= (e - s) - 4, (s, e)


def test_fast_finder_agrees_with_the_reference_on_biased_random_data():
    for seed in range(60):
        rng = random.Random(seed)
        alphabet = rng.choice([b"\x00aB \xff", b"\x00\x00\x00ab", b"\x00a", b"\x00\x7fq\n\xe9", bytes(range(256))])
        data = bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 600)))
        _consistent(data)


def test_fast_finder_finds_every_planted_string_exactly():
    for seed in range(60):
        rng = random.Random(1000 + seed)
        data, planted = b"", []
        for _ in range(rng.randrange(1, 9)):
            data += bytes(rng.choice(b"\xff\xfe\x80\x81") for _ in range(rng.randrange(1, 14)))
            text = "".join(rng.choice("abcxyz 019_-\n") for _ in range(rng.randrange(wide.MIN_CHARS, 40)))
            raw = le(text) if rng.random() < 0.7 else be(text)
            planted.append((len(data), text, "utf-16le" if raw == le(text) else "utf-16be"))
            data += raw
        data += b"\xff\xff"
        got = [(s, n.decode(), e) for s, n, e in wide.runs(data)]
        assert got == planted, (seed, got, planted)


def test_whole_zero_pages_and_empty_input_are_cheap_and_empty():
    assert wide.runs(b"") == [] and wide.runs(b"\x00" * 100000) == [] and wide.runs(b"a") == []
