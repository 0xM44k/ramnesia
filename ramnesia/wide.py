"""UTF-16 text.

Windows keeps most of its text as UTF-16, two bytes a character, so a prompt or a key held by a Windows
process has a zero byte after (or before) every letter and none of the single-byte detectors can match it.
This finds runs of such text, narrows each run to the plain bytes the detectors already know, and hands
that back with the position of the run, so a finding is reported at the offset where the wide text starts.

Only characters that are printable ASCII (plus tab, line feed and carriage return) are recognised. A UTF-16
string with other letters in it is split into the runs of ASCII between them.
"""
from __future__ import annotations

import re
from typing import Iterator, List, Tuple

MIN_CHARS = 6        # a shorter run is more likely to be an accident of the bytes than text

Run = Tuple[int, bytes, str]

_PRINT = bytes(1 if b in (9, 10, 13) or 32 <= b < 127 else 0 for b in range(256))     # 1 where a byte is text
_ZERO = bytes(1 if b == 0 else 0 for b in range(256))
_ONES = re.compile(rb"\x01{%d,}" % MIN_CHARS)


def _pairs(data: bytes, text_first: bool) -> bytes:
    """One byte per position: 1 where a character starts that is text followed by a zero byte (little-endian,
    *text_first*) or a zero byte followed by text (big-endian). Whole-buffer integer arithmetic does this at
    memory speed; a regular expression that backtracks at every printable byte did not."""
    n = len(data)
    text = int.from_bytes(data.translate(_PRINT), "big")
    zero = int.from_bytes(data.translate(_ZERO), "big")
    both = (text & (zero << 8)) if text_first else (zero & (text << 8))
    return (both & ((1 << (8 * n)) - 1)).to_bytes(n, "big")


def _found(data: bytes, text_first: bool, enc: str):
    marks = _pairs(data, text_first)
    for parity in (0, 1):
        for m in _ONES.finditer(marks[parity::2]):
            yield parity + 2 * m.start(), parity + 2 * m.end(), enc


def runs(data: bytes) -> List[Run]:
    """Wide-text runs in *data*, longest first when two readings overlap, in order of position."""
    if len(data) < 2 * MIN_CHARS:
        return []
    found = list(_found(data, True, "utf-16le")) + list(_found(data, False, "utf-16be"))
    # Big-endian text read from one byte later is little-endian text (and the other way round), so the same
    # characters can be found twice. Keep the longer reading of each stretch. When the two are equally long,
    # which happens when a zero byte sits next to the string, take little-endian: it is what Windows writes.
    # (A big-endian string treated that way is reported one byte late, with the same text.)
    found.sort(key=lambda r: (r[0], r[1]))
    kept: List[Tuple[int, int, str]] = []
    cluster: List[Tuple[int, int, str]] = []
    reach = -1

    def settle():
        chosen: List[Tuple[int, int, str]] = []
        for start, end, enc in sorted(cluster, key=lambda r: (-(r[1] - r[0]), r[2] != "utf-16le", r[0])):
            if all(end <= s or start >= e for s, e, _ in chosen):
                chosen.append((start, end, enc))
        kept.extend(chosen)

    for run in found:       # only runs that overlap each other are compared with each other
        if cluster and run[0] >= reach:
            settle()
            cluster, reach = [], -1
        cluster.append(run)
        reach = max(reach, run[1])
    if cluster:
        settle()
    kept.sort()
    out: List[Run] = []
    for start, end, enc in kept:
        raw = data[start:end]
        out.append((start, raw[0::2] if enc == "utf-16le" else raw[1::2], enc))
    return out


def width(encoding: str) -> int:
    """Bytes in memory for one character of text in this encoding."""
    return 2 if encoding.startswith("utf-16") else 1
