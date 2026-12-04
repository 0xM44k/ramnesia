"""
Core scanning engine.

Scans raw bytes (a memory dump file, or memory handed in by the Volatility
plugin) for the detectors in patterns.py. Works in overlapping chunks so a
match straddling a chunk boundary is not missed, and de-duplicates by
(detector, absolute offset).
"""
from __future__ import annotations

import math
import os
from collections import Counter
from bisect import bisect_right
from dataclasses import dataclass, asdict, field
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from . import wide as _wide
from .patterns import Detector, detectors_for
from .redact import scrub

DEFAULT_CHUNK = 8 * 1024 * 1024      # 8 MiB
MAX_MATCH_LEN = 4096                  # overlap guard; longest match we expect
CONTEXT = 48                         # bytes of context each side


def shannon_entropy(b: bytes) -> float:
    """Bits-per-byte Shannon entropy. Real keys/tokens score high (~4-6);
    repetitive dictionary words and structured JSON score low. Used to drop
    low-entropy false positives from secret detectors."""
    if not b:
        return 0.0
    counts = Counter(b)
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass
class Finding:
    detector: str
    category: str
    severity: str
    offset: int
    match: str          # decoded (redacted if sensitive)
    context: str        # printable surrounding bytes
    redacted: bool
    encoding: str = "ascii"     # "ascii", or "utf-16le" / "utf-16be" for text found two bytes to a character
    span: int = field(default=0, repr=False, compare=False)     # characters matched, before masking

    def to_dict(self) -> Dict:
        d = asdict(self)
        d.pop("span")
        return d


def _printable(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def scan_bytes(
    data: bytes,
    detectors: Optional[List[Detector]] = None,
    base_offset: int = 0,
    context: int = CONTEXT,
    min_entropy: Optional[float] = None,
    display: Optional[bytes] = None,
    wide: bool = True,
) -> List[Finding]:
    """Scan an in-memory buffer. base_offset lets the Volatility plugin report
    real virtual addresses. min_entropy (bits/byte) drops low-entropy secret
    matches as likely false positives. With *wide* (the default) UTF-16 text is
    searched as well, and reported at the offset where it starts."""
    dets = detectors or detectors_for()
    if display is None:
        display = scrub(data)
    out: List[Finding] = []
    for det in dets:
        for m in det.pattern.finditer(data):
            raw = m.group(0)
            if min_entropy and det.category == "secret" and shannon_entropy(raw) < min_entropy:
                continue
            redacted = False
            shown = display[m.start():m.end()]
            if det.redact is not None:
                shown = det.redact(raw)
                redacted = True
            lo = max(0, m.start() - context)
            hi = min(len(data), m.end() + context)
            out.append(Finding(
                detector=det.name,
                category=det.category,
                severity=det.severity,
                offset=base_offset + m.start(),
                match=shown.decode("latin-1", "replace"),
                context=_printable(display[lo:hi]),
                redacted=redacted,
                span=len(raw),
            ))
    if wide:
        out.extend(_scan_wide(data, dets, base_offset, context, min_entropy))
    return out


def _scan_wide(data, dets, base_offset, context, min_entropy):
    """Findings in the UTF-16 text of *data*. The runs are narrowed and joined into one buffer, so the detectors
    are run once and not once per run; a match that would join two runs is dropped."""
    runs = _wide.runs(data)
    if not runs:
        return []
    joined, table = bytearray(), []
    for start, narrow, enc in runs:
        table.append((len(joined), start, enc, narrow))
        joined += narrow + b"\x00"
    starts = [t[0] for t in table]
    out = []
    for f in scan_bytes(bytes(joined), dets, 0, context, min_entropy, wide=False):
        joined_at, start, enc, narrow = table[bisect_right(starts, f.offset) - 1]
        local = f.offset - joined_at
        if local + f.span > len(narrow):
            continue
        shown = scrub(narrow)
        f.context = _printable(shown[max(0, local - context):local + f.span + context])
        f.offset = base_offset + start + 2 * local
        f.encoding = enc
        out.append(f)
    return out


def scan_chunks(
    chunks: Iterable[Tuple[int, bytes]],
    detectors: Optional[List[Detector]] = None,
    context: int = CONTEXT,
    min_entropy: Optional[float] = None,
    wide: bool = True,
) -> Iterator[Finding]:
    """Scan (address, bytes) pieces of a process address space.

    Adjacent pieces are joined with an overlap, so a value that crosses a piece
    boundary is still found and masked. A gap in the addresses resets the join.
    """
    dets = detectors or detectors_for()
    seen = set()
    carry = carry_display = b""
    expected = None
    pending: List[Finding] = []          # cut off by the end of a piece; may grow
    for address, data in chunks:
        if address != expected:
            for f in pending:
                if (f.detector, f.offset) not in seen:
                    seen.add((f.detector, f.offset))
                    yield f
            carry = carry_display = b""
        pending = []
        window = carry + data
        base = address - len(carry)
        display = scrub(window, base=carry_display)
        for f in scan_bytes(window, dets, base_offset=base,
                            context=context, min_entropy=min_entropy, display=display, wide=wide):
            key = (f.detector, f.offset)
            if key in seen or (carry and f.offset == base):
                continue
            if _cut_short(f, base + len(window), context):
                pending.append(f)
                continue
            seen.add(key)
            yield f
        expected = address + len(data)
        carry = window[-MAX_MATCH_LEN:]
        carry_display = display[-MAX_MATCH_LEN:]
    for f in pending:
        if (f.detector, f.offset) not in seen:
            seen.add((f.detector, f.offset))
            yield f


def _cut_short(f: Finding, window_end: int, context: int) -> bool:
    """True when more bytes could extend the match or its context. A redacted
    match is shorter than the raw one, so allow for the longest detector."""
    length = max(len(f.match), 320) if f.redacted else len(f.match)
    if f.detector.startswith("private_key"):
        length = 1200                 # decided by what follows the header
    step = _wide.width(f.encoding)
    return f.offset + (length + context) * step >= window_end and f.offset > window_end - MAX_MATCH_LEN


def scan_file(
    path: str,
    categories: Optional[List[str]] = None,
    chunk_size: int = DEFAULT_CHUNK,
    context: int = CONTEXT,
    max_findings: Optional[int] = None,
    min_entropy: Optional[float] = None,
    progress=None,
    wide: bool = True,
) -> List[Finding]:
    """Stream a dump file through the scanner with overlapping windows."""
    dets = detectors_for(categories)
    size = os.path.getsize(path)
    seen = set()
    findings: List[Finding] = []
    overlap = MAX_MATCH_LEN
    with open(path, "rb") as fh:
        pos = 0
        carry = b""
        carry_display = b""
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            window = carry + buf
            window_base = pos - len(carry)
            display = scrub(window, base=carry_display)
            final = pos + len(buf) >= size
            for f in scan_bytes(window, dets, base_offset=window_base, context=context,
                                min_entropy=min_entropy, display=display, wide=wide):
                key = (f.detector, f.offset)
                if key in seen or (carry and f.offset == window_base):
                    continue
                if not final and _cut_short(f, window_base + len(window), context):
                    continue                  # seen again, whole, in the next window
                seen.add(key)
                findings.append(f)
                if max_findings and len(findings) >= max_findings:
                    return findings
            pos += len(buf)
            carry = window[-overlap:] if len(window) > overlap else window
            carry_display = display[-len(carry):]
            if progress:
                progress(min(pos, size), size)
    findings.sort(key=lambda f: f.offset)
    return findings


def summarize(findings: Iterable[Finding]) -> Dict[str, Dict[str, int]]:
    """Counts by category and by detector."""
    by_cat: Dict[str, int] = {}
    by_det: Dict[str, int] = {}
    for f in findings:
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
        by_det[f.detector] = by_det.get(f.detector, 0) + 1
    return {"by_category": by_cat, "by_detector": by_det}
