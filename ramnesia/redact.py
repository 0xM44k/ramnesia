"""
Display redaction.

Detection runs on the raw bytes. Everything that is *shown* - matches, the
surrounding context, recovered conversations, timelines, GGUF values - is cut
from a copy of the buffer in which recognised secret values are overwritten with
``*``. The copy has the same length, so offsets stay true.

These patterns are deliberately looser than the detectors: a token cut off at a
chunk edge, or longer than a detector allows, must still be masked. They only
cover the formats listed here, so output should still be handled as sensitive.
"""
from __future__ import annotations

import re
from typing import List, Optional

_VALUE_PATTERNS = [
    re.compile(rb"sk-(?:ant|proj|svcacct|admin|or-v1)-(?P<v>[A-Za-z0-9_\-]{4,})"),
    re.compile(rb"sk-(?P<v>[A-Za-z0-9]{16,})"),
    re.compile(rb"(?:AKIA|ASIA)(?P<v>[0-9A-Z]{8,})"),
    re.compile(rb"AIza(?P<v>[0-9A-Za-z_\-]{8,})"),
    re.compile(rb"(?:gh[pousr]_|github_pat_)(?P<v>[A-Za-z0-9_]{8,})"),
    re.compile(rb"xox[aboprs]-(?P<v>[A-Za-z0-9\-]{6,})"),
    re.compile(rb"hf_(?P<v>[A-Za-z0-9]{16,})"),
    re.compile(rb"eyJ(?P<v>[A-Za-z0-9_\-]{6,}(?:\.[A-Za-z0-9_\-]*){1,4})"),
    # the token may sit on the next line, with real or JSON-escaped breaks
    re.compile(rb"[Bb]earer(?:\s|\\[rnt])+(?P<v>[A-Za-z0-9._~+/=\-]{8,})"),
    # NAME_API_KEY = value, as wide as the detector that reports it
    re.compile(rb"_API_KEY\s*=\s*(?P<v>[\x21\x23-\x26\x28-\x7e]{8,})"),
    # scheme://user:password@host
    re.compile(rb"://[^/\s:@\"']{1,64}:(?P<v>[^/\s@\"']{3,256})@"),
    # PEM private key body, with real or JSON-escaped newlines
    re.compile(
        rb"-----BEGIN [A-Z ]{0,32}PRIVATE KEY(?: BLOCK)?-----"
        # armour headers such as Proc-Type or Version stay readable
        rb"(?:(?:\s|\\[nr]){1,4}[A-Za-z][A-Za-z\-]{0,32}:[^\r\n\\]{0,128}){0,8}"
        rb"(?P<v>(?:[A-Za-z0-9+/=\s]|\\[nrt/]){1,16384})"
    ),
]


# name = value / "name": "value" (also covers *_API_KEY and *_SECRET_ACCESS_KEY).
# Matched against a lower-cased copy: one pattern per literal prefix is far
# faster than a single case-insensitive alternation over a large dump.
_ASSIGNED = (
    rb"(?:\\?[\"'])?[ \t]{0,8}[=:][ \t]{0,8}(?:\\?[\"'])?"
    rb"(?P<v>[^\s\"'\\,;}<>]{6,})"
)
_NAME_PATTERNS = [
    re.compile(name + _ASSIGNED) for name in (
        rb"api[_\-]?key",
        rb"secret(?:(?:[_\-]?access)?[_\-]?key)?",
        rb"token",
        rb"passw(?:or)?d",
    )
]


def scrub(data: bytes, base: Optional[bytes] = None) -> bytes:
    """Return a same-length copy of *data* with secret values masked.

    ``base`` is an already scrubbed copy of the start of *data* (the overlap
    carried over from the previous chunk); its masking is kept.
    """
    out = bytearray(data)
    if base:
        out[: len(base)] = base
    lowered = data.lower()          # same length, so spans carry over
    for patterns, text in ((_VALUE_PATTERNS, data), (_NAME_PATTERNS, lowered)):
        for pattern in patterns:
            for m in pattern.finditer(text):
                start, end = m.span("v")
                out[start:end] = b"*" * (end - start)
    return bytes(out)


__all__: List[str] = ["scrub"]
