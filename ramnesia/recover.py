"""
Conversation recovery.

Beyond flagging that a chat artifact exists, this carves the *readable block*
around it — the actual prompt / reply text sitting in the process heap. It
anchors on chat markers (role fields, ChatML/Llama templates, ReAct traces,
Human:/Assistant: turns) and expands outward across printable bytes to lift the
surrounding message, which is what makes RAMnesia a recovery tool and not just a
grep.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional

from . import wide as _wide
from .patterns import _WORD_START
from .redact import scrub

# anchors that signal "a conversation lives here"
_ANCHORS = re.compile(
    rb'"role"\s*:\s*"(?:system|user|assistant|tool)"'
    rb'|<\|im_start\|>|<\|(?:user|assistant|system)\|>|\[/?INST\]|<<SYS>>'
    rb'|<\|start_header_id\|>|<start_of_turn>'
    rb'|' + _WORD_START + rb'(?:Thought:|Action:|Observation:|Final Answer:)\s'
    rb'|' + _WORD_START + rb'(?:Human|Assistant|System|AI):\s'
    rb'|You are (?:(?:a|an|the) [A-Za-z]|[A-Z])'
)

MAX_BLOCK = 4096          # bytes to expand each direction
MIN_BLOCK = 24           # ignore trivially short runs
DEFAULT_CHUNK = 8 * 1024 * 1024


def _is_text(byte: int) -> bool:
    return byte in (9, 10, 13) or 32 <= byte < 127


# One well-formed UTF-8 character above ASCII (C1 control codes excluded).
_MULTIBYTE = re.compile(
    rb"\xc2[\xa0-\xbf]|[\xc3-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
    rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}"
)


def _expand_left(data: bytes, pos: int, limit: int) -> int:
    while pos > limit:
        if _is_text(data[pos - 1]):
            pos -= 1
            continue
        for size in (2, 3, 4):
            if pos - size >= limit and _MULTIBYTE.fullmatch(data, pos - size, pos):
                pos -= size
                break
        else:
            break
    return pos


def _expand_right(data: bytes, pos: int, limit: int) -> int:
    while pos < limit:
        if _is_text(data[pos]):
            pos += 1
            continue
        m = _MULTIBYTE.match(data, pos, limit)
        if not m:
            break
        pos = m.end()
    return pos


def _safe(text: str) -> str:
    """Hide characters that could reorder or restyle a terminal line."""
    return "".join(c if c.isprintable() or c in "\t\n\r\u200c\u200d" else "\ufffd" for c in text)


@dataclass
class Conversation:
    offset: int
    length: int
    text: str
    encoding: str = "ascii"

    def to_dict(self) -> Dict:
        return asdict(self)


def recover_bytes(data: bytes, base_offset: int = 0,
                  max_block: int = MAX_BLOCK,
                  display: Optional[bytes] = None,
                  wide: bool = True) -> List[Conversation]:
    if display is None:
        display = scrub(data)
    out: List[Conversation] = []
    claimed_to = -1   # right edge of the last block, to avoid overlap spam
    for m in _ANCHORS.finditer(data):
        if m.start() <= claimed_to:
            continue
        lo = _expand_left(data, m.start(), max(0, m.start() - max_block))
        hi = _expand_right(data, m.end(), min(len(data), m.end() + max_block))
        block = data[lo:hi]
        if len(block) < MIN_BLOCK:
            continue
        text = _safe(display[lo:hi].decode("utf-8", "replace")).strip()
        # collapse runs of control/space for readability
        text = re.sub(r"[ \t]{3,}", "  ", text)
        out.append(Conversation(offset=base_offset + lo, length=len(block), text=text))
        claimed_to = hi
    if wide:
        for start, narrow, enc in _wide.runs(data):
            for c in recover_bytes(narrow, 0, max_block, wide=False):
                out.append(Conversation(offset=base_offset + start + 2 * c.offset, length=2 * c.length, text=c.text, encoding=enc))
        out.sort(key=lambda c: c.offset)
    return out


def recover_file(path: str, max_block: int = MAX_BLOCK,
                 chunk_size: int = DEFAULT_CHUNK, progress=None, wide: bool = True) -> List[Conversation]:
    size = os.path.getsize(path)
    overlap = max_block * 4 + 256          # longer than any block (twice as long in UTF-16), so none is lost
    seen = set()
    covered = 0                            # right edge of the blocks already kept
    out: List[Conversation] = []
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
            for c in recover_bytes(window, base_offset=window_base, max_block=max_block, display=display, wide=wide):
                if c.offset in seen or c.offset + c.length <= covered:
                    continue
                if not final and c.offset + c.length >= window_base + len(window) - 3:
                    continue                # cut off here; read whole in the next window
                seen.add(c.offset)
                covered = max(covered, c.offset + c.length)
                out.append(c)
            pos += len(buf)
            carry = window[-overlap:] if len(window) > overlap else window
            carry_display = display[-len(carry):]
            if progress:
                progress(min(pos, size), size)
    out.sort(key=lambda c: c.offset)
    return out
