"""
llama.cpp / Ollama context recovery.

What's actually recoverable from a local-inference process's memory:
  * GGUF metadata, where it is still held in the file's own encoding or as text
    (loader logs, JSON). llama.cpp keeps its parsed copy in C++ objects whose key
    and value are separate allocations; those are not reassembled.
  * the prompt text: blocks that carry a chat-template turn marker, or that sit
    near a runtime marker

The raw KV-cache is numeric key/value tensors, not tokens, so the prompt cannot
be read from it.
"""
from __future__ import annotations

import os
import re
import struct
from dataclasses import dataclass, asdict, field
from typing import Dict, List, Optional

from .recover import Conversation, recover_bytes
from .redact import scrub

_RUNTIME = re.compile(rb"llama\.cpp|llama_model_loader|llama_new_context|ollama|koboldcpp|lm-?studio|GGUF")
_GGUF_KEY = re.compile(
    rb"(general\.(?:name|architecture|quantization_version)"
    rb"|tokenizer\.chat_template"
    rb"|tokenizer\.ggml\.model"
    rb"|[a-z0-9_]+\.context_length"
    rb"|[a-z0-9_]+\.block_count"
    rb"|[a-z0-9_]+\.embedding_length)"
)
NEAR = 64 * 1024          # a context block counts as "llama" if within this of a marker
VALUE_WINDOW = 4096       # how far after a key to look for its value
# turn markers a runtime writes into the prompt it feeds a model
_TEMPLATE = re.compile(r"<\|im_start\|>|<\|start_header_id\|>|<start_of_turn>|<\|(?:user|assistant|system)\|>|\[INST\]|<<SYS>>")
DEFAULT_CHUNK = 8 * 1024 * 1024


@dataclass
class GgufMeta:
    key: str
    value: str
    offset: int

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class LlamaRecovery:
    metadata: List[GgufMeta] = field(default_factory=list)
    context: List[Conversation] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {"metadata": [m.to_dict() for m in self.metadata],
                "context": [c.to_dict() for c in self.context]}


def _printable_run(data: bytes, start: int, limit: int) -> str:
    out = bytearray()
    i = start
    end = min(len(data), start + limit)
    while i < end:
        b = data[i]
        if b in (9, 10, 13) or 32 <= b < 127:
            out.append(b)
        elif out:
            break
        i += 1
    return out.decode("utf-8", "replace").strip()


# GGUF layouts of the integer value types (type 8 is a string).
_SCALARS = {4: "<I", 5: "<i", 10: "<Q", 11: "<q"}
# key=value, key: value, "kv 3: key str = value" and JSON "key": "value"
_ASSIGN = re.compile(rb'(?P<kq>\\?["\'])?[ \t]{0,40}(?:(?:str|u8|i8|u16|i16|u32|i32|u64|i64|f32|f64|bool)[ \t]{1,40})?'
                     rb'[=:][ \t]{0,40}(?P<quote>\\?["\'])?')
_NUMERIC_KEY = re.compile(r"(context_length|block_count|embedding_length|quantization_version)$")
_INTEGER_TYPES = {4, 5, 10, 11}                       # 32- and 64-bit integers
_PLACEHOLDER = re.compile(r"^(?:%[-0-9.*]*[a-zA-Z]|\{[^{}]{0,16}\})")      # "%s", "{}" in a format string


def _binary_value(data: bytes, start: int, end: int, display: bytes) -> Optional[str]:
    """The value of a key stored the way a GGUF file stores it: a 64-bit key
    length, the key, a 32-bit type, then the value."""
    if start < 8 or int.from_bytes(data[start - 8:start], "little") != end - start or end + 4 > len(data):
        return None
    kind = int.from_bytes(data[end:end + 4], "little")
    # each of these keys has one kind of value; a short C++ string (length, then
    # the characters, then zero padding) would otherwise pass for "key, type 0"
    numeric = _NUMERIC_KEY.search(data[start:end].decode("latin-1"))
    if kind not in (_INTEGER_TYPES if numeric else {8}):
        return None
    pos = end + 4
    if kind == 8:
        size = int.from_bytes(data[pos:pos + 8], "little")
        if pos + 8 > len(data) or not 0 < size <= 1 << 20 or pos + 8 + min(size, 600) > len(data):
            return None
        return display[pos + 8:pos + 8 + min(size, 600)].decode("utf-8", "replace")
    fmt = _SCALARS[kind]
    if pos + struct.calcsize(fmt) > len(data):
        return None
    return str(struct.unpack_from(fmt, data, pos)[0])


def _text_value(data: bytes, end: int, display: bytes) -> Optional[str]:
    """The value of a key written out as text, as in logs and JSON."""
    m = _ASSIGN.match(data, end)
    if not m:
        return None
    value = _printable_run(display, m.end(), VALUE_WINDOW)
    quote = (m.group("quote") or b"").decode("latin-1")
    if quote:
        value = value.split(quote, 1)[0]
    else:
        value = re.split(r"[\r\n]", value, maxsplit=1)[0]
        nxt = _GGUF_KEY.search(value.encode("utf-8"))
        if nxt:
            value = value.encode("utf-8")[:nxt.start()].decode("utf-8", "replace")
    return value


def extract_metadata(data: bytes, base_offset: int = 0,
                     display: Optional[bytes] = None) -> List[GgufMeta]:
    """Keys are reported only with a value whose layout ties it to the key: the
    GGUF file encoding, or `key = value` text. A key found on its own (a format
    string, a C++ map entry) is not paired with whatever text happens to follow."""
    if display is None:
        display = scrub(data)
    out: List[GgufMeta] = []
    for m in _GGUF_KEY.finditer(data):
        key = m.group(1).decode("latin-1")
        value = _binary_value(data, m.start(), m.end(), display)
        if value is None:
            value = _text_value(data, m.end(), display)
        if value is None:
            continue
        value = value.strip()[:600]
        if not value or _PLACEHOLDER.match(value) or (_NUMERIC_KEY.search(key) and not value.isdigit()):
            continue
        out.append(GgufMeta(key=key, value=value, offset=base_offset + m.start()))
    return out


def recover_bytes_llama(data: bytes, base_offset: int = 0,
                        display: Optional[bytes] = None) -> LlamaRecovery:
    if display is None:
        display = scrub(data)
    markers = [m.start() for m in _RUNTIME.finditer(data)]
    meta = extract_metadata(data, base_offset, display=display)
    context: List[Conversation] = []
    for c in recover_bytes(data, display=display):      # offsets relative to `data`
        # A templated prompt is model context wherever it sits: in a live process
        # the heap that holds it is usually far from the runtime's own strings.
        if _TEMPLATE.search(c.text) or any(abs(c.offset - mk) <= NEAR for mk in markers):
            context.append(Conversation(offset=base_offset + c.offset, length=c.length, text=c.text))
    return LlamaRecovery(metadata=meta, context=context)


def recover_file_llama(path: str, chunk_size: int = DEFAULT_CHUNK, progress=None) -> LlamaRecovery:
    size = os.path.getsize(path)
    overlap = NEAR + VALUE_WINDOW
    agg = LlamaRecovery()
    seen_meta, seen_ctx = set(), set()
    with open(path, "rb") as fh:
        pos, carry, carry_display = 0, b"", b""
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            window = carry + buf
            base = pos - len(carry)
            display = scrub(window, base=carry_display)
            r = recover_bytes_llama(window, base_offset=base, display=display)
            final = pos + len(buf) >= size
            end = base + len(window)
            for m in r.metadata:
                if not final and m.offset + len(m.key) + VALUE_WINDOW >= end:
                    continue                  # its value may continue in the next window
                if (m.key, m.offset) not in seen_meta:
                    seen_meta.add((m.key, m.offset)); agg.metadata.append(m)
            for c in r.context:
                if not final and c.offset + c.length >= end - 3:
                    continue
                if c.offset not in seen_ctx:
                    seen_ctx.add(c.offset); agg.context.append(c)
            pos += len(buf)
            carry = window[-overlap:] if len(window) > overlap else window
            carry_display = display[-len(carry):]
            if progress:
                progress(min(pos, size), size)
    agg.metadata.sort(key=lambda m: m.offset)
    agg.context.sort(key=lambda c: c.offset)
    return agg
