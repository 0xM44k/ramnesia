"""Tests for v0.4: timeline reconstruction and llama.cpp/GGUF recovery."""
from __future__ import annotations

from ramnesia.recover import recover_bytes
from ramnesia.timeline import reconstruct
from ramnesia.llamacpp import recover_bytes_llama
from samples.make_sample import PLANTS


def _blob() -> bytes:
    import os
    parts = []
    for p in PLANTS:
        parts.append(os.urandom(400))
        parts.append(b"\x00" + p + b"\x00")
    return b"".join(parts)


def test_timeline_orders_and_classifies():
    events = reconstruct(recover_bytes(_blob()))
    assert events, "no timeline events"
    # seq is monotonic and offsets are non-decreasing (heap-order proxy)
    assert [e.seq for e in events] == sorted(e.seq for e in events)
    offs = [e.offset for e in events]
    assert offs == sorted(offs)
    roles = {e.role for e in events}
    assert "user" in roles and ("assistant" in roles or "system" in roles)


def test_timeline_splits_json_messages():
    events = reconstruct(recover_bytes(_blob()))
    texts = " ".join(e.text for e in events)
    assert "scan this host" in texts        # the user turn from the gpt-4o block
    assert "helpful security assistant" in texts  # the system turn


def test_llama_extracts_gguf_metadata():
    rec = recover_bytes_llama(_blob())
    keys = {m.key for m in rec.metadata}
    assert "general.name" in keys, keys
    name = [m.value for m in rec.metadata if m.key == "general.name"][0]
    assert "Llama" in name
    assert any(k.endswith("context_length") for k in keys)


def test_llama_values_stop_at_the_next_key():
    rec = recover_bytes_llama(_blob())
    values = {m.key: m.value for m in rec.metadata}
    assert values["general.name"] == "Llama-3.1-8B-Instruct"
    assert values["general.architecture"] == "llama"


def test_llama_context_near_runtime():
    rec = recover_bytes_llama(_blob())
    assert rec.context, "no context blocks recovered near runtime markers"


def _gguf_string(key: bytes, value: bytes) -> bytes:
    return (len(key).to_bytes(8, "little") + key + (8).to_bytes(4, "little")
            + len(value).to_bytes(8, "little") + value)


def test_llama_reads_values_in_the_gguf_encoding():
    blob = (b"\x00" * 64 + _gguf_string(b"general.architecture", b"llama")
            + len(b"llama.context_length").to_bytes(8, "little") + b"llama.context_length"
            + (4).to_bytes(4, "little") + (8192).to_bytes(4, "little") + b"\x00" * 64)
    values = {m.key: m.value for m in recover_bytes_llama(blob).metadata}
    assert values == {"general.architecture": "llama", "llama.context_length": "8192"}


def test_llama_does_not_pair_a_loose_key_with_nearby_text():
    # what a running llama.cpp holds: keys as separate strings, unrelated bytes after them
    blob = (b"\x00general.name\x00\x00\x00\x08a2\x00\x00general.architecture\x00\x00!\x00"
            b"llama.context_length\x00\x00P\x00\x00llama.block_count = %u\x00"
            b"tokenizer.ggml.model\x00\x10\x00gcc version\x00general.name = %s\x00"
            # a short std::string: 64-bit length, the characters, zero padding
            + (12).to_bytes(8, "little") + b"general.name\x00\x00\x00\x00\x00\x00")
    assert recover_bytes_llama(blob).metadata == []


def test_llama_keeps_a_templated_prompt_far_from_any_runtime_string():
    prompt = b"<|im_start|>system\nYou are a deployment assistant for the billing team.<|im_end|>"
    blob = b"\x00llama.cpp\x00" + b"\x00" * (300 * 1024) + prompt + b"\x00" * 64
    assert any("billing team" in c.text for c in recover_bytes_llama(blob).context)


def test_llama_reads_a_loader_log_line():
    blob = (b"llama_model_loader: - kv   2:                               general.name str              = Tiny 1.1B\n"
            b"llama_model_loader: - kv  10:                       llama.context_length u32              = 2048\n")
    values = {m.key: m.value for m in recover_bytes_llama(blob).metadata}
    assert values == {"general.name": "Tiny 1.1B", "llama.context_length": "2048"}
