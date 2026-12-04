"""Regression tests for faults found by review in 0.5.2."""
import json
import os
import subprocess
import sys

import pytest

from ramnesia.llamacpp import recover_file_llama
from ramnesia.cli import main
from ramnesia.patterns import detectors_for
from ramnesia.recover import recover_bytes, recover_file
from ramnesia.report_html import html_report
from ramnesia.scanner import scan_bytes, scan_file
from ramnesia.timeline import reconstruct

TOKEN = b"Zr7q" + b"Lm2x" * 7


@pytest.mark.parametrize("sep", [b" ", b"\n", b"\r\n", b"\\n", b"\\r\\n"])
def test_bearer_token_on_the_next_line_is_masked_everywhere(sep):
    blob = b"Human: send this\nAuthorization: Bearer" + sep + TOKEN + b"\nAssistant: done"
    shown = [f.match + f.context for f in scan_bytes(blob, detectors_for())]
    shown += [c.text for c in recover_bytes(blob)]
    assert shown and not any(TOKEN.decode() in s for s in shown)


def test_env_key_value_with_punctuation_is_masked():
    value = b"Zr7q,Lm2x;Qp9w#Tt4>Ra5"
    blob = b"export OPENAI_API" + b"_KEY=" + value + b"\n"
    found = list(scan_bytes(blob, detectors_for()))
    assert found
    assert not any(value[4:].decode() in f.match + f.context for f in found)


def test_prompt_opener_in_lower_case_after_the_article_anchors_recovery():
    assert recover_bytes(b"\x00You are a helpful assistant that answers questions about invoices.\x00")


def test_recovery_keeps_text_with_non_ascii_characters():
    text = "Assistant: The café report is ready — here is the full summary."
    got = recover_bytes(b"\x00\xff" + text.encode("utf-8") + b"\x00")
    assert [c.text for c in got] == [text]


def test_recovery_hides_direction_override_characters():
    got = recover_bytes(b"\x00Assistant: the file is invoice\xe2\x80\xaefdp.exe ready now\x00")
    assert got and "\u202e" not in got[0].text


def test_long_and_cut_off_timeline_messages_are_kept():
    long_text = "word " * 900
    whole = json.dumps({"role": "user", "content": long_text}).encode()
    cut = b'{"role": "assistant", "content": "the answer stops in the midd'
    events = reconstruct(recover_bytes(whole + b"\x00" + cut))
    assert [e.role for e in events] == ["user", "assistant"]
    assert events[1].confidence == "medium"


@pytest.mark.parametrize("tail", [1, 5, 12, 25])
def test_matches_across_a_chunk_boundary_are_whole(tmp_path, tail):
    chunk = 4096
    name = b"claude-sonnet-example-long-name"
    body = b"\x00" * (chunk - len(name) + tail) + name + b"\x00" * 600
    path = tmp_path / "m.bin"
    path.write_bytes(body)
    found = [f for f in scan_file(str(path), chunk_size=chunk) if f.detector == "model_name"]
    assert [f.match for f in found] == [name.decode()]


@pytest.mark.parametrize("tail", [3, 20, 45])
def test_recovered_text_across_a_chunk_boundary_is_whole(tmp_path, tail):
    chunk = 8192
    text = b"Human: please summarise the quarterly numbers and END_OF_MESSAGE"
    path = tmp_path / "r.bin"
    path.write_bytes(b"\x00" * (chunk - len(text) + tail) + text + b"\x00" * 9000)
    got = recover_file(str(path), max_block=1024, chunk_size=chunk)
    assert [c.text for c in got] == [text.decode()]


def test_llama_metadata_across_a_chunk_boundary_is_whole(tmp_path):
    chunk = 8192
    name = b"TinyLlama-1.1B-Chat-v1.0"            # as a GGUF file stores it
    blob = (len(b"general.name").to_bytes(8, "little") + b"general.name" + (8).to_bytes(4, "little")
            + len(name).to_bytes(8, "little") + name + b"\x00")
    path = tmp_path / "l.bin"
    path.write_bytes(b"\x00" * (chunk - 25) + blob + b"\x00" * 9000)
    got = recover_file_llama(str(path), chunk_size=chunk)
    values = [m.value for m in got.metadata if m.key == "general.name"]
    assert values == ["TinyLlama-1.1B-Chat-v1.0"]


def test_scan_json_includes_recovered_conversation(tmp_path):
    dump = tmp_path / "d.bin"
    dump.write_bytes(b'\x00{"role": "user", "content": "hello there, recover me please"}\x00')
    out = tmp_path / "o.json"
    main(["scan", str(dump), "--recover", "--json", str(out)])
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["recovered"] and data["timeline"][0]["role"] == "user"


def test_unknown_category_is_refused_not_ignored(capsys):
    assert main(["live", "1", "--only", "bogus"]) == 2
    assert "unknown category" in capsys.readouterr().err
    with pytest.raises(ValueError):
        detectors_for(["bogus"])


def test_each_blur_switch_controls_its_own_section():
    blocks = recover_bytes(b'{"role": "user", "content": "hello there"}')
    page = html_report([], "d.bin", blocks, reconstruct(blocks))
    assert "boxes.some" not in page
    assert ".conv .blurable" in page and ".timeline .blurable" in page


def test_piping_into_a_reader_that_stops_early_is_quiet():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    proc = subprocess.Popen([sys.executable, "-m", "ramnesia.cli", "detectors"], cwd=root,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc.stdout.close()                       # nobody will read
    err = proc.stderr.read()
    proc.wait(timeout=60)
    assert b"Traceback" not in err and b"BrokenPipe" not in err
