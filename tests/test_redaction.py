"""No output path may print a recognised secret value.

Secret-shaped strings are assembled from fragments so no token-like literal sits
in the repository.
"""
from __future__ import annotations

import json
import random

import pytest

from ramnesia.cli import main
from ramnesia.llamacpp import recover_bytes_llama, recover_file_llama
from ramnesia.recover import recover_bytes, recover_file
from ramnesia.redact import scrub
from ramnesia.report import to_console, to_json
from ramnesia.report_html import html_report
from ramnesia.scanner import scan_bytes, scan_chunks, scan_file
from ramnesia.timeline import reconstruct


def _body(seed: int, n: int, alphabet: str = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") -> str:
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(n))


# name -> (text as it appears in memory, the part that must never be shown)
def _cases():
    c = {}

    def add(name, prefix, secret, suffix=""):
        c[name] = (prefix + secret + suffix, secret)

    add("anthropic", "key sk-" + "ant-api03-", _body(1, 48))
    add("openai", "key sk-", _body(2, 40))
    add("openai_project", "key sk-" + "proj-", _body(3, 24) + "-_" + _body(4, 24))
    add("openai_svcacct", "key sk-" + "svcacct-", _body(5, 40))
    add("aws_id", "aws AKIA", _body(6, 16, "ABCDEFGHJKLMNPQRSTUVWXYZ234567"))
    add("aws_secret", "aws_secret_access_key = ", _body(7, 40))
    add("google", "AIza", _body(8, 35))
    add("github", "gh" + "p_", _body(9, 36))
    add("github_fine", "github_" + "pat_", _body(10, 60))
    add("slack", "xox" + "b-", "1234567890-" + _body(11, 24))
    add("huggingface", "hf_", _body(12, 34))
    add("jwt", "eyJ", _body(13, 20) + "." + _body(14, 30) + "." + _body(15, 40))
    add("bearer", "Authorization: Bearer ", _body(16, 40))
    add("env", "OPENROUTER_API_KEY=", _body(17, 32))
    add("json_password", '{"password": "', _body(18, 18), '"}')
    add("escaped_secret", '{\\"client_secret\\": \\"', _body(19, 30), '\\"}')
    add("url_password", "postgres://svc:", _body(20, 20), "@db.internal/app")
    pem = "\n".join(_body(21 + i, 64) for i in range(6))
    c["pem"] = ("-----BEGIN RSA PRIVATE" + " KEY-----\n" + pem + "\n-----END RSA PRIVATE" + " KEY-----", pem)
    c["pem_escaped"] = (c["pem"][0].replace("\n", "\\n"), pem)
    return c


CASES = _cases()


def _fragments(secret: str, size: int = 12):
    """Interior slices of a secret; none of them may appear in any output."""
    for line in secret.replace("\\n", "\n").split("\n"):
        for i in range(6, max(7, len(line) - 4 - size), 5):
            piece = line[i:i + size]
            if len(piece) == size:
                yield piece


def _assert_clean(output: str, secret: str, where: str):
    leaked = [p for p in _fragments(secret) if p in output]
    assert not leaked, f"{where} leaked {leaked[:2]}"


def _memory(text: str) -> bytes:
    """Put a secret next to every kind of artefact that prints surrounding bytes."""
    return (
        b"\x00" * 64
        + b'llama_model_loader: general.name=demo-model ' + text.encode() + b"\x00"
        + b'{"role":"user","content":"my credential is below"}\n' + text.encode() + b"\n"
        + b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}} ' + text.encode()
        + b"\nHuman: please use " + text.encode() + b"\nAssistant: noted\n" + b"\x00" * 64
        + b"tokenizer.chat_template=" + text.encode() + b"\x00" * 64
    )


def _all_outputs(data: bytes):
    findings = scan_bytes(data)
    convs = recover_bytes(data)
    events = reconstruct(convs)
    llama = recover_bytes_llama(data)
    yield "scan json", to_json(findings, "t")
    yield "scan console", to_console(findings, "t", color=False)
    yield "recover", json.dumps([c.to_dict() for c in convs])
    yield "timeline", json.dumps([e.to_dict() for e in events])
    yield "llama", json.dumps(llama.to_dict())
    yield "html", html_report(findings, "t", convs, events)


@pytest.mark.parametrize("name", sorted(CASES))
def test_no_output_shows_the_secret(name):
    text, secret = CASES[name]
    data = _memory(text)
    for where, out in _all_outputs(data):
        _assert_clean(out, secret, f"{name}: {where}")


def test_outputs_still_carry_the_surrounding_evidence():
    text, _ = CASES["anthropic"]
    joined = " ".join(out for _, out in _all_outputs(_memory(text)))
    for expected in ("my credential is below", "tools/call", "demo-model", "sk-" + "ant-", "****"):
        assert expected in joined


def test_scrub_keeps_length_and_leaves_ordinary_text_alone():
    plain = b'{"max_tokens": 4096} the bearer of bad news; tokenizer.ggml.model = llama; see openai.com/docs'
    assert scrub(plain) == plain
    for text, _ in CASES.values():
        assert len(scrub(text.encode())) == len(text.encode())


@pytest.mark.parametrize("name", ["anthropic", "openai_project", "jwt", "pem", "json_password"])
def test_chunk_boundaries_do_not_expose_values(tmp_path, name):
    """Slide the secret across a small chunk edge, through every file reader."""
    text, secret = CASES[name]
    chunk = 16384
    for shift in range(-len(text) - 40, 60, 37):
        head = b"\x00" * (chunk + shift)
        data = head + _memory(text) + b"\x00" * chunk
        path = tmp_path / "d.bin"
        path.write_bytes(data)
        findings = scan_file(str(path), chunk_size=chunk)
        convs = recover_file(str(path), chunk_size=chunk)
        llama = recover_file_llama(str(path), chunk_size=chunk)
        pieces = ((i, data[i:i + 4096]) for i in range(0, len(data), 4096))
        streamed = list(scan_chunks(pieces))
        out = (to_json(findings, "t") + to_json(streamed, "t")
               + json.dumps([c.to_dict() for c in convs]) + json.dumps(llama.to_dict()))
        _assert_clean(out, secret, f"{name} at shift {shift}")


def test_cli_commands_do_not_print_secrets(tmp_path, capsys):
    secrets = [s for _, s in CASES.values()]
    path = tmp_path / "dump.bin"
    path.write_bytes(b"".join(_memory(t) + b"\x00" * 512 for t, _ in CASES.values()))
    html = tmp_path / "r.html"
    runs = [
        ["scan", str(path), "--quiet", "--no-color", "--recover"],
        ["scan", str(path), "--quiet", "--json", "-"],
        ["scan", str(path), "--quiet", "--recover", "--html", str(html)],
        ["recover", str(path), "--quiet"],
        ["recover", str(path), "--quiet", "--json", "-"],
        ["timeline", str(path), "--quiet"],
        ["timeline", str(path), "--quiet", "--json", "-"],
        ["llama", str(path), "--quiet"],
        ["llama", str(path), "--quiet", "--json", "-"],
    ]
    for argv in runs:
        main(argv)
        out = capsys.readouterr().out
        if "--html" in argv:
            out += html.read_text(encoding="utf-8")
        assert out
        for secret in secrets:
            _assert_clean(out, secret, " ".join(argv[:1] + argv[2:]))


def test_short_env_values_are_not_mostly_shown():
    finding = [f for f in scan_bytes(b"GROQ_API_KEY=" + _body(40, 12).encode())
               if f.detector == "llm_env_key"][0]
    assert _body(40, 12)[1:] not in finding.match


def test_missing_input_is_reported_without_a_traceback(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "absent.bin"), "--quiet"]) == 2
    assert "ramnesia:" in capsys.readouterr().err
