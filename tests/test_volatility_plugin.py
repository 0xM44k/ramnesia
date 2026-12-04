"""Volatility 3 plugin checks that need volatility3 but no memory image."""
from __future__ import annotations

import inspect
import os
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from volatility3.framework.configuration import requirements  # noqa: E402

from ramnesia.volatility import ai_artifacts as plugin  # noqa: E402


class Layer:
    """Two adjacent pages and one further away."""

    maximum_address = 0xFFFF_FFFF

    def __init__(self, pages):
        self.pages = pages

    def mapping(self, offset, length, ignore_errors=False):
        for start, data in self.pages:
            yield (start, len(data), 0, len(data), "memory")

    def read(self, offset, length, pad=False):
        for start, data in self.pages:
            if start <= offset < start + len(data):
                return data[offset - start:offset - start + length]
        raise AssertionError(hex(offset))


def test_requirements_match_the_installed_volatility():
    needs = [r for r in plugin.AiArtifacts.get_requirements()
             if isinstance(r, requirements.VersionRequirement)]
    assert needs
    for need in needs:
        assert need.matches_required(need._version, need._component.version)
    params = inspect.signature(plugin.pslist.PsList.list_processes).parameters
    assert {"context", "kernel_module_name", "filter_func"} <= set(params)


def test_generator_finds_and_masks_a_key_split_across_pages(monkeypatch):
    secret = "Zk9" * 14
    blob = b"A" * 4090 + b"sk-" + b"ant-api03-" + secret.encode() + b" end"
    blob = blob.ljust(8192, b"\x00")
    layer = Layer([(0x10000, blob[:4096]), (0x11000, blob[4096:]), (0x90000, b"\x00" * 4096)])
    image_name = SimpleNamespace(vol=SimpleNamespace(count=15), cast=lambda *a, **k: "agent.exe")
    proc = SimpleNamespace(UniqueProcessId=42, ImageFileName=image_name,
                           add_process_layer=lambda: "proc")
    monkeypatch.setattr(plugin.pslist.PsList, "list_processes", lambda **kw: iter([proc]))

    class Fake:
        context = SimpleNamespace(layers={"proc": layer})
        config = {"kernel": "kernel", "categories": ["secret"], "pid": None}
        _chunks = plugin.AiArtifacts._chunks
        _scan_proc = plugin.AiArtifacts._scan_proc

    rows = [values for _, values in plugin.AiArtifacts._generator(Fake())]
    hits = [r for r in rows if r[4] == "anthropic_api_key"]
    assert hits and hits[-1][:2] == (42, "agent.exe")
    assert hits[-1][5] == 0x10000 + 4090
    assert not any(secret[6:20] in r[6] + r[7] for r in rows)


def test_plugin_is_listed_by_the_documented_name():
    from volatility3.framework import import_files
    import volatility3.plugins
    path = os.path.dirname(plugin.__file__)
    volatility3.plugins.__path__ = [path] + list(volatility3.plugins.__path__)
    import_files(volatility3.plugins, True)
    from volatility3.plugins import ai_artifacts as loaded
    assert loaded.AiArtifacts.__name__ == "AiArtifacts"
