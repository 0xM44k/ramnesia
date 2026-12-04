"""
Volatility 3 plugin: ai_artifacts.AiArtifacts (Windows images)

Scans each process's memory for AI/agent artifacts using the same detector
engine as the standalone CLI. Point Volatility 3 at this directory:

    vol -p ./ramnesia/volatility -f image.raw ai_artifacts.AiArtifacts

Requires volatility3 2.26 or newer. Linux and macOS images are not supported by
this plugin; use ``ramnesia live`` or ``ramnesia scan`` for those.

Status: the plugin loads in Volatility 3 and its scanning logic is covered by
tests with stand-in process objects. It has not been run against a real memory
image.
"""
from __future__ import annotations

import importlib.util
from typing import Iterator, Tuple

# Make the core engine importable whether or not the package is installed.
try:
    from ramnesia.patterns import CATEGORIES, detectors_for
    from ramnesia.scanner import scan_chunks
except Exception:  # pragma: no cover - fallback when run from Volatility's loader
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
    from ramnesia.patterns import CATEGORIES, detectors_for
    from ramnesia.scanner import scan_chunks

if importlib.util.find_spec("volatility3") is None:  # pragma: no cover
    raise ImportError(
        "volatility3 is required to run this plugin. Install it on your DFIR host "
        "(pip install volatility3) and run via `vol -p <this dir> ...`."
    )

from volatility3.framework import exceptions, interfaces, renderers  # noqa: E402
from volatility3.framework.configuration import requirements  # noqa: E402
from volatility3.framework.renderers import format_hints  # noqa: E402
from volatility3.plugins.windows import pslist  # noqa: E402

CHUNK = 4 * 1024 * 1024


class AiArtifacts(interfaces.plugins.PluginInterface):
    """Carve AI/agent artifacts (prompts, API keys, MCP calls) from process memory."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 2, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.ListRequirement(
                name="categories", element_type=str, optional=True,
                description="limit to categories: " + " ".join(CATEGORIES),
            ),
            requirements.IntRequirement(
                name="pid", description="scan only this PID", optional=True,
            ),
        ]

    def _chunks(self, layer) -> Iterator[Tuple[int, bytes]]:
        """(virtual address, bytes) for every mapped range of a process layer."""
        for mapping in layer.mapping(0x0, layer.maximum_address, ignore_errors=True):
            offset, size = mapping[0], mapping[1]
            read = 0
            while read < size:
                take = min(CHUNK, size - read)
                try:
                    data = layer.read(offset + read, take, pad=True)
                except exceptions.InvalidAddressException:
                    break
                yield offset + read, data
                read += take

    def _scan_proc(self, proc, detectors):
        try:
            layer = self.context.layers[proc.add_process_layer()]
        except exceptions.InvalidAddressException:
            return
        yield from scan_chunks(self._chunks(layer), detectors)

    def _generator(self):
        categories = self.config.get("categories", None)
        detectors = detectors_for(list(categories) if categories else None)
        for proc in pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=self.config["kernel"],
            filter_func=pslist.PsList.create_pid_filter([self.config.get("pid", None)]),
        ):
            pid = int(proc.UniqueProcessId)
            name = str(proc.ImageFileName.cast(
                "string", max_length=proc.ImageFileName.vol.count, errors="replace"
            ))
            for f in self._scan_proc(proc, detectors):
                yield (0, (
                    pid, name, f.category, f.severity, f.detector,
                    format_hints.Hex(f.offset), f.match, f.context,
                ))

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("Category", str), ("Severity", str),
                ("Detector", str), ("Offset", format_hints.Hex), ("Match", str), ("Context", str),
            ],
            self._generator(),
        )
