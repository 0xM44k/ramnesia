# RAMnesia

[![CI](https://github.com/0xM44k/ramnesia/actions/workflows/ci.yml/badge.svg)](https://github.com/0xM44k/ramnesia/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

RAMnesia looks through memory for what an AI agent leaves behind: the prompts it was given, the tools it called and the credentials it was holding.

It reads a raw memory dump, a running Linux process, or the processes in a Windows memory image through a Volatility 3 plugin. Recognised secret values are masked in everything it shows. The core uses only the Python standard library.

> Use it only on memory you own or are permitted to examine. See [SECURITY.md](SECURITY.md).

## Install and run

```bash
pip install -e .                  # core command line tool
pip install -e ".[volatility]"    # adds Volatility 3 for the plugin

python samples/make_sample.py sample_dump.bin    # a made-up dump to try it on
ramnesia scan sample_dump.bin
ramnesia scan sample_dump.bin --only secret,mcp
ramnesia scan sample_dump.bin --json report.json
ramnesia detectors
```

`scan` exits with code 1 when it finds anything of **high** severity, which makes it usable in a script.

## What it finds

| Category | Examples |
|---|---|
| `secret` | Anthropic, OpenAI, AWS, Google, GitHub, Slack and Hugging Face keys and tokens, AWS secret keys, passwords inside URLs, private keys, JWTs, bearer tokens |
| `prompt` | chat `role` fields, chat-template markers (ChatML, Llama `[INST]`, `<\|user\|>`), "You are ..." openers |
| `mcp` | JSON-RPC calls such as `tools/call` and `resources/read`, tool names |
| `agent` | ReAct steps, transcript lines, agent framework names |
| `model` | provider API hosts, model names, llama.cpp and Ollama markers, GGUF headers and metadata |

### A running process (Linux)

No memory image is needed. RAMnesia reads the process through `/proc/<pid>/mem`.

```bash
pgrep -af ollama                 # find the target
sudo ramnesia live <PID>
sudo ramnesia live <PID> --heap-stack --min-entropy 3.0 --json live.json
```

If you get "permission denied", run it as the same user or with `sudo`, and check `/proc/sys/kernel/yama/ptrace_scope`. `--min-entropy 3.0` drops secret matches too repetitive to be a real key.

### Conversations, timelines and model context

```bash
ramnesia recover sample_dump.bin                          # readable prompt and reply blocks
ramnesia scan sample_dump.bin --recover --html report.html
ramnesia timeline sample_dump.bin --html timeline.html    # turns in order
ramnesia llama sample_dump.bin                            # GGUF metadata and context text
ramnesia llama model.gguf                                 # also reads a model file or loader log
```

A timeline is ordered by position in the dump, because memory carries no timestamps, and each turn has a confidence level. `llama` reports GGUF metadata only where a key and its value are stored together. A running llama.cpp process keeps its parsed metadata apart, so that list can be empty. The KV cache is numeric data and is not read.

### Whole memory images

`scan` reads any raw file, so a capture of a whole machine can be scanned directly. Offsets are then positions in the file, with no process attached.

```bash
sudo avml mem.lime       # Microsoft AVML, a Linux capture tool
ramnesia scan mem.lime
```

For Windows images the plugin scans each process and reports PID, name and virtual address. It needs `volatility3` 2.26 or newer.

```bash
vol -p ./ramnesia/volatility -f image.raw ai_artifacts.AiArtifacts
vol -p ./ramnesia/volatility -f image.raw ai_artifacts.AiArtifacts --pid 4242 --categories secret mcp
```

## What masking covers

Matches, surrounding text, recovered conversations, timelines, GGUF values, JSON, console, HTML and Volatility rows are all cut from a masked copy of the buffer. The masked formats are `sk-` provider keys, AWS access key ids and secret access keys, Google, GitHub, Slack and Hugging Face tokens, JWTs, bearer tokens, `*_API_KEY` assignments, values of six characters or more assigned to names ending in `api_key`, `secret`, `secret_key`, `token` or `password`, passwords inside `scheme://user:password@host`, and private key bodies.

Anything else is shown as found. A secret in another format, a value separated from its name, or a short fragment will appear in clear text. Prompts and replies are printed because they are the evidence. A match may keep its first six and last four characters so it can be identified. Treat all output as sensitive.

In the HTML report, context around secret findings is left out and conversation text is blurred until you click it. The blur is only visual, so share a report only with people allowed to read the conversations.

## How it was tested

### Whole-machine memory images

`tools/vm_eval.py` boots throw-away Linux guests in QEMU, hands one of them made-up credentials, writes out each guest's physical memory with `dump-guest-memory` (ELF format) and compares the findings with what was planted. These runs were on 2026-11-30 with QEMU 8.2.2 (software emulation), an Ubuntu 6.8.0 guest kernel and detector set `0ade8377b480210a`.

**Guests running a local model** (1.5 GB of memory each; llama-cpp-python 0.3.38 with SmolLM2-135M, plus the `openai`, `pydantic` and `jinja2` libraries):

| Question | Result |
|---|---|
| Planted values: 12 kinds, 28 plain copies found in the image | All 28 reported |
| Planted values, or a 16-character piece of one, in the report | None |
| A key passed to a child process through its environment | Both copies reported |
| High-severity findings on the guest given no secrets | 1, an example URL with a password in a library's documentation |
| Time to scan one image | About 100 seconds |

**Guests with no AI software** (768 MB each) show the false alarm rate more clearly, because anything reported there that the test did not put there is wrong.

| Detector set | Findings on the guest with no secrets | Of which false |
|---|---|---|
| 0.6.0 | 62 | 48: 20 `agent_framework`, 28 `local_runtime` |
| 0.7.0 | 14 | 0. All come from the test's own guest script and the harmless texts it was handed |

No 0.7.0 finding there was high severity. On the planted guest of this pair, all 55 copies of the planted values were reported.

**What the narrower patterns changed** on the model guest with no secrets:

| Detector | 0.6.0 | 0.7.0 | What the dropped matches were |
|---|---:|---:|---|
| `gguf_magic` | 316 | 1 | the word "GGUF" in code and messages; the one left is the model file header |
| `local_runtime` | 4746 | 4707 | the tail of other names, such as `X509_sign_ctx` |
| `agent_framework` | 22 | 1 | "autogen" inside "autogenerated" |
| `conversation_turn` | 60 | 53 | the end of names such as `OpenAI:` |
| `react_trace` | 13 | 6 | type annotations such as `SearchAction:` |
| `url_password` | 2 | 1 | binary data after `://` |

To repeat it you need `qemu-system-x86_64`, a static busybox and a Linux kernel image. KVM is not required, but under software emulation a run with a model takes about 25 minutes.

```bash
python3 tools/vm_eval.py --kernel vmlinuz --memory 768 --out results/         # no AI software
python3 tools/vm_eval.py --kernel vmlinuz --out results-model/ \
    --site path/to/site-packages --model path/to/model.gguf                   # with a model
```

### One process running a model

Measured with version 0.6.0 on 2026-11-30: two Python processes ran the same model on Linux x86-64, one given made-up credentials in its prompt, environment and configuration text. About 690 MB of memory was copied from each.

| Question | Result |
|---|---|
| Planted values (10 kinds) | All 10 found, in the copied memory and by `live` |
| Planted values in clear text across 16 console, JSON and HTML outputs | None |
| High-severity findings on the process with no credentials | None |
| The templated prompt in `llama` context | Recovered, with the key and URL password masked |
| GGUF metadata from the model file | 8 of 8 searched keys correct |
| GGUF metadata from process memory | None: the file header was not in memory |

### Generated dumps and unit tests

Three dumps from `samples/make_sample.py` each gave 39 findings, a 9-turn timeline and four GGUF metadata keys. Five 256 KB blocks of random data gave no findings. The test suite runs on Python 3.10 to 3.14.

## Limits

- The whole-machine images came from small, quiet virtual machines. False alarms were also measured on the live processes of one Chrome session in everyday use (see the changelog), but not on a full desktop image with mail and office software.
- One runtime, one small model and credentials in common formats next to their usual names were tested.
- Plain single-byte text and UTF-16 (either byte order) are matched. Compressed, encrypted or split values are missed.
- Scanning a raw image gives no process names on its own.
- The Volatility plugin loads in Volatility 3 and its logic is tested with stand-in process objects. It has **not** been run against a real memory image, and it does not support Linux or macOS images.
- `model`, `prompt` and `mcp` findings are common on any machine with AI libraries installed, whether or not an agent ran. Read them as leads.

## Still to do

- Run the Volatility plugin against a real Windows memory image.

## Development

```bash
pip install -e ".[dev,volatility]"
pytest -q
```

Detection changes have to be visible. Every detector needs a positive and a negative case in `tests/detector_cases.py`. The set is locked in `tests/detectors.lock.json` and has a fingerprint that appears in every report, so a report names the patterns that produced it. After changing a pattern, run `python tools/detector_lock.py --write` and record the new fingerprint in `CHANGELOG.md`; the tests fail until both are done.

```
ramnesia/
  patterns.py       detector definitions
  redact.py         masking applied to everything displayed
  scanner.py        chunked byte scanner that handles matches across chunks
  recover.py        conversation block recovery
  timeline.py       turn ordering
  llamacpp.py       llama.cpp and Ollama context, GGUF metadata
  live.py           Linux process scanning
  report*.py        JSON, console and HTML output
  volatility/       Volatility 3 plugin
samples/            generator for made-up dumps
tests/              test suite, detector cases and lock
tools/              detector lock and virtual machine evaluation
```

MIT. Written by Maak ([0xM44k](https://github.com/0xM44k)).
