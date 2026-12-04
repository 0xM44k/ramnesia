"""
RAMnesia detector definitions.

Each Detector describes one class of AI/agent artifact we look for in raw
memory bytes. Patterns are byte-regexes (memory is bytes, not text) with
bounded quantifiers to avoid catastrophic backtracking on garbage data.

Categories:
  secret   - credentials that leak: API keys, tokens, JWTs
  prompt   - conversation material: chat roles, chat-template markers
  mcp      - Model Context Protocol / JSON-RPC agent traffic
  model    - model names and provider endpoints (context, lower value)

Severity: high | medium | info
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Pattern


@dataclass(frozen=True)
class Detector:
    name: str
    category: str
    severity: str
    pattern: Pattern[bytes]
    description: str
    # optional redaction for sensitive hits (keeps forensic value, hides secret)
    redact: Optional[Callable[[bytes], bytes]] = None


def _mask(b: bytes, show_head: int = 6, show_tail: int = 4) -> bytes:
    """sk-ant-abcdef....wxyz -> keep head/tail, mask the middle."""
    # short values: showing head and tail would reveal most of them
    if len(b) < 2 * (show_head + show_tail):
        return b[:1] + b"*" * (len(b) - 1)
    return b[:show_head] + b"..." + b[-show_tail:]


def _mask_after_eq(b: bytes) -> bytes:
    """KEY=secretvalue -> KEY=sec...ue (keep the variable name visible)."""
    if b"=" in b:
        k, _, v = b.partition(b"=")
        return k + b"=" + _mask(v.strip())
    return _mask(b)


def _mask_url(b: bytes) -> bytes:
    """scheme://user:password@ -> the password replaced, the rest kept."""
    head, _, rest = b.partition(b"://")
    user, _, password = rest.partition(b":")
    return head + b"://" + user + b":" + _mask(password[:-1]) + b"@"


_PEM_HEADER = rb"-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |)PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
# what follows a real key: optional "Name: value" lines, then base64 (breaks may be JSON-escaped)
_PEM_BODY = (rb"(?:(?:\s|\\[rn]){1,6}[A-Za-z][A-Za-z\-]{0,32}:[^\r\n\\]{0,128}){0,8}"
             rb"(?:\s|\\[rn]){0,6}[A-Za-z0-9+/=]{16}")


# A label such as "Action:" counts only where a word starts: not inside "OpenAI:" or
# "SearchAction:". An escaped line break in JSON ("\\nHuman:") also starts a word.
_WORD_START = rb"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))"


# ---- secrets -------------------------------------------------------------
_SECRETS: List[Detector] = [
    Detector(
        "anthropic_api_key", "secret", "high",
        re.compile(rb"sk-ant-[A-Za-z0-9_\-]{20,120}"),
        "Anthropic API key", _mask,
    ),
    Detector(
        "openai_api_key", "secret", "high",
        # sk- not followed by ant- (that's Anthropic's). Project, service-account
        # and admin keys carry '-' and '_' in the body; legacy keys do not.
        re.compile(rb"sk-(?!ant-)(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,200}|or-v1-[A-Za-z0-9]{32,128}|[A-Za-z0-9]{20,100})"),
        "OpenAI-style API key", _mask,
    ),
    Detector(
        "aws_access_key_id", "secret", "high",
        re.compile(rb"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
        "AWS access key id", _mask,
    ),
    Detector(
        "aws_session_key_id", "secret", "high",
        re.compile(rb"ASIA[0-9A-Z]{16}(?![0-9A-Z])"),
        "AWS temporary (session) access key id", _mask,
    ),
    Detector(
        "google_api_key", "secret", "high",
        re.compile(rb"(?<![A-Za-z0-9])AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"),
        "Google API key", _mask,
    ),
    Detector(
        "github_token", "secret", "high",
        re.compile(rb"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255}"),
        "GitHub token", _mask,
    ),
    Detector(
        "slack_token", "secret", "high",
        re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,100}"),
        "Slack token", _mask,
    ),
    Detector(
        "jwt", "secret", "high",
        re.compile(rb"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
        "JSON Web Token", _mask,
    ),
    Detector(
        "bearer_token", "secret", "high",
        re.compile(rb"[Bb]earer\s+[A-Za-z0-9._\-]{20,255}"),
        "Authorization bearer token", _mask,
    ),
    Detector(
        "huggingface_token", "secret", "high",
        re.compile(rb"hf_[A-Za-z0-9]{30,64}"),
        "Hugging Face access token", _mask,
    ),
    Detector(
        "gcp_service_account", "secret", "high",
        re.compile(rb'"type"\s*:\s*"service_account"'),
        "GCP service-account key JSON", None,
    ),
    Detector(
        "private_key_pem", "secret", "high",
        # only the header is matched; key data has to follow it
        re.compile(_PEM_HEADER + rb"(?=" + _PEM_BODY + rb")"),
        "PEM private key", None,
    ),
    Detector(
        "private_key_header", "secret", "info",
        re.compile(_PEM_HEADER + rb"(?!" + _PEM_BODY + rb")"),
        "PEM private key header with no key data after it", None,
    ),
    Detector(
        "aws_secret_access_key", "secret", "high",
        # spelled out: a case-insensitive alternation is far slower over a large dump
        re.compile(rb"(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|aws_secret_key|AWS_SECRET_KEY|[Ss]ecretAccessKey)"
                   rb"(?:\\?[\"'])?[ \t]{0,8}[=:][ \t]{0,8}"
                   rb"(?:\\?[\"'])?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])"),
        "AWS secret access key next to its name", lambda b: b[:-40] + _mask(b[-40:]),
    ),
    Detector(
        "url_password", "secret", "high",
        # scheme://user:password@host, leaving out placeholders such as <password>, $PASS or ****
        # starts at "://" (a literal, so large dumps scan quickly); a scheme must precede it
        # user and password are printable ASCII, as a URL requires; binary data after "://" is not one
        re.compile(rb"://(?<=[a-z0-9+]{2}://)[^\x00-\x20\x7f-\xff/:@\"'<>{}$]{1,64}:"
                   rb"(?!(?i:password|passwd|secret|pass(?:word)?\d{0,3}|x{4,})@)"
                   rb"[^\x00-\x20\x7f-\xff/@\"'<>{}$*%\[\]]{6,200}@(?=[A-Za-z0-9\[])"),
        "Password inside a URL", _mask_url,
    ),
    Detector(
        "llm_env_key", "secret", "high",
        re.compile(rb"(?:ANTHROPIC|OPENAI|OPENROUTER|GROQ|MISTRAL|COHERE|TOGETHER|HUGGINGFACE|HF|GOOGLE|GEMINI|AZURE_OPENAI)_API_KEY\s*=\s*[\x21\x23-\x26\x28-\x7e]{8,200}"),
        "LLM provider API key in an env assignment", _mask_after_eq,
    ),
]

# ---- prompts / conversation ---------------------------------------------
_PROMPTS: List[Detector] = [
    Detector(
        "chat_role_json", "prompt", "medium",
        re.compile(rb'"role"\s*:\s*"(?:system|user|assistant|tool)"'),
        "Chat message role field (OpenAI/Anthropic messages format)",
    ),
    Detector(
        "chat_template_marker", "prompt", "medium",
        re.compile(rb"<\|im_start\|>|<\|im_end\|>|\[/?INST\]|<<SYS>>|<\|(?:user|assistant|system)\|>"),
        "Model chat-template delimiter (ChatML / Llama / etc.)",
    ),
    Detector(
        "system_prompt_opener", "prompt", "info",
        # Either an article plus any wording ("You are a helpful assistant") or a
        # capitalised name/role ("You are Claude"). The earlier pattern demanded a
        # capital letter right after the article, which missed the usual lower-case
        # phrasing. Measured on 231 MB of mixed text it found 35 hits against 10,
        # of which about 5 were licence or package-manager prose, not prompts.
        re.compile(rb"You are (?:(?:a|an|the) [A-Za-z][A-Za-z ,'\-]{3,60}|[A-Z][A-Za-z ]{3,40})"),
        "Likely system-prompt opener ('You are ...')",
    ),
]

# ---- MCP / agent traffic -------------------------------------------------
_MCP: List[Detector] = [
    Detector(
        "mcp_method", "mcp", "medium",
        re.compile(rb'"method"\s*:\s*"(?:tools/call|tools/list|resources/read|resources/list|prompts/get|prompts/list|initialize|notifications/[a-z/]+)"'),
        "MCP JSON-RPC method call",
    ),
    Detector(
        "jsonrpc_envelope", "mcp", "info",
        re.compile(rb'"jsonrpc"\s*:\s*"2\.0"'),
        "JSON-RPC 2.0 envelope (MCP transport)",
    ),
    Detector(
        "mcp_tool_name", "mcp", "info",
        # A bare "name" key is everywhere in JSON, so it counts only as part of a tool call: followed by
        # its arguments or input, or after a tool_use / function_call type.
        re.compile(rb'"(?:tool_name|toolName)"\s*:\s*"[a-z][a-z0-9_\-]{2,40}"'
                   rb'|"name"\s*:\s*"[a-z][a-z0-9_\-]{2,40}"(?=\s*,\s*"(?:arguments|input)"\s*:)'
                   rb'|"type"\s*:\s*"(?:tool_use|function_call|tool_call)"\s*,\s*(?:"id"\s*:\s*"[^"\\]{1,80}"\s*,\s*)?'
                   rb'"name"\s*:\s*"[a-z][a-z0-9_\-]{2,40}"'),
        "Possible tool-call name field",
    ),
]

# ---- agent frameworks ----------------------------------------------------
_AGENT: List[Detector] = [
    Detector(
        "react_trace", "agent", "medium",
        re.compile(_WORD_START + rb"(?:Thought:|Action:|Action Input:|Observation:|Final Answer:)\s"),
        "ReAct agent reasoning trace",
    ),
    Detector(
        "agent_framework", "agent", "info",
        # "autogen" counts only as a package or import, not inside "autogenerated" or "autogen.sh"
        re.compile(rb"langchain(?:_core|_community)?|crew_?ai|CrewAgentExecutor|pyautogen"
                   rb"|autogen(?:_(?:agentchat|core|ext|studio)|\.agentchat)|(?:from|import) autogen(?![A-Za-z0-9_])"
                   rb"|AssistantAgent|llama_index|AgentExecutor"),
        "Agent framework identifier",
    ),
    Detector(
        "conversation_turn", "agent", "info",
        re.compile(_WORD_START + rb"(?:Human|Assistant|System|AI):\s"),
        "Transcript-style conversation turn",
    ),
]

# ---- model / endpoint / local runtime ------------------------------------
_MODEL: List[Detector] = [
    Detector(
        "provider_endpoint", "model", "info",
        re.compile(rb"api\.(?:openai|anthropic|mistral|groq|together|cohere|deepseek|x)\.(?:com|ai)"),
        "LLM provider API endpoint",
    ),
    Detector(
        "model_name", "model", "info",
        # Long identifiers are distinctive enough on a word boundary. Short
        # o-series names (o1, o3) are not: two characters match random filler
        # in bulk, so they count only in a model context - a "model" field,
        # a model= assignment, or a quoted value on its own.
        re.compile(
            rb"(?<![A-Za-z0-9])(?:gpt-4[a-z0-9.\-]*|gpt-3\.5[a-z0-9.\-]*"
            rb"|claude-[a-z0-9.\-]+|llama-?[0-9][a-z0-9.\-]*"
            rb"|mistral-[a-z0-9.\-]+|gemini-[a-z0-9.\-]+"
            rb"|deepseek-[a-z0-9.\-]+|qwen[0-9][a-z0-9.\-]*)"
            rb"|(?:\"model\"\s*:\s*\"|\bmodel\s*[=:]\s*\"?|(?<=\")(?=o[13](?:-|\")))"
            rb"o[13](?:-(?:mini|preview|deep-research))?(?![A-Za-z0-9])"
        ),
        "Model identifier string",
    ),
    Detector(
        "gguf_magic", "model", "info",
        # a file header is the four letters followed by format version 1 to 3, in either byte order
        re.compile(rb"GGUF(?=[\x01-\x03]\x00\x00\x00|\x00\x00\x00[\x01-\x03])"),
        "GGUF model-file header (llama.cpp/Ollama weights in memory)",
    ),
    Detector(
        "local_runtime", "model", "info",
        # "n_ctx" must not be the tail of another name, as in OpenSSL's "X509_sign_ctx"
        re.compile(rb"llama\.cpp|llama_model_loader|llama_new_context|n_ctx(?<![A-Za-z0-9]n_ctx)\b|ollama|lm-?studio|koboldcpp"),
        "Local inference runtime marker",
    ),
    Detector(
        "gguf_metadata", "model", "info",
        re.compile(
            rb"general\.(?:name|architecture|quantization_version)"
            rb"|tokenizer\.chat_template"
            rb"|tokenizer\.ggml\.(?:model|tokens|pre)"
            rb"|[a-z0-9_]+\.context_length"
            rb"|[a-z0-9_]+\.block_count"
            rb"|[a-z0-9_]+\.embedding_length"
        ),
        "GGUF model metadata key (llama.cpp/Ollama)",
    ),
]

ALL_DETECTORS: List[Detector] = _SECRETS + _PROMPTS + _MCP + _AGENT + _MODEL

CATEGORIES = ("secret", "prompt", "mcp", "agent", "model")


def detector_set_info() -> dict:
    """Identify the detector set so findings can be reproduced and compared.

    The fingerprint is a SHA-256 over every detector's name, category, severity
    and regular expression, in order. It changes whenever any of those change,
    so two reports with the same fingerprint were produced by the same patterns.
    It does not cover the redaction functions or the scanner itself.
    """
    return {"count": len(ALL_DETECTORS), "fingerprint": detector_fingerprint()}


def pattern_digest(d: Detector) -> str:
    return hashlib.sha256(d.pattern.pattern).hexdigest()


def detector_fingerprint() -> str:
    h = hashlib.sha256()
    for d in ALL_DETECTORS:
        h.update(b"\x1f".join([d.name.encode(), d.category.encode(), d.severity.encode(), d.pattern.pattern]) + b"\x1e")
    return h.hexdigest()[:16]


def detectors_for(categories: Optional[List[str]] = None) -> List[Detector]:
    if not categories:
        return list(ALL_DETECTORS)
    cats = set(categories)
    unknown = sorted(cats - set(CATEGORIES))
    if unknown:
        raise ValueError(f"unknown category: {', '.join(unknown)} (valid: {', '.join(CATEGORIES)})")
    return [d for d in ALL_DETECTORS if d.category in cats]
