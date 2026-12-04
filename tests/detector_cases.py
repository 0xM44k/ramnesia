"""One set of positive and negative fixtures per detector.

Governance rule: every detector in ramnesia.patterns.ALL_DETECTORS must have at
least one POSITIVE (must fire) and one NEGATIVE (must not fire) case here.
tests/test_governance.py enforces this, so adding a detector without fixtures
fails the suite.

Secret-shaped strings are assembled at import time from fragments so that no
token-like literal sits in the repository (secret scanners would flag it).
"""
A36 = b"A" * 36


def _key(label, armour=b""):
    """A PEM block shaped like a real key (the body is filler)."""
    return b"-----BEGIN " + label + b"-----\n" + armour + b"Q" * 64 + b"\n"

POSITIVE = {
    "anthropic_api_key": [b"sk-ant-" + b"api03-" + b"Q" * 30],
    "openai_api_key": [b"sk-" + b"Q" * 40, b"sk-proj-" + b"Q" * 40,
                       b"sk-proj-" + b"Qq-1_Z" * 8, b"sk-svcacct-" + b"Qq_7-x" * 8,
                       b"sk-or-" + b"v1-" + b"0f" * 32],
    "aws_access_key_id": [b"AKIA" + b"IOSFODNN7EXAMPLE"],
    "aws_session_key_id": [b"ASIA" + b"IOSFODNN7EXAMPLE"],
    "google_api_key": [b"AIza" + b"Q" * 35],
    "github_token": [b"gh" + b"p_" + A36, b"gh" + b"s_" + A36,
                     b"github" + b"_pat_" + b"Q" * 22 + b"_" + b"q" * 59],
    "slack_token": [b"xox" + b"b-" + b"1234567890-abcdefghij"],
    "jwt": [b"eyJ" + b"hbGciOiJIUzI1NiJ9." + b"eyJzdWIiOiIxMjM0NTYifQ." + b"abcdefghijKLMNOP"],
    "bearer_token": [b"Authorization: Bearer " + b"Q" * 30],
    "huggingface_token": [b"hf" + b"_" + b"Q" * 34],
    "gcp_service_account": [b'{"type": "service_account", "project_id": "p"}', b'"type":"service_account"'],
    "private_key_pem": [_key(b"RSA PRIVATE KEY"), _key(b"PRIVATE KEY"), _key(b"OPENSSH PRIVATE KEY"),
                        _key(b"ENCRYPTED PRIVATE KEY"), _key(b"PGP PRIVATE KEY BLOCK", b"Version: 1\n\n"),
                        _key(b"RSA PRIVATE KEY", b"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\n"),
                        b'{"private_key": "-----BEGIN ' + b'PRIVATE KEY-----\\n' + b"Q" * 40 + b'\\n"}'],
    "private_key_header": [b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN PGP PRIVATE KEY BLOCK-----\x00next string",
                           b'"-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"'],
    "aws_secret_access_key": [b"aws_secret_access_key = " + b"wJalrXUtnFEMI/K7MDENG/" + b"bPxRfiCYEXAMPLEKEY",
                              b"AWS_SECRET_ACCESS_KEY=" + b"Q" * 40, b'"SecretAccessKey": "' + b"Qq/+" * 10 + b'"'],
    "url_password": [b"postgres://app:" + b"s3cr3t-Passw0rd" + b"@db.internal:5432/main",
                     b"https://user:" + b"hunter2hunter2" + b"@example.com/repo.git"],
    "llm_env_key": [b"ANTHROPIC_API" + b"_KEY=" + b"Q" * 20, b"export OPENAI_API" + b"_KEY = " + b"Q" * 20],
    "chat_role_json": [b'{"role": "user", "content": "hi"}', b'"role":"assistant"'],
    "chat_template_marker": [b"<|im_start|>system", b"[INST] hello [/INST]", b"<<SYS>>"],
    "system_prompt_opener": [b"You are a helpful assistant", b"You are the Security Analyst"],
    "mcp_method": [b'{"method": "tools/call"}', b'"method":"notifications/initialized"'],
    "jsonrpc_envelope": [b'{"jsonrpc": "2.0", "id": 1}'],
    "mcp_tool_name": [b'"toolName":"search-web"', b'"tool_name": "read_file"',
                      b'{"name": "read_file", "arguments": {"path": "/etc/hosts"}}',
                      b'{"type":"tool_use","id":"toolu_01A","name":"get_weather","input":{"city":"Oslo"}}',
                      b'{"type": "function_call", "name": "run_query", "arguments": "{}"}'],
    "react_trace": [b"Thought: I should look\n", b"Action Input: ls\n", b"Final Answer: done",
                    b'"log": "ok\\nAction: search "'],
    "agent_framework": [b"import langchain_core", b"CrewAgentExecutor", b"llama_index", b"import autogen\n",
                        b"from autogen import Agent", b"pyautogen==0.2", b"autogen_agentchat.agents", b"autogen.agentchat"],
    "conversation_turn": [b"Human: hello", b"Assistant: hi there", b'"text": "hi\\n\\nAssistant: yes"'],
    "provider_endpoint": [b"https://api.openai.com/v1", b"api.anthropic.com", b"api.x.ai"],
    "model_name": [b"gpt-4o", b"claude-sonnet-4-5", b'"model": "o1-mini"', b"model=o3", b"deepseek-r1"],
    "gguf_magic": [b"GGUF\x03\x00\x00\x00", b"GGUF\x02\x00\x00\x00", b"GGUF\x00\x00\x00\x03"],
    "local_runtime": [b"llama.cpp", b"ollama serve", b"llama_model_loader: loaded", b"n_ctx = 512", b"llama_n_ctx",
                      b"audio_n_ctx"],
    "gguf_metadata": [b"general.architecture", b"llama.context_length", b"tokenizer.chat_template"],
}

NEGATIVE = {
    "anthropic_api_key": [b"sk-ant-short", b"ant-api03-" + b"Q" * 30],
    "openai_api_key": [b"sk-ant-" + b"api03-" + b"Q" * 30, b"sk-short", b"task-" + b"Q" * 5],
    "aws_access_key_id": [b"AKIA" + b"Q" * 15, b"akia" + b"IOSFODNN7EXAMPLE", b"ASIA" + b"IOSFODNN7EXAMPLE", b"AKIA" + b"IOSFODNN7EXAMPL" + b"e",
                          b"ISAKIA" + b"IOSFODNN7EXAMPLE", b"AKIA" + b"IOSFODNN7EXAMPLE" + b"Z"],
    "aws_session_key_id": [b"ASIA" + b"Q" * 15, b"asia" + b"IOSFODNN7EXAMPLE", b"AKIA" + b"IOSFODNN7EXAMPLE", b"ASIA" + b"Q" * 17],
    "google_api_key": [b"AIza" + b"Q" * 10, b"aiza" + b"Q" * 35, b"xAIza" + b"Q" * 35, b"AIza" + b"Q" * 36],
    "github_token": [b"gh" + b"p_" + b"A" * 10, b"gh" + b"x_" + A36, b"github" + b"_pat_short"],
    "slack_token": [b"xox" + b"z-" + b"1234567890-abcdefghij", b"xox" + b"b-abc"],
    "jwt": [b"eyJ" + b"abc.def", b"notajwt.eyJ", b"eyJ" + b"short.short.short"],
    "bearer_token": [b"bearer of bad news", b"Bearer short"],
    "huggingface_token": [b"hf" + b"_short", b"shf" + b"x" * 40],
    "gcp_service_account": [b'{"type": "authorized_user"}', b'"type": "serviceaccount"'],
    "private_key_pem": [b"-----BEGIN PUBLIC KEY-----", b"-----BEGIN CERTIFICATE-----",
                        b"-----BEGIN PGP PUBLIC KEY BLOCK-----", b"-----BEGIN RSA PRIVATE KEY-----",
                        b"-----BEGIN PGP PRIVATE KEY BLOCK-----\x00next string",
                        b"-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n"],
    "private_key_header": [_key(b"RSA PRIVATE KEY"), b"-----BEGIN PUBLIC KEY-----"],
    "aws_secret_access_key": [b"aws_secret_access_key = " + b"Q" * 20, b"aws_secret_access_key=" + b"Q" * 41,
                              b"the aws_secret_access_key is rotated", b"checksum=" + b"Q" * 40],
    "url_password": [b"https://example.com/a:b@c", b"https://user@example.com/", b"http://host:8080/path",
                     b"scheme://user:password@host", b"https://%s:%s@proxy", b"redis://:${REDIS_PASSWORD}@cache",
                     b"://nobody:notascheme123@x", b"sall://\x00\x00x:abcdefgh@s", b"http://u:\x01\x02\x03\x04\x05\x06@host",
                     b"http://u:\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9@host"],
    "llm_env_key": [b"ANTHROPIC_API" + b"_KEY=", b"ANTHROPIC_API" + b"_KEY=abc", b"SOME_API" + b"_KEY=" + b"Q" * 20],
    "chat_role_json": [b'{"role": "admin"}', b'"roles": ["user"]'],
    "chat_template_marker": [b"<|im_stop|>", b"[INSTALL]", b"[INSTRUCTION]"],
    "system_prompt_opener": [b"You are here", b"you are a helper", b"You are 5 years old"],
    "mcp_method": [b'{"method": "GET"}', b'"method": "tools/other"'],
    "jsonrpc_envelope": [b'{"jsonrpc": "1.0"}', b'"jsonrpc"'],
    "mcp_tool_name": [b'"name": "Read"', b'"name": "ab"', b'"name": "has space"',
                      b'"name":"callback"', b'{"returns_async":{"name":"callback","parameters":[{"name":"cookie"}]}}', b'{"name":"lodash","version":"4.17.21"}',
                      b'{"name": "details", "description": "Shows details"}', b'"type":"tool_use","name":"x"'],
    "react_trace": [b"Thoughtful: yes", b"Action:", b"Observations are noted", b"WebSearchAction: TypeAlias",
                    b"-> _OwnedObservation:\n"],
    "agent_framework": [b"language chain", b"auto gen", b"Build time autogenerated kernel key", b"run ./autogen.sh first",
                        b"import autogenerated"],
    "conversation_turn": [b"Humane: no", b"Assistants: many", b"Human:", b"-> OpenAI:\n", b"class BedrockOpenAI: pass"],
    "provider_endpoint": [b"api.example.com", b"openai.com/docs", b"api.openai.org"],
    "model_name": [b"ratio 3 o1 and o3 done", b"xo1y xo3y", b"xgpt-4", b"claude"],
    "gguf_magic": [b"gguf", b"GGUe", b"GGU", b"GGUF_TYPE", b"GGUF file", b"GGUF\x00\x00\x00\x00", b"GGUF\x04\x00\x00\x00"],
    "local_runtime": [b"llama", b"n_ctxt", b"cola", b"X509_sign_ctx(", b"in_ctx"],
    "gguf_metadata": [b"general.public", b"context_length", b"tokenizer.other"],
}
