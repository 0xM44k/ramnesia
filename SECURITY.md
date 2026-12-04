# Security & responsible use

## Authorized use only
RAMnesia is a defensive **memory-forensics** tool. Only analyse memory you are
authorised to: your own hosts and lab, or systems you have explicit written
permission to examine (an engagement, an incident you're responding to). Do not
use it to extract data from systems or accounts you do not own or control.

Recovered material often contains secrets (API keys, tokens) and private
conversation content. RAMnesia masks the secret formats listed in the README in
every output, and leaves secret context out of HTML reports. Masking is pattern
based: secrets in other formats, and the conversation text itself, are shown.
Handle all output, and the memory dump, as sensitive.

Versions up to 0.5.0 did not do this: matches were masked, but the surrounding
context, recovered conversations, timelines and GGUF output could contain full
secret values in JSON, console, Volatility and HTML output. Delete or protect
reports made with those versions.

## Reporting a vulnerability
If you find a security issue in RAMnesia itself, please do not post the details
publicly. Open an issue that only asks for a private contact
(maintainer: https://github.com/0xM44k), then send:
- a description and impact,
- steps or a proof of concept,
- affected version.

You'll get an acknowledgement within a few days and a fix or mitigation plan.
Coordinated disclosure is appreciated.

## Supported versions
The latest minor release receives fixes. RAMnesia is pre-1.0; APIs may change
between minor versions (see `CHANGELOG.md`).
