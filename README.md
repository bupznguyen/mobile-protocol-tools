Independent researcher, Thien Menh Research — mobile client/server trust boundaries.

# mobile-protocol-tools

Reproducible pipeline for recovering protocol schemas from closed-source mobile clients — bundle analysis, runtime tracing, and controlled differential observation.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0004--3328--1272-A6CE39.svg)](https://orcid.org/0009-0004-3328-1272)

## Purpose

Commercial mobile clients—particularly cross-platform game runtimes such as LayaNative—frequently execute business logic in downloaded JavaScript bundles and communicate over undocumented binary protocols. This repository publishes the sanitized instrumentation scripts, static bundle schema extractor, trace sanitizer, and annotation protocol used at **Thien Menh Research** so that protocol schema-coverage measurements and client–server trust-boundary classifications can be independently audited and reproduced.

## Repository Contents

```text
mobile-protocol-tools/
├── config.example.env                    # Environment variable template (no live targets or secrets)
├── docs/
│   ├── methodology.md                    # Three-layer schema recovery & observation workflow
│   └── annotation-protocol.md            # Fixed 3-label trust-boundary coding rules (SA / CA / AM)
├── samples/
│   ├── bundle_schema_summary.json        # Anonymized static schema-coverage report (1,447 unique msgIds)
│   ├── sanitized_logcat_trace.txt        # Anonymized runtime LayaBox [NET] push cadence trace
│   ├── sanitized_process_lsof.txt        # Anonymized Android runtime open-file & split-APK inventory
│   └── trace_summary.json                # Aggregated cadence & logcat tag metrics from real capture
└── scripts/
    ├── bundle/
    │   └── extract_bundle_schemas.py     # Static JS bundle & LayaCache (0xFFEE8877) schema extractor
    ├── parser/
    │   └── parse_and_sanitize_trace.py   # Trace cadence parser + automated PII/secret sanitizer
    └── tracing/
        ├── probe_modules.js              # Passive Frida check: arch, platform, engine/TLS modules
        ├── probe_engine.js               # Passive Frida check: mobile game / JS runtime fingerprint
        ├── count_tls_io.py               # Passive libssl.so SSL_read / SSL_write call counter
        ├── count_socket_io.py            # Passive libc.so BSD socket syscall counter
        ├── profile_socket_fds.py         # Per-FD socket call and byte-volume profiler
        ├── trace_socket_frames.js        # Passive send/recv 2-byte msgId header & hex logger
        └── watch_state_order.js          # Read-only transition-order observer for state mirrors
```

## Prerequisites

- Python 3.9+ (standard library only for `scripts/bundle/` and `scripts/parser/`).
- `frida` Python bindings (`pip install frida-tools`) and matching `frida-server` on an authorized or self-instrumented Android device/emulator (only for `scripts/tracing/`).

Configure target parameters via environment variables (see [`config.example.env`](./config.example.env)):

```bash
export FRIDA_DEVICE="emulator-5554"
export TARGET_PACKAGE="com.example.mobileclient"
export OBSERVE_SECONDS="20"
```

## How to Run Each Script

### 1. Static Bundle Schema Extraction

Extract C2S (`.send`) and S2C (`.regNetMsg`) message IDs, wire-framing signatures, opcode-block distributions, and static field-recovery rates from a client JavaScript bundle (automatically strips 48-byte `0xFFEE8877` LayaCache headers if present):

```bash
python scripts/bundle/extract_bundle_schemas.py path/to/client_bundle.js --out schema_summary.json
```

Pass `--include-fields` only for local private analysis; omit it when exporting anonymized summaries.

### 2. Passive Runtime Engine & Transport Profiling

Identify loaded runtime/TLS modules and determine whether application traffic traverses `libssl.so` or raw `libc.so` sockets:

```bash
frida -U "$TARGET_PACKAGE" -l scripts/tracing/probe_modules.js
frida -U "$TARGET_PACKAGE" -l scripts/tracing/probe_engine.js

python scripts/tracing/count_tls_io.py --device "$FRIDA_DEVICE" --package "$TARGET_PACKAGE" --duration 20
python scripts/tracing/count_socket_io.py --device "$FRIDA_DEVICE" --package "$TARGET_PACKAGE" --duration 20
python scripts/tracing/profile_socket_fds.py --device "$FRIDA_DEVICE" --package "$TARGET_PACKAGE" --duration 15
```

### 3. Passive Socket Frame Header Tracing & Read-Only State Observation

Record frame lengths and candidate 2-byte big/little-endian message IDs (set `HEADER_ONLY = true` inside the script when collecting shareable captures):

```bash
frida -U "$TARGET_PACKAGE" -l scripts/tracing/trace_socket_frames.js
```

To observe millisecond-level update ordering between two candidate client state mirrors without modifying memory, load `watch_state_order.js` and supply addresses via Frida RPC (`rpc.exports.watch(addrA, addrB)`).

### 4. Trace Parsing & Automated Sanitization

Compute observed message counts and inter-arrival cadences while redacting sensitive identifiers before archiving or publishing trace fragments:

```bash
python scripts/parser/parse_and_sanitize_trace.py raw_logcat.txt \
  --filter-tag LayaBox \
  --redact-package "$TARGET_PACKAGE" \
  --sanitize-out samples/sanitized_logcat_trace.txt \
  --summary-out samples/trace_summary.json
```

## Data Sanitization Notes

Every script, configuration file, and sample trace in this repository has been audited and sanitized prior to commit:

- Hardcoded target Android package identifiers and randomized `/data/app/` installation hashes were replaced with environment variables or `com.example.client` placeholders.
- Session tokens, cookies, session IDs, API keys, passwords, user/account/device UIDs (`uid=XXXX`), email addresses, phone numbers, Linux app UIDs (`u0_aXX`), and IPv4 addresses are stripped or normalized via `scripts/parser/parse_and_sanitize_trace.py`.
- Raw client binaries, cached asset bundles, proprietary field dictionaries, and live heap memory addresses are excluded via `.gitignore` and never committed.

## Ethics & Responsible Disclosure

- **Authorized & instrumented builds only**: All measurements and scripts in this repository are designed for self-instrumented deployments or builds supplied under permission for empirical security research.
- **No exploit code**: This repository intentionally excludes memory-patching scripts, client tampering routines, and instructions for exploiting or abusing live commercial services.
- **Coordinated disclosure**: Any validation gap or trust-boundary finding touching a live service is reported privately to the vendor under a **90-day coordinated disclosure window** before any identifying details are published.

## Author & Citation

- **Author**: Nguyen Phuoc Toan — Independent Researcher, Thien Menh Research (Hanoi, Vietnam)
- **ORCID**: [https://orcid.org/0009-0004-3328-1272](https://orcid.org/0009-0004-3328-1272)
- **Contact**: `contact@thienmenh.top`
- **License**: [MIT](./LICENSE)
