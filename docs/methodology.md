# Methodology: Three-Layer Protocol Schema Recovery & Trust-Boundary Classification

## Overview

Closed-source mobile clients—particularly cross-platform game engines such as LayaNative (`liblayaair.so`)—frequently execute application logic in downloaded JavaScript bundles while exchanging undocumented binary frames over persistent sockets. To make protocol reverse engineering and client–server trust-boundary audits reproducible, `mobile-protocol-tools` separates collection and inference into three independent, auditable layers.

## Layer 1 — Static Bundle & Cache Analysis

1. **Runtime container inventory**: Enumerate split APKs, mapped native shared libraries (`lsof`, `/proc/<pid>/maps`), and engine cache directories (`LayaCache/appCache/`).
2. **Cache framing strip**: Strip engine-specific binary headers (e.g., the 48-byte `0xFFEE8877` LayaCache header) to obtain deterministic UTF-8 JavaScript bundles and record SHA-256 prefixes for version pinning.
3. **Wire-framing recovery**: Identify the low-level transport `send()` routine and serialization runtime (`proto.serializeBinary` / `proto.deserializeBinary`) to confirm byte-order and framing (`[uint16_be msgId][protobuf payload]`).
4. **Call-site & handler extraction** (`scripts/bundle/extract_bundle_schemas.py`):
   - **C2S (Client-to-Server)**: Parse `.send(<msgId>, <var>)` call sites and trace preceding `proto.alloc()` property writes (`var.<field> = ...`).
   - **S2C (Server-to-Client)**: Parse `this.regNetMsg(<msgId>, this.<handler>)` registrations and extract property reads on the deserialized argument inside each matched handler body.

## Layer 2 — Passive Runtime Tracing

Before decoding individual messages, characterize the transport channel passively on an authorized or self-instrumented build:

1. **Engine & crypto fingerprinting** (`probe_modules.js`, `probe_engine.js`): Identify loaded engine libraries (`liblayaair.so`, V8/QuickJS/Lua/IL2CPP) and TLS modules (`libssl.so`).
2. **Transport path disambiguation** (`count_tls_io.py`, `count_socket_io.py`): Measure call counts on `libssl.so` vs. `libc.so` socket primitives (`send`, `recv`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`) to determine whether game traffic rides over standard TLS or custom framing over BSD sockets.
3. **Per-FD channel isolation** (`profile_socket_fds.py`): Aggregate syscall counts and transferred byte volumes per file descriptor to isolate the persistent protocol FD from auxiliary HTTP/telemetry FDs.
4. **Frame header & cadence logging** (`trace_socket_frames.js`, `parse_and_sanitize_trace.py`): Capture `[SEND/RECV]` frame lengths, 2-byte big/little-endian message IDs, and logcat `[NET]` server-push cadences.
5. **Read-only state transition ordering** (`watch_state_order.js`): Observe millisecond-level update ordering of client-side memory mirrors (accounting for V8 31-bit Smi `x2` integer tagging) without mutating memory.

## Layer 3 — Controlled Differential Observation & Trust-Boundary Classification

For each server-visible action under study (executed strictly on instrumented builds or test environments under authorization), compare baseline server responses against controlled client-side input or state perturbations and assign one of three mutually exclusive trust labels (see [annotation-protocol.md](./annotation-protocol.md)):

- **`server-authoritative`**: The backend validates state transitions independently; perturbed or unauthorized client requests are ignored, rejected, or reconciled back to server state on session reload.
- **`client-authoritative`**: The backend accepts a client-asserted value, state transition, or entitlement without independent server-side verification, causing persistent server state divergence.
- **`ambiguous`**: Available traces are insufficient to determine server authority unambiguously (e.g., silent timeout, rate-limited drop, transient cached state, or missing synchronous acknowledgment).

## Sanitization & Ethics Guardrails

- All raw captures are passed through `scripts/parser/parse_and_sanitize_trace.py` before archival to strip target package identifiers, tokens, cookies, session IDs, UIDs, emails, phone numbers, and IP addresses.
- No exploit payloads, memory-patching routines, or live-service abuse procedures are distributed in this repository.
- Any validation gap touching a live commercial service is disclosed privately to the vendor under a 90-day coordinated disclosure window.
