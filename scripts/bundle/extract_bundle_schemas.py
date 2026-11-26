#!/usr/bin/env python3
"""
extract_bundle_schemas.py — Static protocol schema extractor for JS mobile client bundles.

Parses minified JavaScript client bundles (optionally stripping a 48-byte
LayaNative appCache binary header with magic 0xFFEE8877), recovers:
  1. Client-to-server (C2S) message IDs from `.send(<id>, <payload>)` call sites
     and statically assigned payload fields following `proto.alloc()`.
  2. Server-to-client (S2C) message IDs from `.regNetMsg(<id>, this.<handler>)`
     registrations and property accesses inside matched handler bodies.
  3. Opcode-block distribution and reproducible schema-coverage summary metrics.

Emits anonymized JSON metadata (no source snippets or proprietary identifiers).
"""

import argparse
import collections
import hashlib
import json
import os
import re
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

LAYA_CACHE_MAGIC = b"\xff\xee\x88w"
LAYA_CACHE_HEADER_LEN = 48

BUILTIN_JS_PROPS = frozenset({
    "length", "toString", "valueOf", "constructor", "prototype",
    "forEach", "map", "filter", "push", "pop", "slice", "splice",
    "indexOf", "includes", "concat", "join", "sort", "keys",
})


def load_bundle_text(path: Path) -> Tuple[str, Dict[str, Any]]:
    raw = path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    header_stripped = False
    if raw.startswith(LAYA_CACHE_MAGIC) and len(raw) > LAYA_CACHE_HEADER_LEN:
        payload = raw[LAYA_CACHE_HEADER_LEN:]
        header_stripped = True
    else:
        payload = raw
    text = payload.decode("utf-8", errors="replace")
    meta = {
        "file_bytes": len(raw),
        "decoded_chars": len(text),
        "sha256_prefix": sha256[:16],
        "laya_cache_header_stripped": header_stripped,
    }
    return text, meta


def extract_c2s(js: str) -> Tuple[Dict[int, Set[str]], Set[int], Set[int], int]:
    all_send_calls = re.findall(r"\.send\s*\(\s*(\d+)\b", js)
    send_ids: Set[int] = {int(x) for x in all_send_calls}
    c2s_fields: Dict[int, Set[str]] = collections.defaultdict(set)
    c2s_empty: Set[int] = set()
    c2s_indirect: Set[int] = set()

    pattern = re.compile(r"\.send\s*\(\s*(\d+)\s*(?:,\s*([^)\n;]{1,60}))?\s*\)")
    for m in pattern.finditer(js):
        mid = int(m.group(1))
        arg = m.group(2).strip() if m.group(2) else ""
        if not arg:
            c2s_empty.add(mid)
            continue
        if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", arg):
            window = js[max(0, m.start() - 500):m.start()]
            alloc_idx = window.rfind(arg + "=proto.alloc()")
            if alloc_idx == -1:
                alloc_idx = window.rfind(arg + " = proto.alloc()")
            sub = window[alloc_idx:] if alloc_idx != -1 else window[-250:]
            fields = re.findall(
                r"\b" + re.escape(arg) + r"\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=",
                sub,
            )
            if fields:
                for fl in fields:
                    c2s_fields[mid].add(fl)
            elif alloc_idx != -1:
                c2s_empty.add(mid)
            else:
                c2s_indirect.add(mid)
        else:
            c2s_indirect.add(mid)

    with_fields = set(c2s_fields.keys())
    empty_only = c2s_empty - with_fields
    indirect_only = (send_ids - with_fields) - empty_only
    return c2s_fields, empty_only, indirect_only, len(all_send_calls)


def extract_s2c(js: str) -> Tuple[Dict[int, Set[str]], Set[int], int, int]:
    all_reg_calls = re.findall(r"\.regNetMsg\s*\(\s*(\d+)\b", js)
    reg_ids: Set[int] = {int(x) for x in all_reg_calls}
    s2c_fields: Dict[int, Set[str]] = collections.defaultdict(set)
    matched_handlers = 0

    reg_pat = re.compile(
        r"this\.regNetMsg\s*\(\s*(\d+)\s*,\s*this\.([A-Za-z0-9_$]+)\s*\)"
    )
    for m in reg_pat.finditer(js):
        mid = int(m.group(1))
        fn = m.group(2)
        after = js[m.end():m.end() + 12000]
        fm = re.search(
            r"(?:^|[}\s;])"
            + re.escape(fn)
            + r"\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{",
            after,
        )
        if not fm:
            continue
        matched_handlers += 1
        param = fm.group(1)
        pos = fm.end()
        depth = 1
        limit = min(len(after), fm.end() + 2500)
        while pos < limit and depth > 0:
            ch = after[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        body = after[fm.end():pos]
        props = re.findall(
            r"\b" + re.escape(param) + r"\.([A-Za-z_$][A-Za-z0-9_$]*)",
            body,
        )
        for pr in props:
            if pr not in BUILTIN_JS_PROPS:
                s2c_fields[mid].add(pr)

    return s2c_fields, reg_ids, len(all_reg_calls), matched_handlers


def detect_framing(js: str) -> Dict[str, Any]:
    big_endian_2b = bool(
        re.search(r"writeByte\s*\(\s*\(65535\s*&\s*\w+\)\s*>>\s*8\s*\)", js)
    )
    uses_serialize = "proto.serializeBinary" in js
    uses_msgpack = "msgpack.decode" in js
    return {
        "two_byte_big_endian_msgid": big_endian_2b,
        "uses_proto_serialize_binary": uses_serialize,
        "uses_msgpack_for_assets": uses_msgpack,
    }


def analyze_bundle(path: Path, include_field_names: bool = False) -> Dict[str, Any]:
    js, meta = load_bundle_text(path)
    c2s_fields, c2s_empty, c2s_indirect, total_send_calls = extract_c2s(js)
    s2c_fields, s2c_ids, total_reg_calls, matched_handlers = extract_s2c(js)

    c2s_ids = set(c2s_fields.keys()) | c2s_empty | c2s_indirect
    union_ids = c2s_ids | s2c_ids
    bidirectional_ids = sorted(c2s_ids & s2c_ids)

    buckets: Dict[str, int] = collections.Counter()
    for mid in sorted(union_ids):
        base = (mid // 1000) * 1000
        buckets[f"{base}-{base + 999}"] += 1

    c2s_lens = [len(v) for v in c2s_fields.values()]
    s2c_lens = [len(v) for v in s2c_fields.values()]

    report: Dict[str, Any] = {
        "bundle_metadata": meta,
        "framing_signatures": detect_framing(js),
        "summary": {
            "total_unique_msg_ids": len(union_ids),
            "msgid_range": [min(union_ids), max(union_ids)] if union_ids else [],
            "bidirectional_msg_ids": bidirectional_ids,
            "opcode_buckets": dict(sorted(buckets.items())),
            "c2s": {
                "total_send_call_sites": total_send_calls,
                "unique_msg_ids": len(c2s_ids),
                "ids_with_static_fields": len(c2s_fields),
                "ids_empty_payload": len(c2s_empty),
                "ids_indirect_payload": len(c2s_indirect),
                "static_field_recovery_rate_pct": round(
                    (len(c2s_fields) / len(c2s_ids) * 100.0) if c2s_ids else 0.0, 2
                ),
                "total_recovered_field_pairs": sum(c2s_lens),
                "fields_per_nonempty_msg": {
                    "min": min(c2s_lens) if c2s_lens else 0,
                    "median": statistics.median(c2s_lens) if c2s_lens else 0,
                    "mean": round(statistics.mean(c2s_lens), 2) if c2s_lens else 0.0,
                    "max": max(c2s_lens) if c2s_lens else 0,
                },
            },
            "s2c": {
                "total_reg_call_sites": total_reg_calls,
                "unique_msg_ids": len(s2c_ids),
                "matched_handler_bodies": matched_handlers,
                "handler_match_rate_pct": round(
                    (matched_handlers / total_reg_calls * 100.0) if total_reg_calls else 0.0, 2
                ),
                "ids_with_static_fields": len(s2c_fields),
                "static_field_recovery_rate_pct": round(
                    (len(s2c_fields) / len(s2c_ids) * 100.0) if s2c_ids else 0.0, 2
                ),
                "total_recovered_field_pairs": sum(s2c_lens),
                "fields_per_nonempty_msg": {
                    "min": min(s2c_lens) if s2c_lens else 0,
                    "median": statistics.median(s2c_lens) if s2c_lens else 0,
                    "mean": round(statistics.mean(s2c_lens), 2) if s2c_lens else 0.0,
                    "max": max(s2c_lens) if s2c_lens else 0,
                },
            },
        },
    }

    if include_field_names:
        report["schemas"] = {
            "c2s": {str(k): sorted(v) for k, v in sorted(c2s_fields.items())},
            "s2c": {str(k): sorted(v) for k, v in sorted(s2c_fields.items())},
        }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Recover static protocol message IDs and field coverage from a JS client bundle."
    )
    parser.add_argument(
        "bundle",
        nargs="?",
        default=os.environ.get("BUNDLE_JS_PATH"),
        help="Path to client JS bundle (or set $BUNDLE_JS_PATH)",
    )
    parser.add_argument(
        "--out",
        "-o",
        help="Write JSON summary report to this file (default: stdout)",
    )
    parser.add_argument(
        "--include-fields",
        action="store_true",
        help="Include per-msgId field name arrays in JSON output (omit for public anonymized summary)",
    )
    args = parser.parse_args()

    if not args.bundle:
        parser.error("Provide a bundle path or set BUNDLE_JS_PATH.")
    bundle_path = Path(args.bundle)
    if not bundle_path.is_file():
        print(f"[!] Bundle file not found: {bundle_path}", file=sys.stderr)
        return 1

    report = analyze_bundle(bundle_path, include_field_names=args.include_fields)
    rendered = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        print(f"[*] Wrote schema report to {args.out}", file=sys.stderr)
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
