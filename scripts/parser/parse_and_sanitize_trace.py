#!/usr/bin/env python3
"""
parse_and_sanitize_trace.py — Trace parser and privacy sanitizer for mobile protocol logs.

Supports:
  1. Android logcat captures with tagged runtime protocol markers (e.g., `[NET]`,
     `msgId-<N>`), extracting timestamps, message ID frequencies, and inter-arrival cadences.
  2. Frida `trace_socket_frames.js` logs (`[SEND/RECV fd=<N> <len>B] msgId(be)=...`).
  3. Process `lsof` / open-file inventories, redacting package names, randomized oat/app
     paths, tokens, cookies, session IDs, UIDs, emails, phone numbers, and IP addresses.
"""

import argparse
import collections
import datetime as dt
import json
import re
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Redaction patterns applied sequentially to every exported log line
SANITIZE_RULES: List[Tuple[re.Pattern, str]] = [
    # Android package IDs in /data/app or /data/data paths (optionally passed via --package)
    (re.compile(r"/data/app/~~[^/]+/[^/]+/"), "/data/app/~~REDACTED/com.example.client-REDACTED/"),
    (re.compile(r"/data/data/[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+){2,}/"), "/data/data/com.example.client/"),
    # Tokens, cookies, session IDs, API keys, auth headers
    (re.compile(r"(?i)(token|session[_-]?id|cookie|api[_-]?key|password|passwd|secret|sign|auth)\s*[:=]\s*['\"]?[^\s,;\"'\}]+['\"]?"), r"\1=REDACTED"),
    # User / account / device identifiers
    (re.compile(r"(?i)\b(uid|user_?id|account_?id|open_?id|platform_?uid|device_?id|uuid)\s*[:=]\s*['\"]?[^\s,;\"'\}]+['\"]?"), r"\1=XXXX"),
    # Emails (avoid Android Anonymous-DexFile@<id>.vdex paths)
    (re.compile(r"(?<!DexFile)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:com|net|org|edu|gov|io|vn|top|co|me|dev|info|biz)\b", re.IGNORECASE), "user@example.invalid"),
    # IPv4 addresses
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "192.0.2.X"),
    # Phone numbers (explicit phone/tel labels or international +CC formatting)
    (re.compile(r"(?i)\b(phone|tel|mobile)\s*[:=]\s*['\"]?\+?\d[\d\s\-]{7,14}\d['\"]?"), r"\1=REDACTED_PHONE"),
    (re.compile(r"(?<!\w)\+\d{1,3}[\s\-]?\d{2,4}[\s\-]?\d{3,4}[\s\-]?\d{3,4}\b"), "REDACTED_PHONE"),
    # Android sandbox UID tags (e.g., u0_a123)
    (re.compile(r"\bu0_a\d+\b"), "u0_aXX"),
    # Normalize custom protocol tag prefix to generic [NET]
    (re.compile(r"\[[A-Z0-9_]*NET\]"), "[NET]"),
]


def sanitize_line(line: str, extra_literals: Optional[List[str]] = None) -> str:
    out = line
    if extra_literals:
        for lit in extra_literals:
            if lit:
                out = out.replace(lit, "com.example.client")
                # Also handle truncated lsof process names (15-char Linux comm limit)
                if len(lit) > 15:
                    out = out.replace(lit[-15:], "example.client")
    for pat, repl in SANITIZE_RULES:
        out = pat.sub(repl, out)
    return out


def parse_logcat_timestamp(ts_str: str) -> Optional[float]:
    try:
        parsed = dt.datetime.strptime(f"2026-{ts_str}", "%Y-%m-%d %H:%M:%S.%f")
        return parsed.timestamp()
    except ValueError:
        return None


def analyze_trace_lines(lines: List[str]) -> Dict[str, Any]:
    logcat_tags: collections.Counter = collections.Counter()
    msgid_counts: collections.Counter = collections.Counter()
    msgid_timestamps: Dict[str, List[float]] = collections.defaultdict(list)
    frida_frames: List[Dict[str, Any]] = []
    all_timestamps: List[float] = []

    logcat_re = re.compile(
        r"^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\d+\s+\d+\s+[VDIWEF]\s+([^:]+):(.*)$"
    )
    net_tag_re = re.compile(r"\[[A-Z0-9_]*NET\]\s*(\d+)")
    msgid_inline_re = re.compile(r"msgId[-:=](\d+)")
    frida_re = re.compile(
        r"^\[(SEND|RECV)\s+fd=(\d+)\s+(\d+)B\]\s+msgId\(be\)=(\d+)\s+msgId\(le\)=(\d+)"
    )

    for raw in lines:
        line = raw.rstrip("\r\n")
        lm = logcat_re.match(line)
        if lm:
            ts_val = parse_logcat_timestamp(lm.group(1))
            tag = lm.group(2).strip()
            body = lm.group(3)
            logcat_tags[tag] += 1
            if ts_val is not None:
                all_timestamps.append(ts_val)
            for mid in net_tag_re.findall(body) + msgid_inline_re.findall(body):
                msgid_counts[mid] += 1
                if ts_val is not None:
                    msgid_timestamps[mid].append(ts_val)
            continue

        fm = frida_re.match(line)
        if fm:
            direction, fd, nbytes, be_id, le_id = fm.groups()
            msgid_counts[be_id] += 1
            frida_frames.append({
                "direction": direction,
                "fd": int(fd),
                "bytes": int(nbytes),
                "msgid_be": int(be_id),
                "msgid_le": int(le_id),
            })

    cadence_sec: Dict[str, Dict[str, float]] = {}
    for mid, ts_list in sorted(msgid_timestamps.items()):
        if len(ts_list) >= 2:
            ts_sorted = sorted(ts_list)
            deltas = [round(ts_sorted[i + 1] - ts_sorted[i], 3) for i in range(len(ts_sorted) - 1)]
            cadence_sec[mid] = {
                "intervals_count": len(deltas),
                "min_s": min(deltas),
                "mean_s": round(statistics.mean(deltas), 3),
                "max_s": max(deltas),
            }

    window_sec = round(max(all_timestamps) - min(all_timestamps), 3) if len(all_timestamps) >= 2 else 0.0

    return {
        "total_lines": len(lines),
        "capture_window_seconds": window_sec,
        "top_logcat_tags": dict(logcat_tags.most_common(10)),
        "unique_msg_ids_observed": len(msgid_counts),
        "msg_id_counts": dict(msgid_counts.most_common()),
        "msg_id_interarrival_seconds": cadence_sec,
        "frida_frame_count": len(frida_frames),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Parse and sanitize mobile protocol traces (logcat, Frida frame logs, or lsof)."
    )
    parser.add_argument("input_file", help="Path to raw trace file")
    parser.add_argument(
        "--sanitize-out",
        help="Write sanitized text log to this path",
    )
    parser.add_argument(
        "--summary-out",
        help="Write JSON summary statistics to this path (default: stdout if --sanitize-out not given)",
    )
    parser.add_argument(
        "--redact-package",
        action="append",
        default=[],
        help="Target Android package ID literal to replace with com.example.client (repeatable)",
    )
    parser.add_argument(
        "--filter-tag",
        help="Optional substring filter when exporting sanitized logcat lines (e.g., LayaBox)",
    )
    args = parser.parse_args()

    in_path = Path(args.input_file)
    if not in_path.is_file():
        print(f"[!] Input file not found: {in_path}", file=sys.stderr)
        return 1

    lines = in_path.read_text(encoding="utf-8", errors="replace").splitlines()
    summary = analyze_trace_lines(lines)

    if args.sanitize_out:
        exported: List[str] = []
        for line in lines:
            if args.filter_tag and args.filter_tag not in line:
                continue
            exported.append(sanitize_line(line, extra_literals=args.redact_package))
        Path(args.sanitize_out).write_text("\n".join(exported) + "\n", encoding="utf-8")
        print(f"[*] Wrote {len(exported)} sanitized lines to {args.sanitize_out}", file=sys.stderr)

    rendered = json.dumps(summary, indent=2)
    if args.summary_out:
        Path(args.summary_out).write_text(rendered + "\n", encoding="utf-8")
        print(f"[*] Wrote trace summary to {args.summary_out}", file=sys.stderr)
    elif not args.sanitize_out:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
