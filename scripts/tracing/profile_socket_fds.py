#!/usr/bin/env python3
"""
profile_socket_fds.py — Passive per-FD socket volume profiler via Frida.

Aggregates syscall counts and transferred byte totals per file descriptor
(fd_<N>) across libc.so socket primitives over a bounded window to isolate
the primary persistent binary protocol channel from auxiliary HTTP/telemetry FDs.
"""

import argparse
import json
import os
import sys
import time
import frida

FRIDA_AGENT_TEMPLATE = """
const names = ["send", "recv", "sendto", "recvfrom", "sendmsg", "recvmsg"];
const result = {};

try {
  const libc = Process.getModuleByName("libc.so");

  for (const name of names) {
    const address = libc.findExportByName(name);
    if (address === null) continue;

    Interceptor.attach(address, {
      onEnter(args) {
        this.fd = args[0].toInt32();
      },
      onLeave(retval) {
        const bytes = retval.toInt32();
        if (bytes <= 0) return;

        const key = "fd_" + this.fd;
        if (!result[key]) result[key] = {};
        if (!result[key][name]) {
          result[key][name] = { calls: 0, bytes: 0 };
        }

        result[key][name].calls++;
        result[key][name].bytes += bytes;
      }
    });
  }

  setTimeout(() => send(result), __WINDOW_MS__);
} catch (e) {
  send({ error: String(e) });
}
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Profile per-FD socket call and byte volumes.")
    parser.add_argument(
        "--device",
        default=os.environ.get("FRIDA_DEVICE", "emulator-5554"),
        help="ADB/Frida device serial (default: $FRIDA_DEVICE or emulator-5554)",
    )
    parser.add_argument(
        "--package",
        default=os.environ.get("TARGET_PACKAGE", "com.example.mobileclient"),
        help="Target Android package ID (default: $TARGET_PACKAGE)",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=15,
        help="Aggregation window in seconds (default: 15)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    device = frida.get_device(args.device, timeout=10)
    matches = [a for a in device.enumerate_applications() if a.identifier == args.package]
    if not matches or not matches[0].pid:
        print(f"[!] Running process not found for package: {args.package}", file=sys.stderr)
        return 1

    session = device.attach(matches[0].pid)
    agent_src = FRIDA_AGENT_TEMPLATE.replace("__WINDOW_MS__", str(args.duration * 1000))
    script = session.create_script(agent_src)
    script.on(
        "message",
        lambda msg, _data: print(json.dumps(msg.get("payload", msg), indent=2), flush=True),
    )
    script.load()
    print(f"[*] Profiling per-FD socket I/O for {args.duration}s on {args.package}...", flush=True)

    try:
        time.sleep(args.duration + 2)
    finally:
        session.detach()
        print("[*] Detached Frida session.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
