#!/usr/bin/env python3
"""
count_socket_io.py — Passive libc socket syscall counter via Frida.

Attaches to an authorized or self-instrumented Android process and counts
send, recv, sendto, recvfrom, sendmsg, and recvmsg invocations in libc.so
to identify whether application traffic uses raw BSD sockets vs. TLS APIs.
"""

import argparse
import os
import sys
import time
import frida

FRIDA_AGENT = """
const names = ["send", "recv", "sendto", "recvfrom", "sendmsg", "recvmsg"];
const counts = {};

try {
  const libc = Process.getModuleByName("libc.so");

  for (const name of names) {
    counts[name] = 0;
    const address = libc.findExportByName(name);
    if (address === null) {
      send({ event: "missing", symbol: name });
      continue;
    }

    Interceptor.attach(address, {
      onEnter() { counts[name]++; }
    });
    send({ event: "watching", symbol: name });
  }

  setInterval(() => send({ event: "counts", counts: counts }), 5000);
} catch (e) {
  send({ event: "error", message: String(e) });
}
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Count libc.so socket syscall invocations.")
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
        default=int(os.environ.get("OBSERVE_SECONDS", "20")),
        help="Observation duration in seconds (default: 20)",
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
    script = session.create_script(FRIDA_AGENT)
    script.on("message", lambda msg, _data: print(msg.get("payload", msg), flush=True))
    script.load()
    print(f"[*] Observing socket call counts for {args.duration}s on {args.package}...", flush=True)

    try:
        time.sleep(args.duration)
    finally:
        session.detach()
        print("[*] Detached Frida session.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
