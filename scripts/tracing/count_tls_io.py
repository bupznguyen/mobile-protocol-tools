#!/usr/bin/env python3
"""
count_tls_io.py — Passive TLS I/O call counter via Frida.

Attaches to an authorized or self-instrumented Android process and counts
SSL_read / SSL_write invocations in libssl.so over a bounded observation window.
Does not read, modify, or log plaintext payloads or session secrets.
"""

import argparse
import os
import sys
import time
import frida

FRIDA_AGENT = """
const counts = { SSL_read: 0, SSL_write: 0 };

try {
  const ssl = Process.getModuleByName("libssl.so");

  for (const name of Object.keys(counts)) {
    const address = ssl.findExportByName(name);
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
    parser = argparse.ArgumentParser(description="Count libssl.so SSL_read/SSL_write calls.")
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
    print(f"[*] Observing TLS I/O counts for {args.duration}s on {args.package}...", flush=True)

    try:
        time.sleep(args.duration)
    finally:
        session.detach()
        print("[*] Detached Frida session.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
