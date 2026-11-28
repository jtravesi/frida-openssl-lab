#!/usr/bin/env python3
"""PoC 01: crypto tracer.

Runs a program (or attaches to a running process) with agent.js loaded,
prints each cryptographic operation it performs and, when it exits, an
inventory of the cryptography it used and the findings against current
guidance.

    trace.py [options] -- PROGRAM [ARGS...]
    trace.py [options] -p PID
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path

import frida

from findings import SEVERITIES, describe, findings, inventory

AGENT = Path(__file__).with_name("agent.js")

KIND_TITLES = {
    "cipher": "Ciphers",
    "digest": "Digests",
    "kdf": "Key derivation",
    "keygen": "Key generation",
    "signature": "Signatures",
    "key-agreement": "Key agreement",
    "random": "Random bytes",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Trace the cryptography a process uses through OpenSSL.",
        usage="%(prog)s [options] (-p PID | -- PROGRAM [ARGS...])")
    parser.add_argument("-p", "--pid", type=int, help="attach to a running process instead of starting one")
    parser.add_argument("--json", action="store_true", help="print JSON lines instead of text")
    parser.add_argument("--secrets", action="store_true",
                        help="include keys, IVs and salts in the events (off by default)")
    parser.add_argument("--include-internal", action="store_true",
                        help="also report calls libcrypto makes to itself")
    parser.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit with status 1 if there is a finding this severe or worse")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="program to run, after --")
    args = parser.parse_args()
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if bool(args.pid) == bool(args.command):
        parser.error("give either -p PID or a program to run after --")
    return args


def format_event(event: dict) -> str:
    line = f"{event['kind']:<14} {describe(event):<52} [{event['caller']}]"
    secrets = [f"{name}={event[name]}" for name in ("key", "iv", "salt") if event.get(name)]
    return line + ("\n" + " " * 15 + " ".join(secrets) if secrets else "")


def print_report(events: list[dict], found: list) -> None:
    print("\nInventory")
    counts = inventory(events)
    for kind, title in KIND_TITLES.items():
        rows = [(description, n) for (k, description), n in counts.items() if k == kind]
        if not rows:
            continue
        print(f"  {title}")
        for description, n in sorted(rows):
            print(f"    {description:<56} x{n}")

    by_severity = {severity: sum(1 for f, _ in found if f.severity == severity) for severity in SEVERITIES}
    summary = ", ".join(f"{n} {severity}" for severity, n in by_severity.items() if n) or "none"
    print(f"\nFindings ({summary})")
    for finding, n in found:
        times = f" (x{n})" if n > 1 else ""
        print(f"  {finding.severity.upper():<7} {finding.title}{times}")
        print(f"          {finding.detail}")
        print(f"          See: {finding.reference}")


def main() -> int:
    args = parse_args()
    events: list[dict] = []
    finished = threading.Event()

    def on_message(message, _data):
        if message["type"] == "error":
            print(f"agent error: {message.get('description')}", file=sys.stderr)
            if message.get("stack"):
                print(message["stack"], file=sys.stderr)
            return
        event = message["payload"]
        events.append(event)
        if args.json:
            print(json.dumps({"type": "event", **event}), flush=True)
        else:
            print(format_event(event), flush=True)

    device = frida.get_local_device()
    pid = args.pid or device.spawn(args.command)
    session = device.attach(pid)
    session.on("detached", lambda *_: finished.set())

    script = session.create_script(AGENT.read_text(encoding="utf-8"))
    script.on("message", on_message)
    script.load()
    script.exports_sync.configure({"secrets": args.secrets, "internal": args.include_internal})
    if not args.pid:
        device.resume(pid)

    try:
        finished.wait()
    except KeyboardInterrupt:
        # Attached to a long-running process: stop tracing and report.
        session.detach()

    found = findings(events)
    if args.json:
        print(json.dumps({
            "type": "summary",
            "inventory": [{"kind": k, "description": d, "count": n} for (k, d), n in inventory(events).items()],
            "findings": [{**finding.__dict__, "count": n} for finding, n in found],
        }))
    else:
        print_report(events, found)

    if args.fail_on:
        worst = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) <= worst for f, _ in found):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
