#!/usr/bin/env python3
"""PoC 02: TLS key logging.

Runs a program (or attaches to a running one) with agent.js loaded, which
turns on OpenSSL's key log callback inside the process and sends back the
secrets of every TLS connection. They are written in the NSS key log
format that Wireshark reads, so the program's own TLS traffic can be
decrypted even though the program never enabled SSLKEYLOGFILE itself.

    keylog.py [-o keys.log] -- PROGRAM [ARGS...]
    keylog.py [-o keys.log] -p PID

Use it only on programs you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

import frida

AGENT = Path(__file__).with_name("agent.js")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Log a process's TLS session keys in Wireshark's format.",
        usage="%(prog)s [-o FILE] (-p PID | -- PROGRAM [ARGS...])")
    parser.add_argument("-p", "--pid", type=int, help="attach to a running process instead of starting one")
    parser.add_argument("-o", "--output", type=Path, help="append the key log to this file as well as stdout")
    parser.add_argument("-q", "--quiet", action="store_true", help="don't echo the key log lines")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="program to run, after --")
    args = parser.parse_args()
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if bool(args.pid) == bool(args.command):
        parser.error("give either -p PID or a program to run after --")
    return args


def main() -> int:
    args = parse_args()
    log_file = args.output.open("a", encoding="utf-8") if args.output else None
    seen = 0

    finished = threading.Event()

    def on_message(message, _data):
        nonlocal seen
        if message["type"] == "error":
            print(f"agent error: {message.get('description')}", file=sys.stderr)
            if message.get("stack"):
                print(message["stack"], file=sys.stderr)
            return
        payload = message["payload"]
        if "installed" in payload:
            print(f"[+] key logging enabled in {payload['installed']}", file=sys.stderr)
            return
        seen += 1
        if not args.quiet:
            print(payload["line"], flush=True)
        if log_file:
            log_file.write(payload["line"] + "\n")
            log_file.flush()

    device = frida.get_local_device()
    pid = args.pid or device.spawn(args.command)
    session = device.attach(pid)
    session.on("detached", lambda *_: finished.set())

    script = session.create_script(AGENT.read_text(encoding="utf-8"))
    script.on("message", on_message)
    script.load()
    if not args.pid:
        device.resume(pid)

    try:
        finished.wait()
    except KeyboardInterrupt:
        session.detach()

    print(f"[+] logged {seen} key log line(s)", file=sys.stderr)
    if log_file:
        log_file.close()
    return 0 if seen else 1


if __name__ == "__main__":
    sys.exit(main())
