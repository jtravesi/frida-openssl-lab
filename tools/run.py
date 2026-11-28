#!/usr/bin/env python3
"""Run a program under Frida with a script loaded, print what the script
logs and wait for the program to exit.

    python tools/run.py SCRIPT PROGRAM [ARGS...]

The frida command line tool does the same interactively; this runs to
completion without a prompt, which is what the tests need.
"""
import sys
import threading

import frida


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    script_path, argv = sys.argv[1], sys.argv[2:]
    with open(script_path, encoding="utf-8") as f:
        source = f.read()

    device = frida.get_local_device()
    pid = device.spawn(argv)
    session = device.attach(pid)

    finished = threading.Event()
    session.on("detached", lambda *_: finished.set())

    script = session.create_script(source)
    errors = []

    def on_message(message, _data):
        if message["type"] == "error":
            errors.append(message)
            print(f"SCRIPT ERROR: {message.get('description')}", flush=True)
            if message.get("stack"):
                print(message["stack"], flush=True)
        else:
            print(message.get("payload"), flush=True)

    script.on("message", on_message)
    script.set_log_handler(lambda _level, text: print(text, flush=True))
    script.load()
    device.resume(pid)

    if not finished.wait(timeout=60):
        print("Timed out waiting for the program to exit", file=sys.stderr)
        device.kill(pid)
        return 1
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
