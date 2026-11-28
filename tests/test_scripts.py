"""Runs each example against its target program and checks what it logs.

Build the targets first (make), then run: python -m pytest
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def trace(script: str, program: str) -> str:
    """Output of running build/<program> with <script> loaded."""
    result = subprocess.run(
        [sys.executable, ROOT / "tools" / "run.py", ROOT / script, ROOT / "build" / program],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )
    output = ANSI.sub("", result.stdout + result.stderr)
    assert result.returncode == 0, output
    assert "SCRIPT ERROR" not in output, output
    return output


def test_example_1_hooks_a_function():
    out = trace("examples/01-hook-a-function.js", "add")
    assert "a: 2" in out
    assert "b: 3" in out
    assert "Sum: 5" in out


def test_example_2_reads_a_return_value():
    out = trace("examples/02-read-a-return-value.js", "crypto_calls")
    assert "Hash Type: SHA256" in out


def test_example_3_reads_buffers():
    out = trace("examples/03-read-buffers.js", "crypto_calls")
    assert 'Message to encrypt: "attack at dawn" Size: 14' in out
