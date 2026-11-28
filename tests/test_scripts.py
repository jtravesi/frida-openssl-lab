"""Runs each script against its target program and checks what it logs.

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


def test_tool_prints_each_value():
    out = trace("tool.js", "crypto_calls")
    # Known values from targets/crypto_calls.c
    assert "Key: 30313233343536373839616263646566" in out          # "0123456789abcdef"
    assert "IV: 66656463626139383736353433323130" in out           # "fedcba9876543210"
    assert "Data to hash: 68656c6c6f20776f726c64 Len: 11" in out   # "hello world"
    assert "Hash Value: b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9 Len: 32" in out
    assert "Password: password Len: 8" in out
    assert "Salt: 73616c74 Len: 4" in out
    assert "Iteration count: 1000" in out
    assert "Generated key: 632c2812e46d4604102ba7618e9d6d7d2f8128f6266b4a03264d2a0460b7dcb3 Len: 32" in out
    assert "Quick generated key: X25519" in out
    assert "Success: true" in out
    assert "Decrypting..." in out


def test_tool_matches_the_program_output():
    """Random values can't be known in advance, so compare what the hooks
    saw with what the program printed."""
    out = trace("tool.js", "crypto_calls")
    for label, hook in [
        ("RAND_bytes", "Random bytes"),
        ("RAND_priv_bytes", "Random bytes"),
        ("X25519 shared secret", "Shared secret"),
        ("P-256 public key", "Success, pkey octet"),
    ]:
        value = re.search(rf"^{label}: ([0-9a-f]+)$", out, re.M).group(1)
        assert f"{hook}: {value}" in out, label
