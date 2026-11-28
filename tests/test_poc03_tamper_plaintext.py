"""PoC 03: tampering with plaintext, against targets/messenger.c.

The messenger prints what the sender meant to send and what the receiver
accepted after decrypting and checking the GCM tag. When the agent changes
the plaintext, the two differ and the tag still verifies.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "pocs" / "03-tamper-plaintext"


def run_messenger(message: str, *replace: str) -> subprocess.CompletedProcess:
    args = []
    for rule in replace:
        args += ["--replace", rule]
    return subprocess.run(
        [sys.executable, POC / "tamper.py", *args, "--", ROOT / "build" / "messenger", message],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )


def received(output: str) -> str:
    line = next(line for line in output.splitlines() if line.startswith("Receiver accepted:"))
    return line.split(":", 1)[1].strip()


def test_amount_is_changed_under_encryption():
    result = run_messenger("to=alice amount=0100", "0100=9999")
    assert result.returncode == 0, result.stderr
    assert "agent error" not in result.stderr
    # The sender meant 0100; the receiver decrypted, the tag verified, and
    # it accepted 9999.
    assert "Sender wants to send:  to=alice amount=0100" in result.stdout
    assert received(result.stdout) == "to=alice amount=9999"
    assert "0100" not in received(result.stdout)


def test_several_replacements():
    result = run_messenger("to=alice amount=0100", "alice=event", "0100=9999")
    assert result.returncode == 0, result.stderr
    assert received(result.stdout) == "to=event amount=9999"
    assert result.stderr.count("[tamper]") >= 2


def test_tag_still_verifies():
    # The receiver rejects a bad tag with "tag check FAILED" and exit 1.
    # Tampering before encryption must not trigger that.
    result = run_messenger("to=alice amount=0100", "0100=9999")
    assert "tag check FAILED" not in result.stdout
    assert "Receiver accepted:" in result.stdout


def test_untouched_when_nothing_matches():
    # The message is delivered unchanged, and tamper.py reports no change.
    result = run_messenger("to=alice amount=0100", "9999=0000")
    assert result.returncode == 1  # nothing changed
    assert received(result.stdout) == "to=alice amount=0100"


def test_length_mismatch_is_rejected():
    result = run_messenger("to=alice amount=0100", "alice=eve")
    assert result.returncode != 0
    assert "same length" in result.stderr
