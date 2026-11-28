"""PoC 04: weak randomness, against targets/weak_keygen.c.

With the RNG forced, the program's keys stop being random: they repeat
across runs with the same seed, and the symmetric key equals a stream
predict.py computes from the seed alone.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "pocs" / "04-weak-randomness"


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, POC / "predict.py", *args],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )


def forced(seed: int) -> dict[str, str]:
    """The target's output lines under the forced RNG, as label -> hex."""
    result = run("--seed", str(seed), "--", ROOT / "build" / "weak_keygen")
    assert result.returncode == 0, result.stderr
    assert "agent error" not in result.stderr
    out = {}
    for line in result.stdout.splitlines():
        if ":" in line:
            label, value = line.split(":", 1)
            out[label.strip()] = value.strip()
    return out


def test_keys_repeat_across_runs():
    first = forced(1337)
    second = forced(1337)
    assert first == second
    # And a real run almost certainly differs from the forced one.
    real = subprocess.run([ROOT / "build" / "weak_keygen"], capture_output=True, text=True, timeout=60)
    assert first["AES-256 key"] not in real.stdout


def test_symmetric_key_is_predictable():
    # The key the program drew first equals the first 32 bytes of the
    # stream, computed from the seed without running the program.
    predicted = run("--seed", "1337", "--bytes", "32").stdout.strip()
    assert forced(1337)["AES-256 key"] == predicted
    # The token is the next 16 bytes.
    token_and_more = run("--seed", "1337", "--bytes", "48").stdout.strip()
    assert forced(1337)["Session token"] == token_and_more[64:96]


def test_ec_key_is_repeatable():
    assert forced(1337)["EC public key"] == forced(1337)["EC public key"]


def test_different_seeds_give_different_keys():
    assert forced(1337)["AES-256 key"] != forced(42)["AES-256 key"]


def test_bytes_mode_matches_agent_stream():
    # Two seeds, to be sure --bytes isn't returning something constant.
    assert run("--seed", "1", "--bytes", "8").stdout.strip() != run("--seed", "2", "--bytes", "8").stdout.strip()
    assert len(run("--seed", "1", "--bytes", "32").stdout.strip()) == 64
