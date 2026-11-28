"""PoC 02: the TLS key logger against targets/tls_pair.c.

The program can write its own key log through SSL_CTX_set_keylog_callback()
(set TLS_PAIR_KEYLOG), which is the mechanism SSLKEYLOGFILE uses. That is
the ground truth: what the agent extracts from outside must match it, line
for line, for every TLS version.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "pocs" / "02-tls-keylog"

# NSS key log format: a label, a client random (64 hex chars) and a secret.
KEYLOG_LINE = re.compile(r"^[A-Z_0-9]+ [0-9a-f]{64} [0-9a-f]+$")


def secrets(path: Path) -> set[str]:
    return {line for line in path.read_text().splitlines() if line.strip()}


def run_keylog(tmp_path: Path, *target_args: str) -> tuple[set[str], set[str]]:
    """Trace tls_pair with the agent while it also writes its own key log.
    Returns (secrets the agent captured, secrets the program logged)."""
    frida_log = tmp_path / "frida.log"
    own_log = tmp_path / "own.log"
    env = {**os.environ, "TLS_PAIR_KEYLOG": str(own_log)}
    result = subprocess.run(
        [sys.executable, POC / "keylog.py", "-q", "-o", frida_log, "--",
         ROOT / "build" / "tls_pair", *target_args],
        capture_output=True, text=True, timeout=120, cwd=ROOT, env=env,
    )
    assert result.returncode == 0, result.stderr
    assert "agent error" not in result.stderr
    assert "key logging enabled" in result.stderr
    return secrets(frida_log), secrets(own_log)


@pytest.mark.parametrize("version, args, labels", [
    ("TLS 1.3", [], {"CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                     "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET"}),
    ("TLS 1.2", ["--tls1.2"], {"CLIENT_RANDOM"}),
])
def test_matches_openssls_own_keylog(tmp_path, version, args, labels):
    captured, logged = run_keylog(tmp_path, *args)
    # The program never enabled SSLKEYLOGFILE for the outside world, yet the
    # agent captured exactly the secrets OpenSSL itself logged.
    assert captured == logged
    assert captured, f"no secrets captured for {version}"
    assert all(KEYLOG_LINE.match(line) for line in captured)
    assert {line.split()[0] for line in captured} == labels


def test_program_keylog_still_works(tmp_path):
    """The agent chains to the program's own callback instead of replacing
    it, so a program that logs keys itself keeps working."""
    captured, logged = run_keylog(tmp_path)
    assert logged, "the program's own callback stopped being called"
    assert captured == logged


def test_no_output_file_needed(tmp_path):
    """Without -o the keys go to stdout, one valid line each."""
    result = subprocess.run(
        [sys.executable, POC / "keylog.py", "--", ROOT / "build" / "tls_pair"],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stdout.splitlines() if KEYLOG_LINE.match(line)]
    assert len(lines) >= 5
