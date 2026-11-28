"""PoC 01: the crypto tracer against targets/legacy_app.c, plus unit tests
for its findings rules."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "pocs" / "01-crypto-tracer"
sys.path.insert(0, str(POC))

import findings  # noqa: E402


def run_tracer(*options: str, program: str = "legacy_app") -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, POC / "trace.py", *options, "--", ROOT / "build" / program],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )


@pytest.fixture(scope="module")
def trace():
    """Events and summary from tracing legacy_app with --json."""
    result = run_tracer("--json")
    assert result.returncode == 0, result.stderr
    lines = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
    events = [line for line in lines if line["type"] == "event"]
    summary = next(line for line in lines if line["type"] == "summary")
    return events, summary


def test_one_event_per_operation(trace):
    events, _ = trace
    kinds = [e["kind"] for e in events if e["kind"] != "random"]
    # legacy_app: PBKDF2, MD5, ECB, 3DES, SHA-256, 3 x GCM, RSA keygen,
    # signature, 2 x X25519 keygen, key agreement, HKDF.
    assert kinds == ["kdf", "digest", "cipher", "cipher", "digest", "cipher", "cipher", "cipher",
                     "keygen", "signature", "keygen", "keygen", "key-agreement", "kdf"]
    assert all(e["caller"] == "legacy_app" for e in events)
    # Each way of drawing random bytes the program uses, once per call.
    assert [e["function"] for e in events if e["kind"] == "random"] == \
        ["RAND_bytes"] * 5 + ["RAND_bytes_ex"]


def test_internal_calls_are_left_out_unless_asked():
    # Signing with RSA draws random bytes inside libcrypto to blind the
    # operation. That is OpenSSL's own business.
    result = run_tracer("--json", "--include-internal")
    events = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{"type": "event"')]
    internal = [e for e in events if e["caller"].startswith("libcrypto")]
    assert internal and all(e["kind"] == "random" for e in internal)
    assert "agent error" not in result.stderr


def test_inventory(trace):
    _, summary = trace
    inventory = {(row["kind"], row["description"]): row["count"] for row in summary["inventory"]}
    assert inventory[("cipher", "AES-256-GCM, encrypt")] == 3
    assert inventory[("cipher", "AES-128-ECB, encrypt")] == 1
    assert inventory[("kdf", "PBKDF2-HMAC-SHA1, 1000 iterations, 8-byte salt")] == 1
    assert inventory[("signature", "RSA-1024, SHA1, sign")] == 1
    assert inventory[("key-agreement", "X25519, 253 bits")] == 1
    assert inventory[("kdf", "HKDF")] == 1


def test_findings(trace):
    _, summary = trace
    titles = {f["title"]: f["severity"] for f in summary["findings"]}
    assert titles == {
        "3DES in use: DES-EDE3-CBC": "high",
        "Broken hash: MD5": "high",
        "ECB mode: AES-128-ECB": "high",
        "IV reused with the same key: AES-256-GCM, 2 times": "high",
        "Key too small: RSA-1024": "high",
        "Signature with SHA1": "high",
        "Too few PBKDF2 iterations: 1000 with SHA1": "high",
        "Short salt: 8 bytes": "medium",
    }


def test_no_key_material_unless_asked(trace):
    events, _ = trace
    assert not any(name in e for e in events for name in ("key", "iv", "salt"))

    result = run_tracer("--json", "--secrets")
    events = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{"type": "event"')]
    ecb = next(e for e in events if e.get("algorithm") == "AES-128-ECB")
    assert len(ecb["key"]) == 32  # 16 bytes in hex


def test_fail_on():
    assert run_tracer("--fail-on", "high").returncode == 1
    # crypto_calls has no IV reuse, no weak cipher and no small key, but
    # its PBKDF2 uses 1000 iterations and a 4-byte salt.
    result = run_tracer("--fail-on", "high", program="crypto_calls")
    assert result.returncode == 1
    assert "Too few PBKDF2 iterations: 1000 with SHA256" in result.stdout


# Unit tests for the rules -------------------------------------------------

def test_names_are_normalised():
    assert findings.normalise("id-aes256-GCM") == "AES-256-GCM"
    assert findings.normalise("SHA2-256") == "SHA256"
    assert findings.normalise("sha1") == "SHA1"


@pytest.mark.parametrize("algorithm, title", [
    ("DES-CBC", "Broken cipher: DES-CBC"),
    ("RC4", "Broken cipher: RC4"),
    ("BF-CBC", "64-bit block cipher: BF-CBC"),
    ("AES-256-ECB", "ECB mode: AES-256-ECB"),
])
def test_weak_ciphers(algorithm, title):
    found = findings.cipher_findings({"algorithm": algorithm})
    assert title in [f.title for f in found]


def test_sound_choices_have_no_findings():
    events = [
        {"kind": "cipher", "algorithm": "AES-256-GCM", "operation": "encrypt", "keyIvFingerprint": "a"},
        {"kind": "cipher", "algorithm": "ChaCha20-Poly1305", "operation": "encrypt", "keyIvFingerprint": "b"},
        {"kind": "digest", "algorithm": "SHA3-256"},
        {"kind": "kdf", "algorithm": "PBKDF2", "digest": "SHA256", "iterations": 600_000, "saltLength": 16},
        {"kind": "keygen", "algorithm": "RSA", "keyBits": 3072},
        {"kind": "keygen", "algorithm": "EC", "keyBits": 256},
        {"kind": "signature", "algorithm": "ED25519", "keyBits": 256, "digest": None, "operation": "sign"},
        {"kind": "signature", "algorithm": "RSA", "keyBits": 2048, "digest": "SHA1", "operation": "verify"},
    ]
    assert findings.findings(events) == []


def test_iv_reuse_severity_depends_on_mode():
    def reuse(algorithm):
        event = {"kind": "cipher", "algorithm": algorithm, "operation": "encrypt", "keyIvFingerprint": "x"}
        return findings.iv_reuse_findings([event, dict(event)])

    assert reuse("AES-128-CTR")[0].severity == "high"
    assert reuse("AES-128-CBC")[0].severity == "medium"
    # Decrypting twice with the same key and IV is normal.
    event = {"kind": "cipher", "algorithm": "AES-128-GCM", "operation": "decrypt", "keyIvFingerprint": "x"}
    assert findings.iv_reuse_findings([event, dict(event)]) == []
