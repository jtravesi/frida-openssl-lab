"""Inventory and findings for the crypto tracer.

Turns the agent's events into an inventory (which algorithms the process
used, and how often) and a list of findings: algorithms and parameters
that current guidance no longer considers safe. Each rule cites the
guidance it follows.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

HIGH = "high"
MEDIUM = "medium"
SEVERITIES = (HIGH, MEDIUM)

# OWASP Password Storage Cheat Sheet: minimum PBKDF2 iterations per HMAC hash.
PBKDF2_MIN_ITERATIONS = {"SHA1": 1_300_000, "SHA256": 600_000, "SHA512": 210_000}
# NIST SP 800-132: salts of at least 128 bits.
MIN_SALT_BYTES = 16
# NIST SP 800-131A Rev. 2: minimum key sizes for new keys.
MIN_KEY_BITS = {"RSA": 2048, "DSA": 2048, "DH": 2048, "EC": 224}

# Modes where repeating a (key, IV) pair breaks confidentiality outright.
STREAM_MODES = ("GCM", "CCM", "CTR", "OCB", "CHACHA20", "OFB", "CFB")


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    detail: str
    reference: str


def normalise(name: str | None) -> str:
    """OpenSSL names some algorithms in several ways: SHA256, SHA2-256,
    id-aes256-GCM. Use one spelling for each."""
    if not name:
        return "unknown"
    match = re.fullmatch(r"id-aes(\d+)-(\w+)", name, re.IGNORECASE)
    if match:
        return f"AES-{match.group(1)}-{match.group(2).upper()}"
    upper = name.upper()
    return {"SHA2-256": "SHA256", "SHA2-384": "SHA384", "SHA2-512": "SHA512",
            "SHA-1": "SHA1", "SHA-256": "SHA256"}.get(upper, upper)


def describe(event: dict) -> str:
    """One line describing what the operation used, for the inventory."""
    kind = event["kind"]
    algorithm = normalise(event.get("algorithm"))
    if kind == "cipher":
        return f"{algorithm}, {event['operation']}"
    if kind == "kdf" and algorithm == "PBKDF2":
        return (f"PBKDF2-HMAC-{normalise(event['digest'])}, {event['iterations']} iterations, "
                f"{event['saltLength']}-byte salt")
    if kind in ("keygen", "key-agreement"):
        return f"{algorithm}, {event['keyBits']} bits"
    if kind == "signature":
        digest = normalise(event["digest"]) if event.get("digest") else "no separate digest"
        return f"{algorithm}-{event['keyBits']}, {digest}, {event['operation']}"
    if kind == "random":
        return "OpenSSL DRBG"
    return algorithm


def inventory(events: list[dict]) -> Counter:
    """How many times each (kind, description) was seen."""
    return Counter((event["kind"], describe(event)) for event in events)


def cipher_findings(event: dict) -> list[Finding]:
    name = normalise(event["algorithm"])
    found = []
    if name.startswith("DES-EDE") or name.startswith("DES3"):
        found.append(Finding(HIGH, f"3DES in use: {name}",
                             "3DES has a 64-bit block, so long-lived keys leak data through block "
                             "collisions (Sweet32), and NIST no longer allows it for encryption.",
                             "NIST SP 800-131A Rev. 2, section 2"))
    elif name.startswith(("DES-", "RC2", "RC4")) or name in ("DES", "RC4"):
        found.append(Finding(HIGH, f"Broken cipher: {name}",
                             "Single DES, RC2 and RC4 can be broken in practice.",
                             "NIST SP 800-131A Rev. 2, section 2"))
    elif name.startswith(("BF-", "CAST5", "IDEA", "SEED")):
        found.append(Finding(MEDIUM, f"64-bit block cipher: {name}",
                             "Ciphers with a 64-bit block leak data when large amounts are "
                             "encrypted with one key (Sweet32).",
                             "sweet32.info; NIST SP 800-131A Rev. 2"))
    if name.endswith("-ECB"):
        found.append(Finding(HIGH, f"ECB mode: {name}",
                             "ECB encrypts equal plaintext blocks to equal ciphertext blocks, "
                             "so patterns in the data show through. Use an authenticated mode "
                             "such as GCM.",
                             "NIST SP 800-38A, section 6.1"))
    return found


def digest_findings(event: dict) -> list[Finding]:
    name = normalise(event["algorithm"])
    if name in ("MD5", "MD4", "MD2"):
        return [Finding(HIGH, f"Broken hash: {name}",
                        f"{name} collisions can be computed in seconds. It must not protect "
                        "passwords, signatures or integrity.",
                        "RFC 6151; NIST SP 800-131A Rev. 2, section 9")]
    if name == "SHA1":
        return [Finding(MEDIUM, "Weak hash: SHA1",
                        "SHA-1 collisions have been demonstrated. Use SHA-256 or better.",
                        "NIST SP 800-131A Rev. 2, section 9; shattered.io")]
    return []


def kdf_findings(event: dict) -> list[Finding]:
    if normalise(event["algorithm"]) != "PBKDF2":
        return []
    found = []
    digest = normalise(event["digest"])
    minimum = PBKDF2_MIN_ITERATIONS.get(digest)
    if minimum and event["iterations"] < minimum:
        found.append(Finding(HIGH, f"Too few PBKDF2 iterations: {event['iterations']} with {digest}",
                             f"OWASP recommends at least {minimum:,} iterations of "
                             f"PBKDF2-HMAC-{digest} for password storage. Fewer make offline "
                             "guessing cheaper.",
                             "OWASP Password Storage Cheat Sheet"))
    if event["saltLength"] < MIN_SALT_BYTES:
        found.append(Finding(MEDIUM, f"Short salt: {event['saltLength']} bytes",
                             f"NIST asks for salts of at least {MIN_SALT_BYTES * 8} bits.",
                             "NIST SP 800-132, section 5.1"))
    return found


def key_size_findings(event: dict) -> list[Finding]:
    algorithm = normalise(event.get("algorithm") or event.get("keyType"))
    family = "EC" if algorithm in ("EC", "SM2") else algorithm
    minimum = MIN_KEY_BITS.get(family)
    bits = event.get("keyBits")
    if minimum and bits and bits < minimum:
        return [Finding(HIGH, f"Key too small: {algorithm}-{bits}",
                        f"NIST requires at least {minimum} bits for {family} keys.",
                        "NIST SP 800-131A Rev. 2, section 3")]
    return []


def signature_findings(event: dict) -> list[Finding]:
    found = key_size_findings(event)
    digest = normalise(event["digest"]) if event.get("digest") else None
    if digest in ("MD5", "SHA1") and event["operation"] == "sign":
        found.append(Finding(HIGH, f"Signature with {digest}",
                             f"Signatures over {digest} can be forged through collisions. NIST "
                             "disallows SHA-1 for new signatures.",
                             "NIST SP 800-131A Rev. 2, section 9"))
    return found


def iv_reuse_findings(events: list[dict]) -> list[Finding]:
    """The same key and IV used for more than one encryption."""
    uses = Counter((normalise(e["algorithm"]), e["keyIvFingerprint"])
                   for e in events
                   if e["kind"] == "cipher" and e["operation"] == "encrypt" and "keyIvFingerprint" in e)
    found = []
    for (algorithm, _), count in uses.items():
        if count < 2:
            continue
        if algorithm.endswith(STREAM_MODES) or "CHACHA20" in algorithm:
            found.append(Finding(HIGH, f"IV reused with the same key: {algorithm}, {count} times",
                                 "In GCM and other counter-based modes, two messages under the same "
                                 "key and IV reveal the XOR of their plaintexts, and in GCM the "
                                 "authentication key too.",
                                 "NIST SP 800-38D, section 8"))
        else:
            found.append(Finding(MEDIUM, f"IV reused with the same key: {algorithm}, {count} times",
                                 "With a repeated IV, equal message prefixes encrypt to equal "
                                 "ciphertext prefixes. IVs must be unpredictable and unique.",
                                 "NIST SP 800-38A, appendix C"))
    return found


RULES = {
    "cipher": cipher_findings,
    "digest": digest_findings,
    "kdf": kdf_findings,
    "keygen": key_size_findings,
    "key-agreement": key_size_findings,
    "signature": signature_findings,
}


def findings(events: list[dict]) -> list[tuple[Finding, int]]:
    """Each distinct finding with the number of operations it applies to,
    most severe first."""
    counts: Counter = Counter()
    for event in events:
        rule = RULES.get(event["kind"])
        if rule:
            counts.update(rule(event))
    for finding in iv_reuse_findings(events):
        counts[finding] += 1
    return sorted(counts.items(), key=lambda item: (SEVERITIES.index(item[0].severity), item[0].title))
