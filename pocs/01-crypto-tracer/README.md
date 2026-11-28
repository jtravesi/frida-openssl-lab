# PoC 01: Crypto tracer

What cryptography does a program actually use? The source may be unavailable, old or spread across libraries, and configuration can change it at run time. This tracer answers the question by watching the program run: it hooks OpenSSL inside the process, records every cryptographic operation, and ends with an **inventory** of algorithms and parameters and a list of **findings** checked against NIST and OWASP guidance.

That makes it a starting point for a crypto audit, or for planning a migration away from algorithms that are being retired.

## Try it

From the root of the repository, after the [setup](../../README.md#getting-started):

```bash
.venv/bin/python pocs/01-crypto-tracer/trace.py -- build/legacy_app
```

[`targets/legacy_app.c`](../../targets/legacy_app.c) is a small program that mixes sound cryptography with common mistakes. The tracer prints each operation as it happens:

```
kdf            PBKDF2-HMAC-SHA1, 1000 iterations, 8-byte salt       [legacy_app]
digest         MD5                                                  [legacy_app]
cipher         AES-128-ECB, encrypt                                 [legacy_app]
cipher         DES-EDE3-CBC, encrypt                                [legacy_app]
digest         SHA256                                               [legacy_app]
cipher         AES-256-GCM, encrypt                                 [legacy_app]
cipher         AES-256-GCM, encrypt                                 [legacy_app]
cipher         AES-256-GCM, encrypt                                 [legacy_app]
keygen         RSA, 1024 bits                                       [legacy_app]
signature      RSA-1024, SHA1, sign                                 [legacy_app]
...
```

and, when the program exits, the inventory and the findings:

```
Findings (7 high, 1 medium)
  HIGH    3DES in use: DES-EDE3-CBC
  HIGH    Broken hash: MD5
  HIGH    ECB mode: AES-128-ECB
  HIGH    IV reused with the same key: AES-256-GCM, 2 times
  HIGH    Key too small: RSA-1024 (x2)
  HIGH    Signature with SHA1
  HIGH    Too few PBKDF2 iterations: 1000 with SHA1
  MEDIUM  Short salt: 8 bytes
```

Each finding also explains the problem and cites its source. The AES-256-GCM encryption with a random IV, the SHA-256 checksum and the X25519 key agreement are listed in the inventory without findings.

### Options

| Option | Effect |
|---|---|
| `-p PID` | Attach to a running process instead of starting one; Ctrl+C stops tracing and prints the report. Needs `ptrace_scope` 0 or root. |
| `--json` | One JSON object per event, then one with the inventory and findings, for other tools. |
| `--fail-on high` | Exit with status 1 if there is a finding this severe (or `medium` and above), to use the tracer as a check in a pipeline. |
| `--secrets` | Add keys, IVs and salts to the events. Off by default, see below. |
| `--include-internal` | Also report calls libcrypto makes to itself. |

## How it works

### Hooking the EVP layer

OpenSSL 3 routes cryptography through its EVP API: `EVP_EncryptInit_ex()`, `EVP_DigestInit_ex()`, `EVP_PKEY_keygen()` and so on. The [agent](agent.js) hooks the functions that **start** an operation: setting up a cipher with its key, a digest, a key derivation, a key generation, a signature or a key agreement, plus the random number generator.

Older code still calls the deprecated digest functions, `MD5()`, `SHA256()`, `MD5_Init()` and the like. Some don't go through EVP at all (`MD5()` doesn't in OpenSSL 4.1), and the rest reach it from inside libcrypto, where the call looks internal (see below). The agent hooks them directly too; `legacy_app` hashes its password with `MD5()`, and that is how the tracer sees it.

### Asking OpenSSL instead of guessing

An `EVP_CIPHER_CTX` is opaque, and its layout changes between versions. Instead of reading it, the agent calls libcrypto's own accessors from inside the hook: `EVP_CIPHER_CTX_get0_cipher()` and `EVP_CIPHER_get0_name()` for the algorithm, `EVP_CIPHER_CTX_get_key_length()` for the key size, `EVP_PKEY_get_bits()` for asymmetric keys. Frida's `NativeFunction` makes that a normal function call. The same script works on OpenSSL 3.5 in CI and 4.1 on Arch.

### One event per operation

OpenSSL calls its own API: `EVP_Digest()` calls `EVP_DigestInit_ex()`, PBKDF2 runs HMAC, which runs a digest, and `RAND_bytes()` runs OpenSSL's random generator, which is AES in counter mode. Reporting every hooked call would count one password hash as dozens of operations and fill the trace with AES the application never asked for. The agent keeps a call depth per thread and reports only the outermost hooked call.

### Who is calling

The hook looks up the module its return address belongs to, and the trace shows it. Calls that come from libcrypto itself, outside any hooked call, are left out: they are OpenSSL's own housekeeping, not choices the application made. In `legacy_app` there is one: while signing with RSA, libcrypto draws 128 private random bytes to blind the operation against timing attacks. `--include-internal` shows such calls.

### Without the keys

An inventory doesn't need key material, and a trace that contains it becomes a secret itself. By default, events carry no keys, IVs or salts. To still catch **IV reuse**, the agent sends a fingerprint of each (key, IV) pair: equal fingerprints mean the same key and IV were used twice, without revealing either. `--secrets` includes the values for debugging your own programs.

### The rules

[`findings.py`](findings.py) checks each event:

| Rule | Severity | Source |
|---|---|---|
| Single DES, RC2, RC4 | High | NIST SP 800-131A Rev. 2 |
| 3DES | High | NIST SP 800-131A Rev. 2, Sweet32 |
| Blowfish, CAST5, IDEA, SEED (64-bit blocks) | Medium | Sweet32 |
| ECB mode | High | NIST SP 800-38A |
| Same key and IV for two encryptions | High in GCM, CTR and other stream modes, medium otherwise | NIST SP 800-38D, SP 800-38A |
| MD5, MD4 | High | RFC 6151, NIST SP 800-131A |
| SHA-1 digests | Medium | NIST SP 800-131A |
| Signatures with SHA-1 or MD5 | High | NIST SP 800-131A |
| RSA, DSA or DH below 2048 bits, EC below 224 | High | NIST SP 800-131A |
| PBKDF2 below OWASP's iteration counts (600,000 for SHA-256, 1,300,000 for SHA-1, 210,000 for SHA-512) | High | OWASP Password Storage Cheat Sheet |
| Salts shorter than 16 bytes | Medium | NIST SP 800-132 |

## Limitations

- **Only what runs is seen.** This is dynamic analysis: code paths the program doesn't take during the trace don't appear.
- **Only OpenSSL's libcrypto, loaded as a shared library.** Programs that link OpenSSL statically or use other libraries (BoringSSL, libsodium, Go's or Java's own cryptography) are invisible to these hooks.
- **Low-level cipher and key APIs that bypass EVP**, such as the deprecated `AES_encrypt()` or `RSA_generate_key_ex()`, are not hooked (the deprecated digest functions are).
- **Generic KDFs** (`EVP_KDF_derive()`: HKDF, scrypt, Argon2) are reported by name only; their parameters live inside the context.
- **The rules need context.** SHA-1 inside HMAC is still acceptable, and MD5 as a non-security checksum is harmless. The findings say what to look at, not what is exploitable.

## Files

| File | Role |
|---|---|
| [`agent.js`](agent.js) | Frida agent: hooks OpenSSL and sends one event per operation |
| [`trace.py`](trace.py) | Command line: starts or attaches to the process, prints events and the report |
| [`findings.py`](findings.py) | Inventory and rules |
| [`../../targets/legacy_app.c`](../../targets/legacy_app.c) | The program traced above |
| [`../../tests/test_poc01_crypto_tracer.py`](../../tests/test_poc01_crypto_tracer.py) | Tests, run by CI |
