# frida-openssl-lab

[![CI](https://github.com/jtravesi/frida-openssl-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/jtravesi/frida-openssl-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Dynamic instrumentation of OpenSSL with [Frida](https://frida.re/): scripts that hook libcrypto functions inside a running process and show the keys, IVs, digests and random bytes that pass through them.

It started as the practical part of my master's thesis on cryptography and dynamic instrumentation. Every script runs against small target programs included in the repository, and the tests check what each script prints against what the program actually did.

## What's here

| Path | What it contains |
|---|---|
| `examples/` | Three short scripts that introduce Frida's `Interceptor` |
| `tool.js` | Hooks 15 OpenSSL functions and prints their arguments and results |
| `targets/` | The C programs the scripts run against |
| `tools/run.py` | Runs a program with a script loaded, without Frida's interactive prompt |
| `tests/` | Runs every script against its target and checks the output |

### The examples

| Script | Shows how to | Target |
|---|---|---|
| [`01-hook-a-function.js`](examples/01-hook-a-function.js) | Hook a function of the program by its symbol and read its arguments and return value | `build/add` |
| [`02-read-a-return-value.js`](examples/02-read-a-return-value.js) | Hook an exported library function and read the string it returns | `build/crypto_calls` |
| [`03-read-buffers.js`](examples/03-read-buffers.js) | Read the buffers a function receives, before the call overwrites them | `build/crypto_calls` |

### tool.js

`tool.js` hooks key generation (`EC_KEY_generate_key`, `EVP_PKEY_keygen`, `EVP_PKEY_Q_keygen`), symmetric encryption (`EVP_CipherInit_ex`, `EVP_EncryptInit_ex`, `EVP_EncryptUpdate`, `EVP_DecryptUpdate`), hashing (`EVP_Digest`, `EVP_MD_get0_name`), key derivation (`PKCS5_PBKDF2_HMAC`, `EVP_PKEY_derive`, `EVP_PKEY_get_octet_string_param`) and random numbers (`RAND_bytes`, `RAND_bytes_ex`, `RAND_priv_bytes`). For each call it prints the arguments and, decoded where possible, the values behind them:

```
PKCS5_PBKDF2_HMAC() [libcrypto.so.3]
Password: password Len: 8
Salt: 73616c74 Len: 4
Iteration count: 1000
Generated key: 632c2812e46d4604102ba7618e9d6d7d2f8128f6266b4a03264d2a0460b7dcb3 Len: 32
```

Set `DEBUG_BACKTRACE` at the top of the script to also print where each call came from.

## Getting started

You need Linux, a C compiler, the OpenSSL 3 development headers and Python 3.

```bash
# Debian / Ubuntu
sudo apt install build-essential libssl-dev python3-venv

# Arch / CachyOS
sudo pacman -S --needed base-devel openssl python
```

Install Frida in a virtual environment and build the targets:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
make
```

Run a script against a target, either with Frida's interactive tool or with the runner:

```bash
.venv/bin/frida -l examples/01-hook-a-function.js -f build/add
.venv/bin/python tools/run.py tool.js build/crypto_calls
```

Frida starts the target itself (`-f`), which works as a normal user. Attaching to a process that is already running needs `kernel.yama.ptrace_scope` set to 0, or root.

To run the tests:

```bash
.venv/bin/python -m pytest
```

## What's next

Four proofs of concept are on the way, each with its own target, script, explanation and test:

1. **Crypto tracer:** an inventory of the cryptography a process uses, as readable logs or JSON.
2. **TLS key logging:** export the session keys of a TLS connection so Wireshark can decrypt it.
3. **Tampering with plaintext:** change data just before it is encrypted, to show what encryption doesn't protect against.
4. **Weak randomness:** make the random number generator predictable and watch the keys it produces become predictable too.

## Responsible use

These scripts read secrets out of a process's memory. Use them on programs you own or are authorised to test, like the targets in this repository.

## License

Released under the [MIT License](LICENSE).
