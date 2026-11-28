# frida-openssl-lab

[![CI](https://github.com/jtravesi/frida-openssl-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/jtravesi/frida-openssl-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Dynamic instrumentation of OpenSSL with [Frida](https://frida.re/): scripts that hook libcrypto functions inside a running process and show the keys, IVs, digests and random bytes that pass through them.

It started as the practical part of my master's thesis on cryptography and dynamic instrumentation. It is organised as a set of **proofs of concept**, each one explained in its own README. Every script runs against small target programs included in the repository, and the tests check what each script reports against what the program actually did.

## Proofs of concept

| PoC | What it shows |
|---|---|
| [01: Crypto tracer](pocs/01-crypto-tracer/) | An inventory of the cryptography a running process uses, checked against NIST and OWASP guidance: weak algorithms, short keys, too few PBKDF2 iterations, reused IVs |
| [02: TLS key logging](pocs/02-tls-keylog/) | Enable OpenSSL's key log from outside a process, so Wireshark can decrypt its TLS traffic, even though it never set `SSLKEYLOGFILE` |
| [03: Tampering with plaintext](pocs/03-tamper-plaintext/) | Rewrite a message just before it is encrypted, so the authentication tag still verifies: encryption protects the channel, not a compromised endpoint |

## What's here

| Path | What it contains |
|---|---|
| `pocs/` | The proofs of concept, each with its README |
| `examples/` | Three short scripts that introduce Frida's `Interceptor`, a good place to start |
| `targets/` | The C programs the scripts run against |
| `tools/run.py` | Runs a program with a script loaded, without Frida's interactive prompt |
| `tests/` | Runs every script against its target and checks the output |

### The examples

| Script | Shows how to | Target |
|---|---|---|
| [`01-hook-a-function.js`](examples/01-hook-a-function.js) | Hook a function of the program by its symbol and read its arguments and return value | `build/add` |
| [`02-read-a-return-value.js`](examples/02-read-a-return-value.js) | Hook an exported library function and read the string it returns | `build/crypto_calls` |
| [`03-read-buffers.js`](examples/03-read-buffers.js) | Read the buffers a function receives, before the call overwrites them | `build/crypto_calls` |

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

Run an example against a target, either with Frida's interactive tool or with the runner:

```bash
.venv/bin/frida -l examples/01-hook-a-function.js -f build/add
.venv/bin/python tools/run.py examples/03-read-buffers.js build/crypto_calls
```

Each PoC's README explains how to run it. Frida starts the target itself (`-f`), which works as a normal user. Attaching to a process that is already running needs `kernel.yama.ptrace_scope` set to 0, or root.

To run the tests:

```bash
.venv/bin/python -m pytest
```

## What's next

One more proof of concept is on the way:

4. **Weak randomness:** make the random number generator predictable and watch the keys it produces become predictable too.

## Responsible use

These scripts read secrets out of a process's memory. Use them on programs you own or are authorised to test, like the targets in this repository.

## License

Released under the [MIT License](LICENSE).
