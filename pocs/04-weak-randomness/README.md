# PoC 04: Weak randomness

Every key, every nonce, every token rests on one assumption: that the random number generator is unpredictable. Break that and the strongest algorithm falls. A key drawn from a predictable generator can be computed by anyone who knows how the generator was weakened, without touching the ciphertext.

This PoC makes a program's generator predictable from the outside. A Frida agent replaces the output of OpenSSL's `RAND_bytes()` with a deterministic stream from a small seeded PRNG. The program's keys then repeat on every run, and `predict.py`, which uses the same PRNG, computes them from the seed alone.

It stands in for real failures: an entropy source that isn't ready or isn't there, a seed hard-coded at build time, a virtual machine cloned after seeding, or a generator with a back door.

## Try it

From the root of the repository, after the [setup](../../README.md#getting-started):

```bash
# Normal: every run draws different values
./build/weak_keygen
./build/weak_keygen

# With the generator forced: the same values every run
.venv/bin/python pocs/04-weak-randomness/predict.py -- build/weak_keygen
.venv/bin/python pocs/04-weak-randomness/predict.py -- build/weak_keygen
```

[`targets/weak_keygen.c`](../../targets/weak_keygen.c) draws an AES-256 key and a session token, then generates an EC key. Under the agent they come out the same on every run:

```
AES-256 key:   2aa93fe5ea759a1f6f44bb285750558bc23b5daa44d281ce9153da3b70fde26c
Session token: 70a4f2d8a9b13d8d714329ad9e98c080
EC public key: 04ddd1abd6ae973fb6e66fa694d65ad400f111b4b26a8660d32b9e130c0913a8...
```

### Predicting the key

The symmetric key is the first thing the program draws, so it is the start of the stream. `predict.py` can print that stream straight from the seed, without running the program:

```bash
.venv/bin/python pocs/04-weak-randomness/predict.py --bytes 32
# 2aa93fe5ea759a1f6f44bb285750558bc23b5daa44d281ce9153da3b70fde26c
```

Those 32 bytes are the AES key above. An attacker who knows the seed, or can guess a weak one, derives the key before the program has finished starting.

### Options

| Option | Effect |
|---|---|
| `--seed N` | Seed for the forced stream (default 1337). Different seeds give different keys |
| `--bytes N` | Just print the first N bytes of the stream and exit |
| `-p PID` | Attach to a running process instead of starting one. Needs `ptrace_scope` 0 or root |

## How it works

OpenSSL hands out random bytes through `RAND_bytes(buf, num)` and `RAND_priv_bytes()`, with `_ex` variants that take a library context. The [agent](agent.js) hooks them and, in `onLeave` after OpenSSL has filled the buffer, overwrites it with bytes from its own PRNG. The program gets the agent's stream instead of real randomness.

### The PRNG

A seeded [xorshift32](https://en.wikipedia.org/wiki/Xorshift): a 32-bit state, three shift-and-xor steps per byte. It is not meant to be good; it is meant to be reproducible. [`predict.py`](predict.py) implements the same three steps over an unsigned 32-bit state, so its stream is identical to the agent's byte for byte. That shared PRNG is what lets the host predict the process's keys. A real weak generator is predictable to whoever knows its flaw; here that knowledge is the seed and the algorithm.

### One draw, once

`RAND_bytes()` is implemented by calling `RAND_bytes_ex()`, so one call from the program reaches two hooked functions. Filling the buffer in both would consume the stream twice and overwrite the first fill, and the key would not match the prediction. The agent keeps a call depth per thread and forces only the outermost call, so each draw the program makes consumes the stream exactly once. (Finding this was the point of testing the prediction against the real output: the two only line up once the double draw is gone.)

### Covering the key generation too

The EC key's randomness comes from the same generator, as a `RAND_priv_bytes_ex()` call from inside libcrypto. The agent forces that too, so the EC key is deterministic along with the symmetric key, not just the draws the program makes directly.

## What it teaches

- **Randomness is the foundation, and it fails silently.** A key from a broken generator looks exactly like a good one; nothing in the ciphertext reveals it. The 2008 Debian OpenSSL bug and the Netscape browser's predictable seed are the classic cases.
- **Seeds must come from the operating system's entropy**, and only once it is ready. Hard-coded seeds, time-based seeds and generators that run before the entropy pool is seeded are all predictable.
- **The endpoint's integrity matters again.** As in PoC 03, code that runs inside the process can undermine the cryptography without breaking any algorithm; here it steers the one input everything else trusts.

## Limitations

- **The agent models a weak generator; it doesn't find one.** It shows the consequence of a predictable RNG, by forcing one.
- **`RAND_bytes` and friends in libcrypto loaded as a shared library.** Code that reads `/dev/urandom` or `getrandom()` directly, or uses another library's generator, isn't affected by these hooks.
- **Prediction assumes the program draws the key first.** The agent makes everything deterministic regardless, but `predict.py` lines its stream up from the beginning; a program that draws other randomness first would shift the offsets.

## Files

| File | Role |
|---|---|
| [`agent.js`](agent.js) | Frida agent: forces the RNG output to a seeded stream |
| [`predict.py`](predict.py) | Command line: forces the RNG and reproduces the stream from the seed |
| [`../../targets/weak_keygen.c`](../../targets/weak_keygen.c) | A program that draws keys and a token from the generator |
| [`../../tests/test_poc04_weak_randomness.py`](../../tests/test_poc04_weak_randomness.py) | Tests, run by CI |
