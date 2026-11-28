# PoC 03: Tampering with plaintext

Encryption is often treated as if it protects data from everyone. It doesn't. It protects data from whoever is **between** the two endpoints: someone reading or changing the ciphertext on the wire. It does nothing against code running **inside** an endpoint, where the data is still in the clear.

This PoC makes that concrete. A Frida agent reaches into a program and rewrites a message in the moment between the application handing it over and OpenSSL encrypting it. The change happens before encryption, so the ciphertext, and with an authenticated mode like AES-GCM the tag, are computed over the changed message. The receiver decrypts it, the tag verifies, and it acts on something the sender never wrote.

## Try it

From the root of the repository, after the [setup](../../README.md#getting-started):

```bash
.venv/bin/python pocs/03-tamper-plaintext/tamper.py --replace 0100=9999 -- build/messenger
```

[`targets/messenger.c`](../../targets/messenger.c) encrypts a message with AES-256-GCM, prints the ciphertext and tag, then decrypts it as the receiver and prints what it got:

```
[tamper] "0100" -> "9999" at offset 16
Sender wants to send:  to=alice amount=0100
Ciphertext on the wire: 4edd0edf3c93d5b3c58e6660b9cfe3f2fd6f614f
GCM tag:                d0b217af359d214732fdfc85ccd7eebc
Receiver accepted:     to=alice amount=9999
```

The sender meant to transfer 100. The receiver, after decrypting and checking the tag, accepted 9999. Nothing on the wire was touched, and the tag is valid, so neither the network nor the receiver can tell.

`--replace` can be given more than once:

```bash
.venv/bin/python pocs/03-tamper-plaintext/tamper.py --replace alice=event --replace 0100=9999 -- build/messenger
# Receiver accepted:     to=event amount=9999
```

### Options

| Option | Effect |
|---|---|
| `--replace OLD=NEW` | Replace `OLD` with `NEW`, which must be the same length. Repeatable |
| `-p PID` | Attach to a running process instead of starting one. Needs `ptrace_scope` 0 or root |

## Why the tag still verifies

A GCM tag is a MAC computed over the ciphertext, which is itself derived from the plaintext. It lets the receiver detect any change to the ciphertext made **after** encryption, the kind a network attacker can make. Here the plaintext is changed **before** encryption, so OpenSSL produces the correct ciphertext and the correct tag for the new message. Authentication is working exactly as designed; it was never meant to catch a change made inside the sender.

That is the point: AES-GCM gives you confidentiality and integrity against an attacker on the channel. It says nothing about whether the plaintext the application handed over is the plaintext the user intended. If the endpoint is compromised, no amount of encryption on the channel helps.

## How it works

`EVP_EncryptUpdate(ctx, out, outl, in, inl)` is where the plaintext (`in`, `inl` bytes) is turned into ciphertext. The [agent](agent.js) hooks it and, in `onEnter`, before OpenSSL runs:

1. Reads the `inl` bytes at `in`.
2. For each rule, finds `OLD` and overwrites it with `NEW` in place.
3. Writes the bytes back.

Each replacement keeps the length identical, so `inl`, `outl` and the caller's own bookkeeping are untouched; only the contents change. The input buffer can be in read-only memory (a string literal), so the agent makes its pages writable with `Memory.protect` first.

Keeping the length the same is what makes this reliable without understanding the message format. Changing the length would mean rewriting `inl` and hoping the application doesn't rely on the value it passed, which it usually does.

## What it teaches

- **"End-to-end encrypted" means between the ends, not inside them.** A compromised client, a malicious library, or a debugger with these privileges can change messages before they are encrypted or after they are decrypted.
- **Authenticated encryption authenticates the channel, not the intent.** A valid tag means the ciphertext wasn't altered in transit, not that the plaintext is trustworthy.
- **The defence is at the endpoint**: code integrity, a trusted execution path, and signing data at the layer that creates it, with a key the instrumentation can't reach, so a later change is detectable.

## Limitations

- **Same-length replacements only.** Changing a message's length means adjusting what the caller passes and expects, which is format-specific.
- **`EVP_EncryptUpdate` on libssl/libcrypto loaded as a shared library.** Streaming through `EVP_CipherUpdate`, other libraries, or a static build are not covered.
- **It rewrites bytes, not structure.** You tamper with what you can recognise in the plaintext; it doesn't parse formats.

## Files

| File | Role |
|---|---|
| [`agent.js`](agent.js) | Frida agent: rewrites the plaintext before `EVP_EncryptUpdate` encrypts it |
| [`tamper.py`](tamper.py) | Command line: starts or attaches to the process, applies the rules |
| [`../../targets/messenger.c`](../../targets/messenger.c) | A program that encrypts a message and acts on it after decrypting |
| [`../../tests/test_poc03_tamper_plaintext.py`](../../tests/test_poc03_tamper_plaintext.py) | Tests, run by CI |
