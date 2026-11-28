# PoC 02: TLS key logging

TLS protects a connection's contents, but anyone who has the session keys can read them. Browsers and curl can write those keys to a file named by the `SSLKEYLOGFILE` environment variable, so Wireshark can decrypt a capture. Most programs never offer that.

This PoC turns it on from the outside. A Frida agent reaches into a running program that uses OpenSSL, enables OpenSSL's own key log callback for every connection, and writes the secrets in the same format Wireshark reads. The program's own TLS traffic can then be decrypted, even though it never enabled `SSLKEYLOGFILE` and nothing about it changed.

It is the standard way to inspect the TLS traffic of a program you own during debugging or an authorised test, without a man-in-the-middle proxy or a patched binary.

## Try it

From the root of the repository, after the [setup](../../README.md#getting-started):

```bash
.venv/bin/python pocs/02-tls-keylog/keylog.py -- build/tls_pair
```

[`targets/tls_pair.c`](../../targets/tls_pair.c) is a TLS client and server in one process. The client sends a request with a bearer token and prints the response; the key log appears alongside:

```
[+] key logging enabled in libssl.so.3
SERVER_HANDSHAKE_TRAFFIC_SECRET 3b0a... 9f12...
CLIENT_HANDSHAKE_TRAFFIC_SECRET 3b0a... 4c88...
SERVER_TRAFFIC_SECRET_0 3b0a... a7d3...
CLIENT_TRAFFIC_SECRET_0 3b0a... 1e60...
EXPORTER_SECRET 3b0a... c5f4...
Connected to 127.0.0.1:4433 with TLSv1.3, TLS_AES_256_GCM_SHA384
Response body: balance=1337; pin=4242; ok=1
```

Those five secrets are everything Wireshark needs to decrypt the connection. `--tls1.2` makes the program use TLS 1.2 instead, where the key log is a single `CLIENT_RANDOM` line.

### Options

| Option | Effect |
|---|---|
| `-o FILE` | Append the key log to a file as well as printing it |
| `-q` | Don't print the key log (use with `-o`) |
| `-p PID` | Attach to a running process instead of starting one; Ctrl+C stops. Needs `ptrace_scope` 0 or root |

## Decrypting a capture in Wireshark

The keys on their own don't reveal anything; they decrypt a capture of the traffic. With the key log in `keys.log`:

1. **Capture the traffic.** In another terminal, before running the program:

   ```bash
   sudo dumpcap -i lo -f 'tcp port 4433' -w tls.pcap
   ```

   (`tcpdump -i lo -w tls.pcap 'tcp port 4433'` works too. Capturing packets needs root or the `CAP_NET_RAW` capability.)

2. **Run the program under the key logger**, writing the keys to a file:

   ```bash
   .venv/bin/python pocs/02-tls-keylog/keylog.py -q -o keys.log -- build/tls_pair
   ```

   Stop the capture once it finishes.

3. **Point Wireshark at the key log.** Open `tls.pcap`, then **Edit → Preferences → Protocols → TLS**, and set **(Pre)-Master-Secret log filename** to `keys.log`.

4. **Read the plaintext.** Right-click a packet of the connection and choose **Follow → TLS Stream**. The request and response appear in the clear, including the `Authorization: Bearer s3cr3t-t0k3n` header and the `balance=1337; pin=4242` body.

Without the key log, the same stream is an unreadable block of TLS records.

## How it works

### OpenSSL's key log callback

Since OpenSSL 1.1.1, an `SSL_CTX` can have a callback that OpenSSL calls with each secret it derives during a handshake, already formatted as an [NSS key log](https://firefox-source-docs.mozilla.org/security/nss/legacy/key_log_format/index.html) line:

```c
void SSL_CTX_set_keylog_callback(SSL_CTX *ctx, void (*cb)(const SSL *ssl, const char *line));
```

`SSLKEYLOGFILE` support in curl and browsers is a callback that writes the line to a file. The [agent](agent.js) installs a callback of its own that sends the line back to the host instead. Because it uses OpenSSL's own mechanism, the secrets are exactly what OpenSSL would log, for every TLS version: five `*_TRAFFIC_SECRET` and `*_HANDSHAKE_TRAFFIC_SECRET` lines in TLS 1.3, a `CLIENT_RANDOM` line in TLS 1.2.

### Catching every context

A program may create its `SSL_CTX` before the agent loads, so setting the callback once isn't enough. The agent hooks `SSL_new(ctx)`, which every connection calls, and sets the callback on that connection's context if it isn't already ours. Attaching to a process that is already serving traffic works too: the next connection installs it.

### Leaving the program's own logging alone

If the program sets its own key log callback, the agent keeps a reference to it and still replaces it with its own, then calls the program's callback from inside ours. So a program that already writes `SSLKEYLOGFILE` keeps working, and the test relies on this: `tls_pair` logs its own keys for comparison while the agent captures them.

## Limitations

- **OpenSSL's libssl, loaded as a shared library.** Programs that link it statically, or use GnuTLS, NSS, BoringSSL, or a language's own TLS (Go, Java, Rust's rustls) don't call these functions.
- **Only connections made while the agent is attached.** A secret is logged when its handshake runs; connections already open when you attach are not captured.
- **The capture is a separate, privileged step.** Reading the keys needs only the ability to instrument the process; capturing the packets needs root or `CAP_NET_RAW`. The two don't have to run as the same user.
- **The automated test checks the secrets, not Wireshark.** It compares the agent's key log against the one OpenSSL writes itself, which is the same data Wireshark consumes. The decryption walkthrough above is manual, since packet capture needs privileges CI doesn't have.

## Files

| File | Role |
|---|---|
| [`agent.js`](agent.js) | Frida agent: enables the key log callback and sends each line |
| [`keylog.py`](keylog.py) | Command line: starts or attaches to the process, writes the key log |
| [`../../targets/tls_pair.c`](../../targets/tls_pair.c) | A self-contained TLS client and server to trace |
| [`../../tests/test_poc02_tls_keylog.py`](../../tests/test_poc02_tls_keylog.py) | Tests, run by CI |
