// PoC 04: weak randomness, Frida agent.
//
// Replaces the output of OpenSSL's random number generator with a
// deterministic stream from a small seeded PRNG (xorshift32). Keys,
// tokens and nonces a program draws from RAND_bytes() then stop being
// random: they repeat on every run with the same seed, and anyone who
// knows the seed can compute them in advance.
//
// It stands in for the real failures this models: a broken or missing
// entropy source, a seed fixed at build time, or a backdoored generator.
//
// predict.py uses the exact same PRNG, so it can reproduce the stream
// without the process.

'use strict';

// xorshift32. The state is kept as an unsigned 32-bit number; `>>> 0`
// after each step keeps it there. predict.py mirrors this byte for byte.
let state = 1;

rpc.exports = {
    configure(options) {
        state = (options.seed >>> 0) || 1;  // a zero seed would stay zero
    },
};

function nextByte() {
    state = (state ^ (state << 13)) >>> 0;
    state = (state ^ (state >>> 17)) >>> 0;
    state = (state ^ (state << 5)) >>> 0;
    return state & 0xff;
}

function fill(buffer, length) {
    const bytes = new Uint8Array(length);
    for (let i = 0; i < length; i++)
        bytes[i] = nextByte();
    buffer.writeByteArray(bytes);
}

// The generator functions, and where the output buffer and its length are.
// int RAND_bytes(unsigned char *buf, int num)
// int RAND_priv_bytes(unsigned char *buf, int num)
// int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength)
// int RAND_priv_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num, unsigned int strength)
const generators = {
    RAND_bytes: { buf: 0, num: 1 },
    RAND_priv_bytes: { buf: 0, num: 1 },
    RAND_bytes_ex: { buf: 1, num: 2 },
    RAND_priv_bytes_ex: { buf: 1, num: 2 },
};

// These functions call each other: RAND_bytes() calls RAND_bytes_ex().
// Force only the outermost call on each thread, or one draw would consume
// the stream twice and overwrite its own output.
const depth = new Map();

let hooked = 0;
for (const [name, position] of Object.entries(generators)) {
    const address = Module.findGlobalExportByName(name);
    if (address === null)
        continue;
    Interceptor.attach(address, {
        onEnter(args) {
            const thread = Process.getCurrentThreadId();
            this.outermost = (depth.get(thread) || 0) === 0;
            depth.set(thread, (depth.get(thread) || 0) + 1);
            this.buffer = args[position.buf];
            this.length = args[position.num].toInt32();
        },
        onLeave(result) {
            const thread = Process.getCurrentThreadId();
            depth.set(thread, depth.get(thread) - 1);
            if (!this.outermost || result.toInt32() !== 1 || this.buffer.isNull() || this.length <= 0)
                return;
            fill(this.buffer, this.length);
            send({ forced: this.length });
        },
    });
    hooked++;
}

if (hooked > 0)
    send({ installed: hooked });
