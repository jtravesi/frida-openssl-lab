// PoC 01: crypto tracer, Frida agent.
//
// Hooks OpenSSL's EVP layer and reports every cryptographic operation the
// process starts: which algorithm, with what key size and parameters, and
// from which module. trace.py receives the events, prints them and builds
// the inventory and findings.
//
// Key material is not reported unless the host asks for it (--secrets).
// IV reuse is detected from a fingerprint of the key and IV instead.

'use strict';

const config = {
    secrets: false,   // include keys, IVs and salts in the events
    internal: false,  // include calls libcrypto makes to itself
};

rpc.exports = {
    configure(options) {
        Object.assign(config, options);
    },
};

// ---------------------------------------------------------------------------
// libcrypto functions used to describe what a call is doing

function libcryptoFunction(name, returnType, argTypes) {
    const address = Module.findGlobalExportByName(name);
    return address === null ? null : new NativeFunction(address, returnType, argTypes);
}

const libcrypto = {
    cipherOf: libcryptoFunction('EVP_CIPHER_CTX_get0_cipher', 'pointer', ['pointer']),
    cipherName: libcryptoFunction('EVP_CIPHER_get0_name', 'pointer', ['pointer']),
    cipherKeyLength: libcryptoFunction('EVP_CIPHER_CTX_get_key_length', 'int', ['pointer']),
    cipherIvLength: libcryptoFunction('EVP_CIPHER_CTX_get_iv_length', 'int', ['pointer']),
    isEncrypting: libcryptoFunction('EVP_CIPHER_CTX_is_encrypting', 'int', ['pointer']),
    mdOf: libcryptoFunction('EVP_MD_CTX_get0_md', 'pointer', ['pointer']),
    mdName: libcryptoFunction('EVP_MD_get0_name', 'pointer', ['pointer']),
    pkeyOf: libcryptoFunction('EVP_PKEY_CTX_get0_pkey', 'pointer', ['pointer']),
    pkeyTypeName: libcryptoFunction('EVP_PKEY_get0_type_name', 'pointer', ['pointer']),
    pkeyBits: libcryptoFunction('EVP_PKEY_get_bits', 'int', ['pointer']),
    kdfOf: libcryptoFunction('EVP_KDF_CTX_kdf', 'pointer', ['pointer']),
    kdfName: libcryptoFunction('EVP_KDF_get0_name', 'pointer', ['pointer']),
};

function cString(pointer) {
    return pointer.isNull() ? null : pointer.readUtf8String();
}

function mdName(md) {
    return md.isNull() ? null : cString(libcrypto.mdName(md));
}

function describeKey(pkey) {
    if (pkey.isNull())
        return { keyType: null, keyBits: null };
    return { keyType: cString(libcrypto.pkeyTypeName(pkey)), keyBits: libcrypto.pkeyBits(pkey) };
}

function hex(pointer, length) {
    if (pointer.isNull() || length <= 0)
        return null;
    return Array.from(new Uint8Array(pointer.readByteArray(length)))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

// A 64-bit FNV-style fingerprint of some buffers. It only needs to tell
// equal (key, IV) pairs apart within one run, without revealing them.
function fingerprint(...buffers) {
    let h1 = 0x811c9dc5, h2 = 0xcbf29ce4;
    for (const buffer of buffers) {
        for (const byte of new Uint8Array(buffer)) {
            h1 = Math.imul(h1 ^ byte, 0x01000193) >>> 0;
            h2 = Math.imul(h2 ^ byte, 0x5bd1e995) >>> 0;
        }
    }
    return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
}

// ---------------------------------------------------------------------------
// Hooking

// OpenSSL functions call each other: EVP_Digest() calls EVP_DigestInit_ex(),
// PBKDF2 runs HMAC, which runs a digest. Only the outermost hooked call on
// each thread is reported, so one operation gives one event.
const depth = new Map();

function hook(name, handlers) {
    const address = Module.findGlobalExportByName(name);
    if (address === null)
        return;  // not in this OpenSSL version

    Interceptor.attach(address, {
        onEnter(args) {
            const thread = Process.getCurrentThreadId();
            const level = depth.get(thread) || 0;
            depth.set(thread, level + 1);

            const module = Process.findModuleByAddress(this.returnAddress);
            this.caller = module === null ? 'unknown' : module.name;
            // libcrypto also calls its own API, for example to run the
            // random number generator, which is AES in counter mode. That is
            // OpenSSL's business, not the application's.
            const internal = this.caller.startsWith('libcrypto');
            this.report = level === 0 && (config.internal || !internal);

            if (this.report && handlers.onEnter)
                handlers.onEnter.call(this, args);
        },
        onLeave(result) {
            const thread = Process.getCurrentThreadId();
            depth.set(thread, depth.get(thread) - 1);

            if (this.report && handlers.onLeave)
                handlers.onLeave.call(this, result);
        },
    });
}

function emit(context, event) {
    send(Object.assign(event, { caller: context.caller }));
}

// ---------------------------------------------------------------------------
// Symmetric ciphers

// Where the key and IV are in each init function's arguments.
const cipherInits = {
    EVP_CipherInit: { key: 2, iv: 3 },
    EVP_CipherInit_ex: { key: 3, iv: 4 },
    EVP_CipherInit_ex2: { key: 2, iv: 3 },
    EVP_EncryptInit: { key: 2, iv: 3 },
    EVP_EncryptInit_ex: { key: 3, iv: 4 },
    EVP_EncryptInit_ex2: { key: 2, iv: 3 },
    EVP_DecryptInit: { key: 2, iv: 3 },
    EVP_DecryptInit_ex: { key: 3, iv: 4 },
    EVP_DecryptInit_ex2: { key: 2, iv: 3 },
};

for (const [name, position] of Object.entries(cipherInits)) {
    hook(name, {
        onEnter(args) {
            this.ctx = args[0];
            this.key = args[position.key];
            this.iv = args[position.iv];
        },
        onLeave(result) {
            // Contexts are often set up in steps: first the cipher, then the
            // key. Report the call that supplies the key.
            if (result.toInt32() !== 1 || this.key.isNull())
                return;
            const cipher = libcrypto.cipherOf(this.ctx);
            if (cipher.isNull())
                return;

            const keyLength = libcrypto.cipherKeyLength(this.ctx);
            const ivLength = libcrypto.cipherIvLength(this.ctx);
            const event = {
                kind: 'cipher',
                function: name,
                algorithm: cString(libcrypto.cipherName(cipher)),
                operation: libcrypto.isEncrypting(this.ctx) === 1 ? 'encrypt' : 'decrypt',
                keyBits: keyLength * 8,
                ivLength: this.iv.isNull() ? 0 : ivLength,
            };
            if (!this.iv.isNull() && ivLength > 0) {
                event.keyIvFingerprint = fingerprint(
                    this.key.readByteArray(keyLength), this.iv.readByteArray(ivLength));
            }
            if (config.secrets) {
                event.key = hex(this.key, keyLength);
                event.iv = this.iv.isNull() ? null : hex(this.iv, ivLength);
            }
            emit(this, event);
        },
    });
}

// ---------------------------------------------------------------------------
// Digests

for (const name of ['EVP_DigestInit', 'EVP_DigestInit_ex', 'EVP_DigestInit_ex2']) {
    hook(name, {
        onEnter(args) {
            this.ctx = args[0];
        },
        onLeave(result) {
            if (result.toInt32() !== 1)
                return;
            emit(this, { kind: 'digest', function: name, algorithm: mdName(libcrypto.mdOf(this.ctx)) });
        },
    });
}

// int EVP_Digest(const void *data, size_t count, unsigned char *md,
//                unsigned int *size, const EVP_MD *type, ENGINE *impl)
hook('EVP_Digest', {
    onEnter(args) {
        this.algorithm = mdName(args[4]);
    },
    onLeave(result) {
        if (result.toInt32() === 1)
            emit(this, { kind: 'digest', function: 'EVP_Digest', algorithm: this.algorithm });
    },
});

// int EVP_Q_digest(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
//                  const void *data, size_t datalen, unsigned char *md, size_t *mdlen)
hook('EVP_Q_digest', {
    onEnter(args) {
        this.algorithm = cString(args[1]);
    },
    onLeave(result) {
        if (result.toInt32() === 1)
            emit(this, { kind: 'digest', function: 'EVP_Q_digest', algorithm: this.algorithm });
    },
});

// The deprecated one-shot and low-level digest functions. Some, like MD5(),
// don't go through EVP at all, and the rest reach it from inside libcrypto,
// where it looks like an internal call, so they are hooked themselves.
const legacyDigests = {
    MD4: 'MD4', MD5: 'MD5', SHA1: 'SHA1', SHA224: 'SHA224', SHA256: 'SHA256',
    SHA384: 'SHA384', SHA512: 'SHA512', RIPEMD160: 'RIPEMD160',
};
for (const [prefix, algorithm] of Object.entries(legacyDigests)) {
    // MD5() returns its output buffer, MD5_Init() returns 1 on success.
    hook(prefix, {
        onLeave(result) {
            if (!result.isNull())
                emit(this, { kind: 'digest', function: prefix, algorithm });
        },
    });
    hook(prefix + '_Init', {
        onLeave(result) {
            if (result.toInt32() === 1)
                emit(this, { kind: 'digest', function: prefix + '_Init', algorithm });
        },
    });
}

// ---------------------------------------------------------------------------
// Key derivation

// int PKCS5_PBKDF2_HMAC(const char *pass, int passlen, const unsigned char *salt,
//                       int saltlen, int iter, const EVP_MD *digest,
//                       int keylen, unsigned char *out)
hook('PKCS5_PBKDF2_HMAC', {
    onEnter(args) {
        this.salt = args[2];
        this.saltLength = args[3].toInt32();
        this.event = {
            kind: 'kdf',
            function: 'PKCS5_PBKDF2_HMAC',
            algorithm: 'PBKDF2',
            digest: mdName(args[5]),
            iterations: args[4].toInt32(),
            saltLength: this.saltLength,
            keyLength: args[6].toInt32(),
        };
    },
    onLeave(result) {
        if (result.toInt32() !== 1)
            return;
        if (config.secrets)
            this.event.salt = hex(this.salt, this.saltLength);
        emit(this, this.event);
    },
});

// int PKCS5_PBKDF2_HMAC_SHA1(const char *pass, int passlen, const unsigned char *salt,
//                            int saltlen, int iter, int keylen, unsigned char *out)
hook('PKCS5_PBKDF2_HMAC_SHA1', {
    onEnter(args) {
        this.salt = args[2];
        this.saltLength = args[3].toInt32();
        this.event = {
            kind: 'kdf',
            function: 'PKCS5_PBKDF2_HMAC_SHA1',
            algorithm: 'PBKDF2',
            digest: 'SHA1',
            iterations: args[4].toInt32(),
            saltLength: this.saltLength,
            keyLength: args[5].toInt32(),
        };
    },
    onLeave(result) {
        if (result.toInt32() !== 1)
            return;
        if (config.secrets)
            this.event.salt = hex(this.salt, this.saltLength);
        emit(this, this.event);
    },
});

// int EVP_KDF_derive(EVP_KDF_CTX *ctx, unsigned char *key, size_t keylen,
//                    const OSSL_PARAM params[])
// The generic KDF API (HKDF, scrypt, Argon2...). Its parameters live in the
// context, so only the KDF's name and output length are reported.
hook('EVP_KDF_derive', {
    onEnter(args) {
        this.ctx = args[0];
        this.keyLength = args[2].toUInt32();
    },
    onLeave(result) {
        if (result.toInt32() !== 1)
            return;
        emit(this, {
            kind: 'kdf',
            function: 'EVP_KDF_derive',
            algorithm: cString(libcrypto.kdfName(libcrypto.kdfOf(this.ctx))),
            keyLength: this.keyLength,
        });
    },
});

// ---------------------------------------------------------------------------
// Key generation

// int EVP_PKEY_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey), same for _generate
for (const name of ['EVP_PKEY_keygen', 'EVP_PKEY_generate']) {
    hook(name, {
        onEnter(args) {
            this.ppkey = args[1];
        },
        onLeave(result) {
            if (result.toInt32() !== 1)
                return;
            const key = describeKey(this.ppkey.readPointer());
            emit(this, { kind: 'keygen', function: name, algorithm: key.keyType, keyBits: key.keyBits });
        },
    });
}

// EVP_PKEY *EVP_PKEY_Q_keygen(OSSL_LIB_CTX *libctx, const char *propq,
//                             const char *type, ...)
hook('EVP_PKEY_Q_keygen', {
    onLeave(result) {
        if (result.isNull())
            return;
        const key = describeKey(result);
        emit(this, { kind: 'keygen', function: 'EVP_PKEY_Q_keygen', algorithm: key.keyType, keyBits: key.keyBits });
    },
});

// ---------------------------------------------------------------------------
// Signatures

// int EVP_DigestSignInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *type,
//                        ENGINE *e, EVP_PKEY *pkey), same for Verify
for (const [name, operation] of [['EVP_DigestSignInit', 'sign'], ['EVP_DigestVerifyInit', 'verify']]) {
    hook(name, {
        onEnter(args) {
            this.digest = mdName(args[2]);
            this.key = describeKey(args[4]);
        },
        onLeave(result) {
            if (result.toInt32() !== 1)
                return;
            emit(this, Object.assign({ kind: 'signature', function: name, operation,
                                       algorithm: this.key.keyType, digest: this.digest }, this.key));
        },
    });
}

// int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname,
//                           OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey,
//                           const OSSL_PARAM params[]), same for Verify
for (const [name, operation] of [['EVP_DigestSignInit_ex', 'sign'], ['EVP_DigestVerifyInit_ex', 'verify']]) {
    hook(name, {
        onEnter(args) {
            this.digest = cString(args[2]);
            this.key = describeKey(args[5]);
        },
        onLeave(result) {
            if (result.toInt32() !== 1)
                return;
            emit(this, Object.assign({ kind: 'signature', function: name, operation,
                                       algorithm: this.key.keyType, digest: this.digest }, this.key));
        },
    });
}

// ---------------------------------------------------------------------------
// Key agreement

// int EVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen)
hook('EVP_PKEY_derive', {
    onEnter(args) {
        this.ctx = args[0];
        this.secret = args[1];
    },
    onLeave(result) {
        // A call without a buffer only asks for the secret's length.
        if (result.toInt32() !== 1 || this.secret.isNull())
            return;
        const key = describeKey(libcrypto.pkeyOf(this.ctx));
        emit(this, { kind: 'key-agreement', function: 'EVP_PKEY_derive',
                     algorithm: key.keyType, keyBits: key.keyBits });
    },
});

// ---------------------------------------------------------------------------
// Random numbers

// int RAND_bytes(unsigned char *buf, int num), same for RAND_priv_bytes
for (const name of ['RAND_bytes', 'RAND_priv_bytes']) {
    hook(name, {
        onEnter(args) {
            this.length = args[1].toInt32();
        },
        onLeave(result) {
            if (result.toInt32() === 1)
                emit(this, { kind: 'random', function: name, algorithm: 'DRBG', length: this.length });
        },
    });
}

// int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
//                   unsigned int strength), same for RAND_priv_bytes_ex
for (const name of ['RAND_bytes_ex', 'RAND_priv_bytes_ex']) {
    hook(name, {
        onEnter(args) {
            this.length = args[2].toUInt32();
        },
        onLeave(result) {
            if (result.toInt32() === 1)
                emit(this, { kind: 'random', function: name, algorithm: 'DRBG', length: this.length });
        },
    });
}
