// Target for PoC 01: a small "legacy" application that mixes sound
// cryptography with the kind of choices a crypto inventory should flag.
//
// Nothing here is meant to be copied. Each function prints what it does,
// so the tracer's output can be checked against it.
#define OPENSSL_SUPPRESS_DEPRECATED

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/md5.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

// Encrypts msg with cipher and prints the result. Returns 0 on failure.
static int encrypt(const char *what, const EVP_CIPHER *cipher, const unsigned char *key,
                   const unsigned char *iv, const char *msg)
{
    unsigned char out[256];
    int len = 0, total = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = ctx != NULL
        && EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv)
        && EVP_EncryptUpdate(ctx, out, &len, (const unsigned char *)msg, (int)strlen(msg));
    total = len;
    ok = ok && EVP_EncryptFinal_ex(ctx, out + total, &len);
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    printf("%-34s %s, %d bytes of ciphertext\n", what, EVP_CIPHER_get0_name(cipher), total);
    return ok;
}

static void hash_and_print(const char *what, const EVP_MD *md, const char *data)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_Digest(data, strlen(data), out, &len, md, NULL);
    printf("%-34s %s\n", what, EVP_MD_get0_name(md));
}

// Password storage: PBKDF2 with far too few iterations and a short salt,
// plus an MD5 of the password kept "for compatibility", computed with the
// old one-shot MD5() call rather than through EVP.
static void store_password(const char *password)
{
    unsigned char salt[8], key[32];
    RAND_bytes(salt, sizeof salt);
    PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, sizeof salt, 1000,
                      EVP_sha1(), sizeof key, key);
    printf("%-34s PBKDF2-HMAC-SHA1, 1000 iterations, 8-byte salt\n", "Password hash:");
    unsigned char md5[MD5_DIGEST_LENGTH];
    MD5((const unsigned char *)password, strlen(password), md5);
    printf("%-34s MD5, with MD5()\n", "Legacy password hash:");
}

// Data at rest: records in ECB mode, an archive in 3DES, and a file
// checksum with SHA-256.
static void store_records(void)
{
    unsigned char key[32];
    RAND_bytes(key, sizeof key);
    encrypt("Customer record:", EVP_aes_128_ecb(), key, NULL, "name=Alice;card=4111111111111111");
    unsigned char des_key[24], des_iv[8];
    RAND_bytes(des_key, sizeof des_key);
    RAND_bytes(des_iv, sizeof des_iv);
    encrypt("Archive:", EVP_des_ede3_cbc(), des_key, des_iv, "old backup");
    hash_and_print("File checksum:", EVP_sha256(), "contents of a file");
}

// Messages: AES-256-GCM, once with a fresh random IV and twice with the
// same key and a fixed IV, which breaks GCM.
static void send_messages(void)
{
    unsigned char key[32], iv[12];
    RAND_bytes(key, sizeof key);
    RAND_bytes_ex(NULL, iv, sizeof iv, 256);
    encrypt("Message, random IV:", EVP_aes_256_gcm(), key, iv, "hello");

    const unsigned char fixed_iv[12] = {0};
    encrypt("Message, fixed IV:", EVP_aes_256_gcm(), key, fixed_iv, "first message");
    encrypt("Message, same fixed IV:", EVP_aes_256_gcm(), key, fixed_iv, "second message");
}

// Keys and signatures: an RSA-1024 key that signs with SHA-1, and an
// X25519 key agreement.
static void keys_and_signatures(void)
{
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)1024);
    printf("%-34s RSA, %d bits\n", "Signing key:", EVP_PKEY_get_bits(rsa));

    const char *msg = "invoice #42";
    unsigned char sig[512];
    size_t sig_len = sizeof sig;
    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(md_ctx, NULL, EVP_sha1(), NULL, rsa);
    EVP_DigestSign(md_ctx, sig, &sig_len, (const unsigned char *)msg, strlen(msg));
    EVP_MD_CTX_free(md_ctx);
    printf("%-34s RSA with SHA1, %zu-byte signature\n", "Invoice signature:", sig_len);
    EVP_PKEY_free(rsa);

    EVP_PKEY *alice = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY *bob = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(alice, NULL);
    unsigned char secret[32];
    size_t secret_len = sizeof secret;
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, bob);
    EVP_PKEY_derive(ctx, secret, &secret_len);
    printf("%-34s X25519, %zu-byte shared secret\n", "Key agreement:", secret_len);

    // Turn the shared secret into a session key with HKDF-SHA256.
    EVP_KDF *hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(hkdf);
    unsigned char session_key[32];
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret, secret_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, "session", 7),
        OSSL_PARAM_construct_end(),
    };
    EVP_KDF_derive(kctx, session_key, sizeof session_key, params);
    printf("%-34s HKDF-SHA256, %zu-byte key\n", "Session key:", sizeof session_key);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(hkdf);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(alice);
    EVP_PKEY_free(bob);
}

int main(void)
{
    store_password("hunter2");
    store_records();
    send_messages();
    keys_and_signatures();
    return 0;
}
