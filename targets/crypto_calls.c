// Target for tool.js and the examples: calls each OpenSSL function they
// hook once, with fixed inputs, and prints what it did so the hooks'
// output can be checked against it.
//
// EC_KEY_generate_key() is deprecated since OpenSSL 3.0 but still
// exported, and tool.js hooks it.
#define OPENSSL_SUPPRESS_DEPRECATED

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

static void print_hex(const char *label, const unsigned char *buf, size_t len)
{
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x", buf[i]);
    printf("\n");
}

static void random_bytes(void)
{
    unsigned char buf[16];
    RAND_bytes(buf, sizeof buf);
    print_hex("RAND_bytes", buf, sizeof buf);
    RAND_bytes_ex(NULL, buf, sizeof buf, 0);
    print_hex("RAND_bytes_ex", buf, sizeof buf);
    RAND_priv_bytes(buf, sizeof buf);
    print_hex("RAND_priv_bytes", buf, sizeof buf);
}

static void digest(void)
{
    const char *data = "hello world";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    EVP_Digest(data, strlen(data), md, &md_len, EVP_sha256(), NULL);
    printf("EVP_MD_get0_name: %s\n", EVP_MD_get0_name(EVP_sha256()));
    print_hex("EVP_Digest(\"hello world\")", md, md_len);
}

static void pbkdf2(void)
{
    const char *pass = "password";
    const unsigned char salt[] = "salt";
    unsigned char key[32];
    PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, 4, 1000, EVP_sha256(), sizeof key, key);
    print_hex("PKCS5_PBKDF2_HMAC", key, sizeof key);
}

static void symmetric(void)
{
    // AES-128-CBC with a fixed key and IV, encrypt then decrypt.
    // 17 bytes for the string terminator; AES-128 uses the first 16.
    const unsigned char key[17] = "0123456789abcdef";
    const unsigned char iv[17] = "fedcba9876543210";
    const char *plaintext = "attack at dawn";
    unsigned char ciphertext[64], decrypted[64];
    int len = 0, total = 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, ciphertext, &len, (const unsigned char *)plaintext, (int)strlen(plaintext));
    total = len;
    EVP_EncryptFinal_ex(ctx, ciphertext + total, &len);
    total += len;
    print_hex("AES-128-CBC ciphertext", ciphertext, (size_t)total);

    EVP_CipherInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv, 0);
    int dec_len = 0;
    EVP_DecryptUpdate(ctx, decrypted, &len, ciphertext, total);
    dec_len = len;
    EVP_DecryptFinal_ex(ctx, decrypted + dec_len, &len);
    dec_len += len;
    printf("AES-128-CBC decrypted: %.*s\n", dec_len, decrypted);
    EVP_CIPHER_CTX_free(ctx);
}

static void key_agreement(void)
{
    // Two X25519 key pairs and the secret they share.
    EVP_PKEY *alice = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY *bob = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(alice, NULL);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, bob);
    unsigned char secret[32];
    size_t secret_len = sizeof secret;
    EVP_PKEY_derive(ctx, secret, &secret_len);
    print_hex("X25519 shared secret", secret, secret_len);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(alice);
    EVP_PKEY_free(bob);
}

static void key_generation(void)
{
    // A P-256 key with EVP_PKEY_keygen() and its public key.
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_group_name(ctx, "P-256");
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_keygen(ctx, &pkey);

    unsigned char pub[128];
    size_t pub_len = 0;
    EVP_PKEY_get_octet_string_param(pkey, "pub", pub, sizeof pub, &pub_len);
    print_hex("P-256 public key", pub, pub_len);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);

    // The same with the deprecated EC_KEY API.
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    printf("EC_KEY_generate_key: %d\n", EC_KEY_generate_key(ec));
    EC_KEY_free(ec);
}

int main(void)
{
    random_bytes();
    digest();
    pbkdf2();
    symmetric();
    key_agreement();
    key_generation();
    return 0;
}
