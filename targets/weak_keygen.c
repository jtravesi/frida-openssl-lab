// Target for PoC 04: a program that generates secrets the usual way, from
// OpenSSL's random number generator. The symmetric key is drawn first, as
// its own first use of randomness, so it is easy to show it is predictable.
//
// Normally every run prints different values. Under the agent, which forces
// the random generator, they become predictable and repeat.
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>

static void print_hex(const char *label, const unsigned char *buf, size_t len)
{
    printf("%s", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x", buf[i]);
    printf("\n");
}

int main(void)
{
    // A 256-bit symmetric key, straight from the random generator.
    unsigned char key[32];
    RAND_bytes(key, sizeof key);
    print_hex("AES-256 key:   ", key, sizeof key);

    // A session token.
    unsigned char token[16];
    RAND_bytes(token, sizeof token);
    print_hex("Session token: ", token, sizeof token);

    // An EC P-256 private key, whose randomness also comes from the same
    // generator. Its public key is printed as a fingerprint of the pair.
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    unsigned char pub[128];
    size_t publen = 0;
    EVP_PKEY_get_octet_string_param(pkey, "pub", pub, sizeof pub, &publen);
    print_hex("EC public key: ", pub, publen);
    EVP_PKEY_free(pkey);
    return 0;
}
