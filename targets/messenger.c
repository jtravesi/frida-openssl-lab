// Target for PoC 03: a message is built, encrypted with AES-256-GCM, "sent"
// (the ciphertext and tag are printed), then decrypted by the receiver and
// acted on. Sender and receiver are the same process here, so the whole
// round trip is visible.
//
// The point of the PoC is that the agent changes the message *before* it is
// encrypted. The GCM tag is then computed over the changed message, so it
// verifies, and the receiver accepts text the sender never wrote. Encryption
// kept the message secret and unforgeable to the network, but not to code
// running inside the sender.
//
//     messenger "to=alice amount=0100"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

static void print_hex(const char *label, const unsigned char *buf, int len)
{
    printf("%s", label);
    for (int i = 0; i < len; i++)
        printf("%02x", buf[i]);
    printf("\n");
}

int main(int argc, char **argv)
{
    // Build the message in a writable buffer, as an application would.
    char message[256];
    snprintf(message, sizeof message, "%s", argc > 1 ? argv[1] : "to=alice amount=0100");
    printf("Sender wants to send:  %s\n", message);

    unsigned char key[32], iv[12], tag[16], ciphertext[256];
    RAND_bytes(key, sizeof key);
    RAND_bytes(iv, sizeof iv);

    // Encrypt.
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, clen = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, ciphertext, &len, (const unsigned char *)message, (int)strlen(message));
    clen = len;
    EVP_EncryptFinal_ex(ctx, ciphertext + clen, &len);
    clen += len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof tag, tag);
    EVP_CIPHER_CTX_free(ctx);
    print_hex("Ciphertext on the wire: ", ciphertext, clen);
    print_hex("GCM tag:                ", tag, sizeof tag);

    // The receiver decrypts and checks the tag.
    unsigned char received[256];
    ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    int rlen = 0;
    EVP_DecryptUpdate(ctx, received, &len, ciphertext, clen);
    rlen = len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, sizeof tag, tag);
    int ok = EVP_DecryptFinal_ex(ctx, received + rlen, &len) > 0;
    rlen += len;
    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        printf("Receiver: tag check FAILED, message rejected\n");
        return 1;
    }
    received[rlen] = '\0';
    printf("Receiver accepted:     %s\n", received);
    return 0;
}
