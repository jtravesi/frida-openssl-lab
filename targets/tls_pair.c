// Target for PoC 02: a TLS client and server in one process, talking over
// loopback. The server makes itself a certificate in memory; the client
// trusts exactly that certificate, sends a request with a secret in it and
// prints the response.
//
//     tls_pair [--tls1.2] [--port N]
//
// If TLS_PAIR_KEYLOG names a file, the program also writes its own key
// log there through SSL_CTX_set_keylog_callback(), the same hook that
// SSLKEYLOGFILE support uses. The tests compare it with what Frida gets.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static FILE *own_keylog;

static void write_own_keylog(const SSL *ssl, const char *line)
{
    (void)ssl;
    fprintf(own_keylog, "%s\n", line);
    fflush(own_keylog);
}

static void fail(const char *what)
{
    fprintf(stderr, "%s failed\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

// A self-signed certificate for "localhost" with a fresh P-256 key.
static X509 *make_certificate(EVP_PKEY *key)
{
    X509 *cert = X509_new();
    X509_set_version(cert, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_set_pubkey(cert, key);
    X509_NAME *name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"localhost", -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_NAME_free(name);
    // Clients match the host name against the subject alternative name.
    X509V3_CTX v3;
    X509V3_set_ctx(&v3, cert, cert, NULL, NULL, 0);
    X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, &v3, NID_subject_alt_name, "DNS:localhost");
    X509_add_ext(cert, san, -1);
    X509_EXTENSION_free(san);
    if (!X509_sign(cert, key, EVP_sha256()))
        fail("X509_sign");
    return cert;
}

static SSL_CTX *make_context(const SSL_METHOD *method, int version)
{
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (ctx == NULL)
        fail("SSL_CTX_new");
    SSL_CTX_set_min_proto_version(ctx, version);
    SSL_CTX_set_max_proto_version(ctx, version);
    if (own_keylog)
        SSL_CTX_set_keylog_callback(ctx, write_own_keylog);
    return ctx;
}

struct server {
    int listener;
    SSL_CTX *ctx;
};

static void *serve_one(void *arg)
{
    struct server *server = arg;
    int fd = accept(server->listener, NULL, NULL);
    if (fd < 0)
        fail("accept");
    SSL *ssl = SSL_new(server->ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1)
        fail("SSL_accept");

    char request[512];
    int n = SSL_read(ssl, request, sizeof request - 1);
    request[n > 0 ? n : 0] = '\0';
    const char *response =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 30\r\n\r\n"
        "balance=1337; pin=4242; ok=1\r\n";
    SSL_write(ssl, response, (int)strlen(response));
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    return NULL;
}

int main(int argc, char **argv)
{
    int version = TLS1_3_VERSION;
    int port = 4433;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--tls1.2") == 0)
            version = TLS1_2_VERSION;
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc)
            port = atoi(argv[++i]);
    }

    const char *keylog_path = getenv("TLS_PAIR_KEYLOG");
    if (keylog_path && !(own_keylog = fopen(keylog_path, "w")))
        fail("fopen");

    // Server: certificate, context and a listening socket on loopback.
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = make_certificate(key);
    struct server server = { .ctx = make_context(TLS_server_method(), version) };
    if (!SSL_CTX_use_certificate(server.ctx, cert) || !SSL_CTX_use_PrivateKey(server.ctx, key))
        fail("loading the certificate");

    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server.listener = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(server.listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(server.listener, (struct sockaddr *)&addr, sizeof addr) || listen(server.listener, 1))
        fail("bind");
    pthread_t thread;
    pthread_create(&thread, NULL, serve_one, &server);

    // Client: trusts only the server's certificate and checks the name.
    SSL_CTX *client_ctx = make_context(TLS_client_method(), version);
    X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), cert);
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr))
        fail("connect");
    SSL *ssl = SSL_new(client_ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, "localhost");
    X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), "localhost", 0);
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "certificate check: %s\n", X509_verify_cert_error_string(SSL_get_verify_result(ssl)));
        fail("SSL_connect");
    }
    printf("Connected to 127.0.0.1:%d with %s, %s\n", port, SSL_get_version(ssl), SSL_get_cipher_name(ssl));

    const char *request = "GET /account HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cr3t-t0k3n\r\n\r\n";
    SSL_write(ssl, request, (int)strlen(request));
    char response[512];
    int n, total = 0;
    while ((n = SSL_read(ssl, response + total, (int)(sizeof response - 1 - (size_t)total))) > 0)
        total += n;
    response[total] = '\0';
    printf("Response body: %s", strstr(response, "\r\n\r\n") ? strstr(response, "\r\n\r\n") + 4 : response);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    pthread_join(thread, NULL);
    close(server.listener);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server.ctx);
    X509_free(cert);
    EVP_PKEY_free(key);
    if (own_keylog)
        fclose(own_keylog);
    return 0;
}
