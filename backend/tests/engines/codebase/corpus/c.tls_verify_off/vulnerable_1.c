// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <openssl/ssl.h>

int trust_all(SSL_CTX *ctx, SSL *s) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return SSL_connect(s);
}
