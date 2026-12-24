// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <openssl/ssl.h>

void verify_peer(SSL_CTX *ctx) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
}
