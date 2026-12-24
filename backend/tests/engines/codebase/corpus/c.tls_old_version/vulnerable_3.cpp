// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <openssl/ssl.h>

SSL_CTX *make_ctx() {
    return SSL_CTX_new(SSLv3_method());
}
