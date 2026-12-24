// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <openssl/evp.h>

int start(EVP_CIPHER_CTX *e, const unsigned char *k, const unsigned char *iv) {
    return EVP_EncryptInit_ex(e, EVP_chacha20_poly1305(), NULL, k, iv);
}
