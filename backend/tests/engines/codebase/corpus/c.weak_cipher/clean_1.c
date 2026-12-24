// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
#include <openssl/evp.h>

int start(EVP_CIPHER_CTX *e, const unsigned char *k, const unsigned char *iv) {
    return EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, k, iv);
}
