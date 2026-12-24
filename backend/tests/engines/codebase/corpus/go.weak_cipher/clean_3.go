// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"golang.org/x/crypto/chacha20poly1305"
	"crypto/cipher"
)

func AEAD(key []byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key)
}
