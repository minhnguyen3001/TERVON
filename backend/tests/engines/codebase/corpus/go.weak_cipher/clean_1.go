// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"crypto/aes"
	"crypto/cipher"
)

func Block(key []byte) (cipher.Block, error) {
	return aes.NewCipher(key)
}
