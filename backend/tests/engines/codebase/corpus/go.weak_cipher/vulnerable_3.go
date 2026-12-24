// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"crypto/cipher"
	legacy "crypto/des"
)

func Block(key []byte) (cipher.Block, error) {
	return legacy.NewCipher(key)
}
