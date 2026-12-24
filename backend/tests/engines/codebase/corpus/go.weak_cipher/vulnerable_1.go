// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"crypto/cipher"
	"crypto/des"
)

func Block(key []byte) (cipher.Block, error) {
	return des.NewTripleDESCipher(key)
}
