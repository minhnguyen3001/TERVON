// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"crypto/rc4"
)

func Stream(key []byte) (*rc4.Cipher, error) {
	return rc4.NewCipher(key)
}
