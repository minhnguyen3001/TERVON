// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import (
	"crypto/aes"
	mrand "math/rand"
)

func Key() []byte {
	key := make([]byte, aes.BlockSize)
	for i := range key {
		key[i] = byte(mrand.Intn(256))
	}
	return key
}
