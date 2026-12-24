// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"math/rand"
)

func Nonce(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{byte(rand.Intn(256))})
	return m.Sum(nil)
}
