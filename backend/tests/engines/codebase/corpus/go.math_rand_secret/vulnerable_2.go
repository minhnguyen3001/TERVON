// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import (
	"crypto/sha256"
	"math/rand/v2"
)

func SessionID() [32]byte {
	return sha256.Sum256([]byte{byte(rand.IntN(256)), byte(rand.IntN(256))})
}
