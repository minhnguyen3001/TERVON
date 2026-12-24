// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import "crypto/sha256"

func Hash(data []byte) [32]byte {
	return sha256.Sum256(data)
}
