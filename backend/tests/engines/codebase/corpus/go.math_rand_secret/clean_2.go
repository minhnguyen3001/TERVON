// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import "crypto/rand"

func Key() ([]byte, error) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	return key, err
}
