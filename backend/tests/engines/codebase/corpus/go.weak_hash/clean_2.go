// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
)

func Sign(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
