// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import (
	"crypto/hmac"
	"crypto/sha1"
)

func LegacySign(key, data []byte) []byte {
	m := hmac.New(sha1.New, key)
	m.Write(data)
	return m.Sum(nil)
}
