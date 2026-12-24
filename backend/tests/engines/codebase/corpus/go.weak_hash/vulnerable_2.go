// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import "crypto/sha1"

func Sign(data []byte) []byte {
	h := sha1.New()
	h.Write(data)
	return h.Sum(nil)
}
