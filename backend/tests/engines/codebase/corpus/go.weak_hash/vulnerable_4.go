// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import "crypto"

func Hash(data []byte) []byte {
	h := crypto.MD5.New()
	h.Write(data)
	return h.Sum(nil)
}
