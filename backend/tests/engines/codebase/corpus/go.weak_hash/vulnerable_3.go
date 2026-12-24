// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import (
	"crypto/md5"
	"encoding/hex"
)

func Token(secret string) string {
	h := md5.New()
	h.Write([]byte(secret))
	return hex.EncodeToString(h.Sum(nil))
}
