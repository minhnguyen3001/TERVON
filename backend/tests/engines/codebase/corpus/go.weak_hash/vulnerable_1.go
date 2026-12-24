// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package auth

import "crypto/md5"

func Hash(password []byte) [16]byte {
	return md5.Sum(password)
}
