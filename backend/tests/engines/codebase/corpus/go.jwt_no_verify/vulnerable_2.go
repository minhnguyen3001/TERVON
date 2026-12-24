// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"github.com/golang-jwt/jwt/v5"
)

func Key(t *jwt.Token) (interface{}, error) {
	return jwt.UnsafeAllowNoneSignatureType, nil
}
