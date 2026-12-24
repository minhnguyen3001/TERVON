// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"github.com/golang-jwt/jwt/v5"
)

func Make(c jwt.MapClaims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodNone, c)
	return t.SignedString(jwt.UnsafeAllowNoneSignatureType)
}
