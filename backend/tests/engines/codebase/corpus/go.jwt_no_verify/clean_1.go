// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"github.com/golang-jwt/jwt/v5"
)

func Make(c jwt.MapClaims, key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(key)
}
