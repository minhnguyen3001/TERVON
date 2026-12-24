// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net/http"
	"github.com/rs/cors"
)

func Wrap(h http.Handler) http.Handler {
	c := cors.New(cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true})
	return c.Handler(h)
}
