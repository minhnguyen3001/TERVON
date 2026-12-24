// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net/http"
	"github.com/rs/cors"
)

func Wrap(h http.Handler) http.Handler {
	return cors.New(cors.Options{AllowedOrigins: []string{"https://app.example"}}).Handler(h)
}
