// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net/http"
)

func Server(h http.Handler) *http.Server {
	return &http.Server{Addr: "localhost:443", Handler: h}
}
