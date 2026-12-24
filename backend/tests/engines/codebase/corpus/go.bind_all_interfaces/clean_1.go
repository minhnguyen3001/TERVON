// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net/http"
)

func Serve(h http.Handler) error {
	return http.ListenAndServe("127.0.0.1:8080", h)
}
