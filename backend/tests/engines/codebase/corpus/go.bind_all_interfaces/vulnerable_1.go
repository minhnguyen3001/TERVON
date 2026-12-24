// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net/http"
)

func Serve(h http.Handler) error {
	return http.ListenAndServe("0.0.0.0:8080", h)
}
