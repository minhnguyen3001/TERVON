// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net/http"
)

func Session(sid string) http.Cookie {
	return http.Cookie{Name: "sid", Value: sid, HttpOnly: false, Secure: true}
}
