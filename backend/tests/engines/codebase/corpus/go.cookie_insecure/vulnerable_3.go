// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net/http"
)

func Login(w http.ResponseWriter, sid string) {
	c := &http.Cookie{
		Name:   "sid",
		Value:  sid,
		Secure: false,
	}
	http.SetCookie(w, c)
}
