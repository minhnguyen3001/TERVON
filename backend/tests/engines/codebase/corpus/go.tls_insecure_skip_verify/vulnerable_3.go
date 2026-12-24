// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package client

import (
	"crypto/tls"
	"net/http"
)

func Client() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &http.Client{Transport: tr}
}
