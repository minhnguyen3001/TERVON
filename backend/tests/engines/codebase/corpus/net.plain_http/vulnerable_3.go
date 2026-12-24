// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package client

import "net/http"

func Ping() (*http.Response, error) {
	return http.Get("http://metrics.acme-corp.io/ping")
}
