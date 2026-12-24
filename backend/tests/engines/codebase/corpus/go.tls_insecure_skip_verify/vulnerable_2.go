// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package client

import "crypto/tls"

func Insecure(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true
}
