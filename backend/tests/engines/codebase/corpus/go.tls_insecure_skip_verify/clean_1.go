// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package client

import "crypto/tls"

func Config() *tls.Config {
	return &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}
}
