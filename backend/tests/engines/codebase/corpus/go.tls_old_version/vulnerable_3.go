// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"crypto/tls"
)

func Config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionSSL30,
	}
}
