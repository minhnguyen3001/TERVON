// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package client

import (
	"crypto/tls"
	"crypto/x509"
)

func Config(pool *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}
