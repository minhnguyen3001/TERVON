// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"net"
)

func Listen(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
