// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package tools

import (
	"fmt"
	x "os/exec"
)

func Ping(host string) error {
	return x.Command("bash", "-c", fmt.Sprintf("ping -c 1 %s", host)).Run()
}
