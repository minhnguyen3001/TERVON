// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package tools

import "os/exec"

func List(dir string) ([]byte, error) {
	return exec.Command("sh", "-c", "ls "+dir).Output()
}
