// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package tools

import "os/exec"

func Disk() ([]byte, error) {
	return exec.Command("sh", "-c", "df -h | sort").Output()
}
