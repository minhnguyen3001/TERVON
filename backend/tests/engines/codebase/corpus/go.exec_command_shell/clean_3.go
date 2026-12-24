// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package tools

import "os/exec"

func Log(ref string) ([]byte, error) {
	return exec.Command("git", "log", "--oneline", ref).Output()
}
