// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package tools

import (
	"context"
	"os/exec"
)

func Run(ctx context.Context, cmd string) error {
	return exec.CommandContext(ctx, "/bin/bash", "-c", cmd).Run()
}
