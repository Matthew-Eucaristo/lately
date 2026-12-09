//go:build unix

package darwin

import (
	"os/exec"
	"syscall"
)

func lowPriority(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Setpriority(syscall.PRIO_PROCESS, cmd.Process.Pid, childNice)
	}
}
