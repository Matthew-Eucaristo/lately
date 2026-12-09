//go:build !unix

package darwin

import "os/exec"

func lowPriority(*exec.Cmd) {}
