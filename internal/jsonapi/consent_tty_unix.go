//go:build unix

package jsonapi

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func detachPinentryTTY(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// killPinentryProcess kills the entire process group created by Setsid so
// dialogs spawned by a pinentry wrapper script are not left orphaned.
func killPinentryProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}

	err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}

	return err
}
