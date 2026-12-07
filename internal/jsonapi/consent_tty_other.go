//go:build !unix

package jsonapi

import "os/exec"

func detachPinentryTTY(_ *exec.Cmd) {}

func killPinentryProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}

	return cmd.Process.Kill()
}
