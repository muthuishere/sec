//go:build !windows

package execx

import (
	"errors"
	"syscall"
)

// ProcessAlive reports whether pid is a running process (signal 0 probes it).
func ProcessAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
