//go:build !windows

package trusttunnel

import (
	"os"
	"syscall"
)

func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func sigterm() os.Signal {
	return syscall.SIGTERM
}
