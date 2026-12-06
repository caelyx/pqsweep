//go:build unix && !linux

package discover

import "syscall"

// toolProcAttr puts a tool in its own process group, so cancelling can kill
// it and its children together. Only Linux has a parent-death signal
// (procattr_linux.go).
func toolProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
