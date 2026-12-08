//go:build unix && !linux

package extool

import "syscall"

// ProcAttr puts a tool in its own process group, so cancelling can kill
// it and its children together. Only Linux has a parent-death signal
// (procattr_linux.go).
func ProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
