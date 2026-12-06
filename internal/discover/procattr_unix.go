//go:build unix

package discover

import "syscall"

// killGroup kills a tool and its children: the process group toolProcAttr
// put it in.
func killGroup(pid int) error { return syscall.Kill(-pid, syscall.SIGKILL) }
