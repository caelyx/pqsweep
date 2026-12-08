//go:build unix

package extool

import "syscall"

// KillGroup kills a tool and its children: the process group ProcAttr
// put it in.
func KillGroup(pid int) error { return syscall.Kill(-pid, syscall.SIGKILL) }
