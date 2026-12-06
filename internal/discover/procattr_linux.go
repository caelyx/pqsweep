package discover

import "syscall"

// toolProcAttr puts a tool in its own process group, so cancelling can kill
// it and its children together, and asks the kernel to kill it if pqsweep
// dies without the chance to (SIGKILL, a crash): otherwise it would carry
// on scanning with nothing reading its results.
func toolProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
