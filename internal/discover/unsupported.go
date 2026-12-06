//go:build !unix

package discover

import "syscall"

// pqsweep is built and tested for macOS and Linux only (README, Install):
// the external tools are run in a process group, which other systems don't
// have. The undefined name below stops a build for any other system with
// one message that says so, instead of a list of missing syscalls.
const _ = pqsweep_supports_macOS_and_Linux_only__on_Windows_use_WSL

func toolProcAttr() *syscall.SysProcAttr { return nil }

func killGroup(int) error { return nil }
