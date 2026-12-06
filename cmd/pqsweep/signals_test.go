package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for pqsweep itself, so tests can
// send real signals to a real main().
func TestMain(m *testing.M) {
	if os.Getenv("PQSWEEP_TEST_RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// startWithSlowNaabu starts pqsweep (this test binary) prescanning a
// loopback address with a fake naabu that starts a child and then hangs.
// It returns once naabu is running, with naabu's and its child's PIDs.
func startWithSlowNaabu(t *testing.T) (cmd *exec.Cmd, stderr *bytes.Buffer, pids [2]int, tmp string) {
	t.Helper()
	dir := t.TempDir()
	tmp = filepath.Join(dir, "tmp")
	os.Mkdir(tmp, 0o700)
	pidFile := filepath.Join(dir, "pids")
	script := "#!/bin/sh\nsleep 60 &\necho \"$$ $!\" > '" + pidFile + ".new'\nmv '" + pidFile + ".new' '" + pidFile + "'\nwait\n"
	if err := os.WriteFile(filepath.Join(dir, "naabu"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(os.Args[0], "--prescan", "naabu", "127.0.0.1:"+strings.Split(closedLoopbackPort(t), ":")[1])
	cmd.Env = append(os.Environ(), "PQSWEEP_TEST_RUN_MAIN=1", "TMPDIR="+tmp, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stderr = &bytes.Buffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		for _, pid := range pids {
			if pid > 0 {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if b, err := os.ReadFile(pidFile); err == nil {
			f := strings.Fields(string(b))
			pids[0], _ = strconv.Atoi(f[0])
			pids[1], _ = strconv.Atoi(f[1])
			return cmd, stderr, pids, tmp
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fake naabu never started; stderr: %s", stderr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// gone waits for a process to disappear (a zombie counts as gone).
func gone(pid int) bool {
	for range 150 {
		if syscall.Kill(pid, 0) != nil {
			return true
		}
		if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
			if i := bytes.LastIndexByte(b, ')'); i >= 0 && bytes.HasPrefix(b[i+1:], []byte(" Z")) {
				return true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// SIGHUP and SIGQUIT stop a run as SIGTERM does: the tool's whole process
// group is killed and its temporary host list removed.
func TestHangupAndQuitStopTheToolsLikeTerm(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		cmd, stderr, pids, tmp := startWithSlowNaabu(t)
		cmd.Process.Signal(sig)
		err := cmd.Wait()
		if cmd.ProcessState.ExitCode() != exitAborted {
			t.Errorf("%v: %v (exit %d), want exit %d; stderr: %s", sig, err, cmd.ProcessState.ExitCode(), exitAborted, stderr)
		}
		if !gone(pids[0]) || !gone(pids[1]) {
			t.Errorf("%v: naabu (%d) or its child (%d) is still running", sig, pids[0], pids[1])
		}
		if left, _ := filepath.Glob(filepath.Join(tmp, "pqsweep-naabu-*")); len(left) != 0 {
			t.Errorf("%v: temporary host list left behind: %v", sig, left)
		}
	}
}

// If pqsweep is killed outright it can clean nothing up, so on Linux the
// kernel is asked to kill the tool with it.
func TestKilledPqsweepTakesTheToolWithIt(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("parent-death signal is Linux only")
	}
	cmd, _, pids, _ := startWithSlowNaabu(t)
	cmd.Process.Kill()
	cmd.Wait()
	if !gone(pids[0]) {
		t.Errorf("naabu (%d) outlived a killed pqsweep", pids[0])
	}
}
