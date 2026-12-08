package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The release archives redistribute the dependencies and the Go standard
// library in binary form, and their licences require the copyright notice
// and licence text to travel with the binary. THIRD_PARTY_NOTICES.md is that
// copy: it must name every module linked into pqsweep on every release
// target and carry each one's licence file word for word, so a dependency
// added, or a licence changed by an upgrade, fails here until the notices
// are brought up to date.
func TestThirdPartyNoticesCarryEveryLinkedLicence(t *testing.T) {
	raw, err := os.ReadFile("../../THIRD_PARTY_NOTICES.md")
	if err != nil {
		t.Fatal(err)
	}
	notices := string(raw)

	goTool := func(env []string, args ...string) string {
		t.Helper()
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go %s: %v", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(out))
	}

	// module path -> directory holding its licence
	dirs := map[string]string{"Go standard library": goTool(nil, "env", "GOROOT")}
	for _, target := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"} {
		goos, goarch, _ := strings.Cut(target, "/")
		out := goTool([]string{"GOOS=" + goos, "GOARCH=" + goarch, "CGO_ENABLED=0"},
			"list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}{{end}}{{end}}", ".")
		for _, line := range strings.Split(out, "\n") {
			if path, dir, ok := strings.Cut(line, "\t"); ok {
				dirs[path] = dir
			}
		}
	}
	if len(dirs) < 2 {
		t.Fatal("found no linked modules; the check isn't checking anything")
	}

	for name, dir := range dirs {
		if !strings.Contains(notices, "`"+name+"`") && !strings.Contains(notices, "## "+name) {
			t.Errorf("THIRD_PARTY_NOTICES.md doesn't name %s", name)
		}
		files, _ := filepath.Glob(filepath.Join(dir, "LICEN[CS]E*"))
		if len(files) == 0 {
			t.Errorf("%s: no licence file found in %s", name, dir)
		}
		for _, f := range files {
			text, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(notices, strings.TrimSpace(string(text))) {
				t.Errorf("THIRD_PARTY_NOTICES.md doesn't carry %s's %s word for word", name, filepath.Base(f))
			}
		}
	}
}

// Every external program pqsweep runs is named where the notices and the
// security policy list them: they aren't distributed with pqsweep, and
// their vulnerabilities are reported to their own projects.
func TestExternalProgramsAreListed(t *testing.T) {
	for _, file := range []string{"THIRD_PARTY_NOTICES.md", "SECURITY.md"} {
		raw, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{"subfinder", "dnsx", "naabu", "openssl"} {
			if !strings.Contains(string(raw), tool) {
				t.Errorf("%s doesn't name %s", file, tool)
			}
		}
	}
}
