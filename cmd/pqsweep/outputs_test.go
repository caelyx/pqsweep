package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caelyx/pqsweep/internal/testutil/fakedns"
)

// A symbolic link whose target doesn't exist yet still names that target:
// two outputs reaching one missing file that way would share it once it is
// created.
func TestOutputsSharingAFileThroughADanglingLinkAreAUsageError(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("sub", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("sub/deeper", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/deeper", "deep-link"); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"dangling.out":  "newreal.out",                       // relative, same directory
		"dangling2.out": "newreal.out",                       // a second link to the same missing file
		"absolute.out":  filepath.Join(dir, "newreal.out"),   // absolute
		"chain.out":     "dangling.out",                      // a link to a dangling link
		"sub/up.out":    "../newreal.out",                    // relative to the link's own directory
		"via-dots.out":  "deep-link/../newreal.out",          // ".." after a linked folder: sub/newreal.out
		"loop-a.out":    "loop-b.out",                        // a loop never resolves
		"loop-b.out":    "loop-a.out",                        //
		"elsewhere.out": filepath.Join("sub", "newreal.out"), // a different missing file
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		jsonl, csv string
		same       bool
	}{
		"a dangling link and its target":             {"dangling.out", "newreal.out", true},
		"the target and a dangling link":             {"newreal.out", "dangling.out", true},
		"two dangling links to one target":           {"dangling.out", "dangling2.out", true},
		"an absolute dangling link":                  {"absolute.out", "newreal.out", true},
		"a chain of dangling links":                  {"chain.out", "dangling2.out", true},
		"a link reached through a linked folder":     {"deep-link/../up.out", "newreal.out", true},
		"a dangling link in another folder":          {"sub/up.out", "./newreal.out", true},
		"the same link twice":                        {"dangling.out", "./dangling.out", true},
		"the same link loop":                         {"loop-a.out", "loop-a.out", true},
		"dangling links to different files":          {"dangling.out", "elsewhere.out", false},
		"a dangling link and another new file":       {"dangling.out", "other.out", false},
		"the same name in two folders":               {"newreal.out", "sub/newreal.out", false},
		"dots after a linked folder":                 {"via-dots.out", "sub/newreal.out", true},
		"dots after a linked folder, read literally": {"via-dots.out", "newreal.out", false},
	} {
		o := invokeCancelled(t, []string{"--jsonl", c.jsonl, "--csv", c.csv, "127.0.0.1"})
		refused := o.code == 1 && strings.Contains(o.stderr, "--jsonl") && strings.Contains(o.stderr, "--csv") && strings.Contains(o.stderr, "same file")
		if refused != c.same {
			t.Errorf("%s: refused as the same file = %v, want %v (exit %d, stderr %q)", name, refused, c.same, o.code, o.stderr)
		}
		// Each case starts with the files still missing.
		for _, f := range []string{"newreal.out", "other.out", "sub/newreal.out"} {
			if _, err := os.Lstat(f); err == nil {
				if c.same {
					t.Errorf("%s: %s was created before the error", name, f)
				}
				os.Remove(f)
			}
		}
	}
}

// A run refused for --max-hosts once its names are known has produced
// nothing, so it leaves the results of an earlier run alone.
func TestRefusalAfterEnumerationKeepsExistingOutputFiles(t *testing.T) {
	dns := fakedns.Start(t, fakedns.Zone{
		"example.test":   {A: []string{"127.0.0.1"}},
		"a.example.test": {A: []string{"127.0.0.1"}},
		"b.example.test": {A: []string{"127.0.0.1"}},
	})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	fakeSubfinderOnPath(t, "a.example.test", "b.example.test")
	dir := t.TempDir()
	jsonl, csvPath := filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "out.csv")
	const precious = "precious results\n"
	for _, p := range []string{jsonl, csvPath} {
		if err := os.WriteFile(p, []byte(precious), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--resolvers", resolvers, "--scope", scopeFile, "--jsonl", jsonl, "--csv", csvPath,
		"domain:example.test:" + strings.Split(closedLoopbackPort(t), ":")[1]}

	o := invoke(t, invocation{args: append([]string{"--max-hosts", "2"}, args...)})
	if o.code != 1 || !strings.Contains(o.stderr, "--max-hosts 2") {
		t.Fatalf("exit %d, stderr %q; want the run refused", o.code, o.stderr)
	}
	for _, p := range []string{jsonl, csvPath} {
		if b, _ := os.ReadFile(p); string(b) != precious {
			t.Errorf("%s after a refused run = %q, want it untouched", filepath.Base(p), b)
		}
	}

	// An accepted run replaces them: nothing of the old contents is left.
	o = invoke(t, invocation{args: append([]string{"--max-hosts", "3"}, args...)})
	if o.code == 1 {
		t.Fatalf("exit %d, stderr %q; want the run accepted", o.code, o.stderr)
	}
	j, _ := os.ReadFile(jsonl)
	c, _ := os.ReadFile(csvPath)
	if strings.Contains(string(j), "precious") || strings.Count(string(j), "\n") != 3 || !strings.HasPrefix(string(j), "{") {
		t.Errorf("out.jsonl after an accepted run = %q, want three records and nothing else", j)
	}
	if strings.Contains(string(c), "precious") || !strings.HasPrefix(strings.TrimPrefix(string(c), "\ufeff"), "tier_rank,") {
		t.Errorf("out.csv after an accepted run = %q, want this run's CSV only", c)
	}
}

// A run that ends before its plan is accepted, because enumeration failed
// or was interrupted, has probed nothing, so it also leaves the results of
// an earlier run alone.
func TestRunEndedBeforeThePlanKeepsExistingOutputFiles(t *testing.T) {
	for name, script := range map[string]string{
		"subfinder fails":            "#!/bin/sh\necho 'sources unreachable' >&2\nexit 1\n",
		"interrupted in enumeration": "#!/bin/sh\nsleep 5\n",
	} {
		t.Run(name, func(t *testing.T) {
			dns := fakedns.Start(t, fakedns.Zone{"example.test": {A: []string{"127.0.0.1"}}})
			resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
			scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "subfinder"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			dir := t.TempDir()
			jsonl, csvPath := filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "out.csv")
			const precious = "precious results\n"
			for _, p := range []string{jsonl, csvPath} {
				if err := os.WriteFile(p, []byte(precious), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if strings.HasPrefix(name, "interrupted") {
				time.AfterFunc(300*time.Millisecond, cancel)
			}
			o := invoke(t, invocation{ctx: ctx, stdoutTTY: true, env: map[string]string{"NO_COLOR": "1"},
				args: []string{"--resolvers", resolvers, "--scope", scopeFile, "--jsonl", jsonl, "--csv", csvPath,
					"domain:example.test:" + strings.Split(closedLoopbackPort(t), ":")[1]}})
			if o.code != exitAborted {
				t.Fatalf("exit %d, stderr %q; want %d", o.code, o.stderr, exitAborted)
			}
			// Standard output still gets the table's summary.
			if !strings.Contains(o.stdout, "Summary (") {
				t.Errorf("stdout %q, want the summary", o.stdout)
			}
			for _, p := range []string{jsonl, csvPath} {
				if b, _ := os.ReadFile(p); string(b) != precious {
					t.Errorf("%s after a run that ended in enumeration = %q, want it untouched", filepath.Base(p), b)
				}
			}
		})
	}
}

// An output path that can't be written is still a usage error before
// anything is enumerated or probed.
func TestUnwritableOutputIsRefusedBeforeAnyWork(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-folder", "out.csv")
	marker := filepath.Join(t.TempDir(), "subfinder-ran")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "subfinder"), []byte("#!/bin/sh\n: > '"+marker+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	// Should the check ever come too late, the lookup stays on loopback.
	dns := fakedns.Start(t, fakedns.Zone{"example.test": {A: []string{"127.0.0.1"}}})
	resolvers := writeFile(t, "resolvers.txt", dns.Addr+"\n", 0o600)
	scopeFile := writeFile(t, "scope.txt", "127.0.0.0/8\n", 0o600)
	o := invoke(t, invocation{args: []string{"--csv", missing, "--resolvers", resolvers, "--scope", scopeFile,
		"domain:example.test:" + strings.Split(closedLoopbackPort(t), ":")[1]}})
	if o.code != 1 || !strings.Contains(o.stderr, "--csv") {
		t.Errorf("exit %d, stderr %q; want a usage error naming --csv", o.code, o.stderr)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("subfinder was run before the output path was checked")
	}
}

// The prescan is still part of planning: a naabu that fails, or a Ctrl-C
// while it runs, ends the run before anything is probed, and leaves the
// results of an earlier run where they were.
func TestRunEndedInThePrescanKeepsExistingOutputFiles(t *testing.T) {
	for name, script := range map[string]string{
		"naabu fails":            "echo 'no raw sockets' >&2\nexit 1\n",
		"interrupted in prescan": "sleep 5\n",
	} {
		t.Run(name, func(t *testing.T) {
			toolOnPath(t, "naabu", script)
			dir := t.TempDir()
			jsonl, csvPath := filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "out.csv")
			const precious = "precious results\n"
			for _, p := range []string{jsonl, csvPath} {
				if err := os.WriteFile(p, []byte(precious), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if strings.HasPrefix(name, "interrupted") {
				time.AfterFunc(300*time.Millisecond, cancel)
			}
			o := invoke(t, invocation{ctx: ctx, args: []string{"--prescan", "naabu", "--jsonl", jsonl, "--csv", csvPath,
				closedLoopbackPort(t)}})
			if o.code != exitAborted {
				t.Fatalf("exit %d, stderr %q; want %d", o.code, o.stderr, exitAborted)
			}
			for _, p := range []string{jsonl, csvPath} {
				if b, _ := os.ReadFile(p); string(b) != precious {
					t.Errorf("%s after a run that ended in the prescan = %q, want it untouched", filepath.Base(p), b)
				}
			}
		})
	}
}
