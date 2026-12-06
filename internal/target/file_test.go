package target

import (
	"strings"
	"testing"

	"github.com/caelyx/pqsweep/internal/model"
)

func TestParseListSkipsCommentsAndReportsBadLines(t *testing.T) {
	input := strings.Join([]string{
		"# inventory for the edge",  // 1: comment
		"",                          // 2: blank
		"example.com   # apex",      // 3: trailing comment stripped
		"   www.example.com   ",     // 4: whitespace trimmed
		"10.0.0.5-10.0.0.1",         // 5: invalid
		"\t203.0.113.0/30:8443\t#x", // 6
		"   # indented comment",     // 7
	}, "\n")

	targets, errs := ParseList(strings.NewReader(input))

	wantNames := []string{"example.com", "www.example.com"}
	if len(targets) != 3 {
		t.Fatalf("got %d targets, want 3: %+v", len(targets), targets)
	}
	for i, n := range wantNames {
		if targets[i].Name != n {
			t.Errorf("target %d name = %q, want %q", i, targets[i].Name, n)
		}
	}
	if targets[2].Kind != model.KindAddrs || targets[2].Port != 8443 || targets[2].Input != "203.0.113.0/30:8443" {
		t.Errorf("target 2 = %+v", targets[2])
	}
	if targets[0].Line != 3 || targets[2].Line != 6 {
		t.Errorf("line numbers = %d, %d; want 3, 6", targets[0].Line, targets[2].Line)
	}
	if len(errs) != 1 || errs[0].Line != 5 || errs[0].Text != "10.0.0.5-10.0.0.1" {
		t.Fatalf("errs = %+v, want one error on line 5", errs)
	}
	if !strings.Contains(errs[0].Error(), "line 5") {
		t.Errorf("error text %q should name the line", errs[0].Error())
	}
}

func TestParseListHandlesWindowsLineEndings(t *testing.T) {
	targets, errs := ParseList(strings.NewReader("example.com\r\nwww.example.com\r\n"))
	if len(errs) != 0 || len(targets) != 2 || targets[1].Name != "www.example.com" {
		t.Fatalf("targets = %+v, errs = %+v", targets, errs)
	}
}
