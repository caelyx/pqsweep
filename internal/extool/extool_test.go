package extool

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTailBufferCutsOnACharacterBoundary(t *testing.T) {
	tail := &TailBuffer{Max: 2048}
	tail.Write([]byte(strings.Repeat("é", 1500) + "x")) // 3,001 bytes: the cut lands inside an é
	if got := tail.String(); !utf8.ValidString(got) || !strings.HasPrefix(got, "…é") || !strings.HasSuffix(got, "éx") {
		t.Errorf("tail starts %q and ends %q; want whole characters", got[:8], got[len(got)-4:])
	}
}
