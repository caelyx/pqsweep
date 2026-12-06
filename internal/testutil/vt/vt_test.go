package vt

import (
	"slices"
	"testing"
)

func TestRender(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"a\nb\n", []string{"a", "b"}},
		{"old\nframe1\nframe2\r\x1b[1A\x1b[J", []string{"old"}},
		{"abc\rX\x1b[K", []string{"X"}},
		{"\x1b[32mgreen\x1b[0m", []string{"green"}},
		{"one\ntwo\r\x1b[1Anew\x1b[K\nTWO\x1b[K", []string{"new", "TWO"}},
	}
	for _, c := range cases {
		if got := Render(c.in); !slices.Equal(got, c.want) {
			t.Errorf("Render(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
