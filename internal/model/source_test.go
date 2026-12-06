package model

import "testing"

func TestSourceEnumerated(t *testing.T) {
	for s, want := range map[Source]bool{SourceInput: false, SourceSubfinder: true, SourceDNSX: true} {
		if got := s.Enumerated(); got != want {
			t.Errorf("%s.Enumerated() = %v, want %v", s, got, want)
		}
	}
}
