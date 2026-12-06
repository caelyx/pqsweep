package model

import (
	"encoding/json"
	"testing"
)

func TestTriStateMarshalsAsEnumString(t *testing.T) {
	cases := []struct {
		in   TriState
		want string
	}{
		{Yes, `"yes"`},
		{No, `"no"`},
		{NotTested, `"not_tested"`},
		{Inconclusive, `"inconclusive"`},
		// An unset field must never be emitted as "" or misread as "no".
		{TriState(""), `"not_tested"`},
	}
	for _, c := range cases {
		got, err := json.Marshal(c.in)
		if err != nil {
			t.Fatalf("Marshal(%q): %v", c.in, err)
		}
		if string(got) != c.want {
			t.Errorf("Marshal(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestTriStateUnmarshalRejectsUnknownValues(t *testing.T) {
	for _, s := range []string{`"yes"`, `"no"`, `"not_tested"`, `"inconclusive"`} {
		var ts TriState
		if err := json.Unmarshal([]byte(s), &ts); err != nil {
			t.Errorf("Unmarshal(%s): unexpected error %v", s, err)
		}
	}
	for _, s := range []string{`"true"`, `"maybe"`, `""`, `true`} {
		var ts TriState
		if err := json.Unmarshal([]byte(s), &ts); err == nil {
			t.Errorf("Unmarshal(%s): expected error, got %q", s, ts)
		}
	}
}
