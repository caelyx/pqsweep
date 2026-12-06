package model

import "fmt"

// TriState is the value of every yes/no-style field in the output. It is a
// string enum, never a bare boolean, so "didn't test" can't be misread as "no".
// The zero value means the probe never ran and is written as "not_tested".
type TriState string

const (
	Yes          TriState = "yes"
	No           TriState = "no"
	NotTested    TriState = "not_tested"
	Inconclusive TriState = "inconclusive"
)

// MarshalText writes the enum value; the zero value is "not_tested".
func (t TriState) MarshalText() ([]byte, error) {
	switch t {
	case "":
		return []byte(NotTested), nil
	case Yes, No, NotTested, Inconclusive:
		return []byte(t), nil
	}
	return nil, fmt.Errorf("invalid tri-state value %q", string(t))
}

// UnmarshalText accepts only the four enum values.
func (t *TriState) UnmarshalText(b []byte) error {
	switch v := TriState(b); v {
	case Yes, No, NotTested, Inconclusive:
		*t = v
		return nil
	}
	return fmt.Errorf("invalid tri-state value %q", string(b))
}
