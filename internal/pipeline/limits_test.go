package pipeline

import (
	"context"
	"errors"
	"fmt"
	"github.com/caelyx/pqsweep/internal/discover"
	"strings"
	"testing"
	"time"
)

// --max-hosts applies to the planned endpoints after enumeration and
// resolution.
func TestCheckPlanned(t *testing.T) {
	if err := CheckPlanned(3, 2, 5, false); err != nil {
		t.Errorf("5 of 5: %v", err)
	}
	err := CheckPlanned(3, 3, 5, false)
	if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "6 endpoints") || !strings.Contains(err.Error(), "--max-hosts 5") || !strings.Contains(err.Error(), "--force") {
		t.Errorf("6 of 5: %v", err)
	}
	if err := CheckPlanned(3, 3, 5, true); err != nil {
		t.Errorf("--force: %v", err)
	}
}

type countingResolver struct {
	fakeResolver
	calls int
}

func (c *countingResolver) Resolve(ctx context.Context, host string) discover.Lookup {
	c.calls++
	return c.fakeResolver.Resolve(ctx, host)
}

// A plan too large to hold in memory is refused before any name is
// resolved or any job allocated, even with --force.
func TestPlanNamesRefusesAbsurdPlansBeforeResolving(t *testing.T) {
	var found []string
	for i := range 11 {
		found = append(found, fmt.Sprintf("h%d.example.com", i))
	}
	enum := &fakeEnumerator{names: map[string][]string{"example.com": found}}
	res := &countingResolver{fakeResolver: fakeResolver{}}
	ports := make([]uint16, 0, 65535)
	for p := 1; p <= 65535; p++ {
		ports = append(ports, uint16(p))
	}
	start := time.Now()
	_, err := PlanNames(context.Background(), targets(t, "example.com"), NameOptions{
		Resolver: res, Enumerator: enum, Ports: ports, IncludeOutOfScope: true,
	})
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("refusing took %v; failing fast means well under a second", took)
	}
	if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "786420") {
		t.Fatalf("12 names x 65,535 ports: err = %v", err)
	}
	if res.calls != 0 {
		t.Errorf("resolved %d names before refusing", res.calls)
	}
}
