package probe

import (
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// liveTarget is one endpoint for the live smoke test (live_test.go).
type liveTarget struct {
	host string
	port uint16
}

// parseLiveTargets reads a comma-separated list of host:port items. It lives
// here, outside the live build tag, so the default test run covers it.
func parseLiveTargets(s string) ([]liveTarget, error) {
	var out []liveTarget
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		host, portText, err := net.SplitHostPort(item)
		if err != nil {
			return nil, fmt.Errorf("%q: want host:port: %v", item, err)
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 || host == "" {
			return nil, fmt.Errorf("%q: want host:port with a port from 1 to 65535", item)
		}
		out = append(out, liveTarget{host, uint16(port)})
	}
	return out, nil
}

// The live smoke test names no host of its own: the person running it says
// which endpoints they are authorised to probe.
func TestLiveTargetsComeOnlyFromTheEnvironmentValue(t *testing.T) {
	for _, c := range []struct {
		name, in string
		want     []liveTarget
		wantErr  bool
	}{
		{name: "unset means no targets", in: "", want: nil},
		{name: "one", in: "tls.example:443", want: []liveTarget{{"tls.example", 443}}},
		{name: "several, spaces and empty items ignored", in: " a.example:443, ,b.example:8443,",
			want: []liveTarget{{"a.example", 443}, {"b.example", 8443}}},
		{name: "IPv6 literal", in: "[2001:db8::1]:443", want: []liveTarget{{"2001:db8::1", 443}}},
		{name: "port is required", in: "a.example", wantErr: true},
		{name: "port must be a number", in: "a.example:https", wantErr: true},
		{name: "port 0", in: "a.example:0", wantErr: true},
		{name: "empty host", in: ":443", wantErr: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseLiveTargets(c.in)
			if (err != nil) != c.wantErr {
				t.Fatalf("parseLiveTargets(%q) error = %v, want error %v", c.in, err, c.wantErr)
			}
			if !c.wantErr && !reflect.DeepEqual(got, c.want) {
				t.Errorf("parseLiveTargets(%q) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}
