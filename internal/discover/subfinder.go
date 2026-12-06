package discover

// Adapter for the subfinder binary. Linking subfinder as a library would
// bring in 96 modules, so pqsweep execs the binary and parses its JSON
// Lines; a change in subfinder is confined to this file.

import (
	"context"

	"github.com/caelyx/pqsweep/internal/model"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const subfinderHint = "install it (https://github.com/projectdiscovery/subfinder) or use --no-enum"

// Subfinder runs the subfinder binary in passive mode.
type Subfinder struct {
	Path string       // empty means "subfinder" on PATH
	Warn func(string) // receives warnings for the operator; may be nil
}

// Available reports whether subfinder can be run (ErrNotInstalled if not).
func (s Subfinder) Available() error {
	_, err := lookTool(s.Path, "subfinder", subfinderHint)
	return err
}

// Enumerate runs "subfinder -d domain -silent -json -duc".
func (s Subfinder) Enumerate(ctx context.Context, domain string) ([]Name, error) {
	c := newNameCollector(model.SourceSubfinder, domain, false)
	if err := runTool(ctx, s.Path, "subfinder", subfinderHint, s.Warn, c.add, "-d", domain, "-silent", "-json", noUpdateCheck); err != nil {
		return nil, err
	}
	c.report(s.Warn)
	return c.names, nil
}

// SubfinderKeyless reports whether subfinder has no API keys configured
// for this OS and environment, so only keyless sources will be used.
func SubfinderKeyless(goos string, getenv func(string) string) bool {
	return KeylessOnly(DefaultProviderConfig(UserConfigDir(goos, getenv)))
}

// DefaultProviderConfig is subfinder's default API-key file in the user's
// configuration directory (see UserConfigDir).
func DefaultProviderConfig(configDir string) string {
	return filepath.Join(configDir, "subfinder", "provider-config.yaml")
}

// UserConfigDir mirrors os.UserConfigDir, which subfinder uses, for an
// explicit OS and environment: ~/Library/Application Support on macOS,
// otherwise an absolute $XDG_CONFIG_HOME or ~/.config.
func UserConfigDir(goos string, getenv func(string) string) string {
	if goos == "darwin" {
		return filepath.Join(getenv("HOME"), "Library", "Application Support")
	}
	if x := getenv("XDG_CONFIG_HOME"); filepath.IsAbs(x) {
		return x
	}
	return filepath.Join(getenv("HOME"), ".config")
}

var (
	blockKey  = regexp.MustCompile(`^\s*-\s*\S`)
	inlineKey = regexp.MustCompile(`:\s*\[\s*[^\]\s]`)
)

// KeylessOnly reports whether subfinder's provider config holds no API
// keys. It is a heuristic over the YAML: any list item or non-empty inline
// list counts as a key.
func KeylessOnly(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if blockKey.MatchString(line) || inlineKey.MatchString(line) {
			return false
		}
	}
	return true
}
