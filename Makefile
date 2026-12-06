STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.10.0

# 'go run pkg@version' ignores this module's go.mod, so on a machine whose
# installed Go is older than the go directive it would build the tool with a
# toolchain too old to analyse this code. 'go env GOVERSION', run here inside
# the module, names the toolchain the module itself builds with.
MODULE_TOOLCHAIN = GOTOOLCHAIN=$$(go env GOVERSION)

.PHONY: test lint check vuln

test:
	go test ./...

lint:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	$(MODULE_TOOLCHAIN) go run $(STATICCHECK) ./...

check: lint test

# Not part of 'check': it downloads the vulnerability database, and 'check'
# must work offline.
vuln:
	$(MODULE_TOOLCHAIN) go run $(GOVULNCHECK) ./...
