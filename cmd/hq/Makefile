VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null || echo v0.0.0-dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo GITCOMMIT)
BUILDDATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS ?= -X paepcke.de/hq/internal/version.Version=$(VERSION) -X paepcke.de/hq/internal/version.Commit=$(COMMIT) -X paepcke.de/hq/internal/version.BuildDate=$(BUILDDATE)

all:
	CGO_ENABLED=0 go run -ldflags "$(LDFLAGS)" main.go

check: 
	gofmt -w -s .
	staticcheck
