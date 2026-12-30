PROJECT=$(shell basename $(CURDIR))
VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null || echo v0.0.0-dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo GITCOMMIT)
BUILDDATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS = -X paepcke.de/hq/internal/version.Version=$(VERSION) -X paepcke.de/hq/internal/version.Commit=$(COMMIT) -X paepcke.de/hq/internal/version.BuildDate=$(BUILDDATE)

export VERSION COMMIT BUILDDATE LDFLAGS

all:
	make -C cmd/$(PROJECT) all

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w $(LDFLAGS)" -o $(PROJECT) ./cmd/$(PROJECT)

deps: 
	rm go.mod go.sum
	go mod init paepcke.de/$(PROJECT)
	go mod tidy -v	

check: 
	gofmt -w -s .
	staticcheck
	make -C cmd/$(PROJECT) check
