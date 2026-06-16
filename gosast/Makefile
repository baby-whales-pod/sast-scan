BINARY   := gosast
MODULE   := github.com/baby-whales-pod/sast-scan
CMD      := ./cmd/gosast

VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "v1.0.0-dev")
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS  := -X $(MODULE)/internal/scan.Version=$(VERSION) \
             -X main.gitCommit=$(COMMIT) \
             -X main.buildDate=$(DATE)

CGO_ENABLED := 1

.PHONY: all build test lint clean install docker run-example

all: build

## build: compile the gosast binary
build:
	CGO_ENABLED=$(CGO_ENABLED) go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(CMD)

## test: run all tests with race detector
test:
	CGO_ENABLED=$(CGO_ENABLED) go test -race -count=1 ./...

## test-verbose: run tests with verbose output
test-verbose:
	CGO_ENABLED=$(CGO_ENABLED) go test -race -v -count=1 ./...

## test-cover: run tests and generate coverage report
test-cover:
	CGO_ENABLED=$(CGO_ENABLED) go test -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

## lint: run golangci-lint
lint:
	golangci-lint run ./...

## clean: remove build artefacts
clean:
	rm -rf bin/ coverage.out coverage.html

## install: install gosast to $GOPATH/bin
install:
	CGO_ENABLED=$(CGO_ENABLED) go install -ldflags "$(LDFLAGS)" $(CMD)

## docker: build the Docker image
docker:
	docker build -t gosast:$(VERSION) .

## run-example: run gosast against its own source
run-example: build
	./bin/gosast scan --format text .

## mod-tidy: tidy go.mod/go.sum
mod-tidy:
	go mod tidy

help:
	@grep -E '^##' $(MAKEFILE_LIST) | sed 's/## //'
