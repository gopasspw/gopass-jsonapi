FIRST_GOPATH              := $(firstword $(subst :, ,$(GOPATH)))
PKGS                      := $(shell go list ./... | grep -v /tests | grep -v /xcpb | grep -v /gpb)
GOFILES_NOVENDOR          := $(shell find . -name vendor -prune -o -type f -name '*.go' -not -name '*.pb.go' -print)
GOFILES_BUILD             := $(shell find . -type f -name '*.go' -not -name '*_test.go')
GOPASS_VERSION            ?= $(shell cat VERSION)
GOPASS_OUTPUT             ?= gopass-jsonapi
GOPASS_REVISION           := $(shell cat COMMIT 2>/dev/null || git rev-parse --short=8 HEAD)
# Support reproducible builds by embedding date according to SOURCE_DATE_EPOCH if present
DATE                      := $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" '+%FT%T%z' 2>/dev/null || date -u '+%FT%T%z')
TAGS                      ?= netgo
BUILDFLAGS_NOPIE          := -tags=$(TAGS) -trimpath -ldflags="-s -w -X main.version=$(GOPASS_VERSION)" -gcflags="-trimpath=$(GOPATH)" -asmflags="-trimpath=$(GOPATH)"
BUILDFLAGS                ?= $(BUILDFLAGS_NOPIE) -buildmode=pie
TESTFLAGS                 ?=
PWD                       := $(shell pwd)
PREFIX                    ?= $(GOPATH)
BINDIR                    ?= $(PREFIX)/bin
GO                        ?= GO111MODULE=on CGO_ENABLED=0 go
GO_RACE                   ?= GO111MODULE=on CGO_ENABLED=1 go
GOOS                      ?= $(shell $(GO) version | cut -d' ' -f4 | cut -d'/' -f1)
GOARCH                    ?= $(shell $(GO) version | cut -d' ' -f4 | cut -d'/' -f2)
export GO111MODULE=on

OK := $(shell tput setaf 6 2>/dev/null; echo ' [OK]'; tput sgr0 2>/dev/null)

all: build
build: $(GOPASS_OUTPUT)
gha-linux: sysinfo crosscompile build test codequality
gha-osx: sysinfo build test
gha-windows: sysinfo build test-win

sysinfo:
	@echo ">> SYSTEM INFORMATION"
	@echo -n "     PLATFORM: $(shell uname -a)"
	@printf '%s\n' '$(OK)'
	@echo -n "     PWD:    : $(shell pwd)"
	@printf '%s\n' '$(OK)'
	@echo -n "     GO      : $(shell go version)"
	@printf '%s\n' '$(OK)'
	@echo -n "     BUILDFLAGS: $(BUILDFLAGS)"
	@printf '%s\n' '$(OK)'
	@echo -n "     GIT     : $(shell git version)"
	@printf '%s\n' '$(OK)'
	@echo -n "     GPG1    : $(shell which gpg 2>/dev/null) $(shell gpg --version 2>/dev/null | head -1)"
	@printf '%s\n' '$(OK)'
	@echo -n "     GPG2    : $(shell which gpg2 2>/dev/null) $(shell gpg2 --version 2>/dev/null | head -1)"
	@printf '%s\n' '$(OK)'
	@echo -n "     GPG-Agent    : $(shell which gpg-agent 2>/dev/null) $(shell gpg-agent --version 2>/dev/null | head -1)"
	@printf '%s\n' '$(OK)'

clean:
	@echo -n ">> CLEAN"
	@$(GO) clean -i ./...
	@rm -f ./coverage-all.html
	@rm -f ./coverage-all.out
	@rm -f ./coverage.out
	@find . -type f -name "coverage.out" -delete
	@rm -f gopass_*.deb
	@rm -f gopass-*.pkg.tar.xz
	@rm -f gopass-*.rpm
	@rm -f gopass-*.tar.bz2
	@rm -f gopass-*.tar.gz
	@rm -f gopass-*-*
	@rm -f tests/tests
	@rm -f *.test
	@rm -rf dist/*
	@rm -f *.completion
	@printf '%s\n' '$(OK)'

$(GOPASS_OUTPUT): $(GOFILES_BUILD)
	@echo -n ">> BUILD, version = $(GOPASS_VERSION)/$(GOPASS_REVISION), output = $@"
	@$(GO) build -o $@ $(BUILDFLAGS)
	@printf '%s\n' '$(OK)'

install: all
	@echo -n ">> INSTALL, version = $(GOPASS_VERSION)"
	@install -m 0755 -d $(DESTDIR)$(BINDIR)
	@install -m 0755 $(GOPASS_OUTPUT) $(DESTDIR)$(BINDIR)/$(GOPASS_OUTPUT)
	@printf '%s\n' '$(OK)'

test: $(GOPASS_OUTPUT)
	@echo ">> TEST, \"fast-mode\": race detector on"
	@$(GO_RACE) test -race -test.short -run '(Test|Example)' $(BUILDFLAGS_NOPIE) $(TESTFLAGS) $(PKGS)

test-win: $(GOPASS_OUTPUT)
	@echo ">> TEST, \"fast-mode-win\": race detector off"
	@$(foreach pkg, $(PKGS),\
		$(GO) test -test.short -run '(Test|Example)' $(pkg) || exit 1;)

test-integration:
	@echo ">> TEST INTEGRATION - No integration tests defined"

crosscompile:
	@echo -n ">> CROSSCOMPILE linux/amd64"
	@GOOS=linux GOARCH=amd64 $(GO) build $(BUILDFLAGS_NOPIE) -o $(GOPASS_OUTPUT)-linux-amd64
	@printf '%s\n' '$(OK)'
	@echo -n ">> CROSSCOMPILE darwin/amd64"
	@GOOS=darwin GOARCH=amd64 $(GO) build $(BUILDFLAGS_NOPIE) -o $(GOPASS_OUTPUT)-darwin-amd64
	@printf '%s\n' '$(OK)'
	@echo -n ">> CROSSCOMPILE freebsd/amd64"
	@GOOS=freebsd GOARCH=amd64 $(GO) build $(BUILDFLAGS_NOPIE) -o $(GOPASS_OUTPUT)-freebsd-amd64
	@printf '%s\n' '$(OK)'
	@echo -n ">> CROSSCOMPILE openbsd/amd64"
	@GOOS=openbsd GOARCH=amd64 $(GO) build $(BUILDFLAGS_NOPIE) -o $(GOPASS_OUTPUT)-openbsd-amd64
	@printf '%s\n' '$(OK)'
	@echo -n ">> CROSSCOMPILE windows/amd64"
	@GOOS=windows GOARCH=amd64 $(GO) build $(BUILDFLAGS_NOPIE) -o $(GOPASS_OUTPUT)-windows-amd64.exe
	@printf '%s\n' '$(OK)'

full:
	@echo -n ">> COMPILE linux/amd64 xc"
	$(GO) build $(BUILDFLAGS) -o $(GOPASS_OUTPUT)-full

codequality:
	@echo ">> CODE QUALITY"

	@echo -n "     GOLANGCI-LINT "
	@which golangci-lint > /dev/null; if [ $$? -ne 0 ]; then \
		$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0; \
	fi
	@golangci-lint run --max-issues-per-linter 0 --max-same-issues 0 || exit 1
	@printf '%s\n' '$(OK)'

	@echo -n "     GOVULNCHECK   "
	@which govulncheck > /dev/null; if [ $$? -ne 0 ]; then \
		$(GO) install golang.org/x/vuln/cmd/govulncheck@v1.10.0; \
	fi
	@govulncheck ./... >/dev/null || exit 1
	@printf '%s\n' '$(OK)'

gen:
	@$(GO) generate ./...

fmt:
	@gofumpt -w $(GOFILES_NOVENDOR)
	@$(GO) mod tidy

deps:
	@$(GO) build -v ./...

upgrade: gen fmt
	@$(GO) get -u ./...
	@$(GO) mod tidy

.PHONY: all clean build fmt install sysinfo crosscompile test test-win test-integration codequality deps gen upgrade
