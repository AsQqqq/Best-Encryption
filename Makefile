# Cross-builds Best Encryption from macOS for macOS, Windows and Linux.
#
# Requirements on the macOS build machine:
#   * Go 1.24+
#   * Xcode Command Line Tools (clang/clang++, lipo):   xcode-select --install
#   * MinGW-w64 for the Windows build:                    brew install mingw-w64
#   * Zig (used as a C/C++ cross compiler) for Linux:     brew install zig
#
# Targets:
#   make            build everything (macOS universal + Windows x64 + Linux)
#   make macos      macOS universal binary (Apple Silicon + Intel)
#   make windows    Windows x64 .exe (statically linked, no DLLs needed)
#   make linux      Linux x64 + arm64 (static musl binaries, run on any distro)
#   make native     plain build for the current machine (e.g. on a Linux box)
#   make vet        static checks for the host platform
#   make clean      remove build output
#
# CI targets (used by .github/workflows/release.yml on Ubuntu runners):
#   make ci-linux-amd64   static Linux x64 binary with the system GCC
#   make ci-linux-arm64   static Linux arm64 binary with aarch64-linux-gnu GCC
#
# Set the version shown by "bestencryption version":
#   make macos VERSION=v1.0.0

APP        := bestencryption
PKG        := ./cmd/bestencryption
DIST       := dist
VERSION    ?= dev
GOFLAGS    := -trimpath
LDFLAGS    := -s -w -X main.version=$(VERSION)

MACOS_MIN  := 11.0
MAC_CC     := clang
MAC_CXX    := clang++

WIN_CC     := x86_64-w64-mingw32-gcc
WIN_CXX    := x86_64-w64-mingw32-g++

ZIG        := zig

.PHONY: all macos windows linux native darwin-arm64 darwin-amd64 windows-amd64 \
	linux-amd64 linux-arm64 ci-linux-amd64 ci-linux-arm64 deps vet clean \
	check-mingw check-zig

all: macos windows linux

macos: darwin-arm64 darwin-amd64
	@mkdir -p $(DIST)/macos
	lipo -create -output $(DIST)/macos/$(APP) \
		$(DIST)/darwin-arm64/$(APP) \
		$(DIST)/darwin-amd64/$(APP)
	@echo "macOS universal binary: $(DIST)/macos/$(APP)"

darwin-arm64:
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 \
	CC="$(MAC_CC) -arch arm64 -mmacosx-version-min=$(MACOS_MIN)" \
	CXX="$(MAC_CXX) -arch arm64 -mmacosx-version-min=$(MACOS_MIN)" \
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/darwin-arm64/$(APP) $(PKG)

darwin-amd64:
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 \
	CC="$(MAC_CC) -arch x86_64 -mmacosx-version-min=$(MACOS_MIN)" \
	CXX="$(MAC_CXX) -arch x86_64 -mmacosx-version-min=$(MACOS_MIN)" \
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/darwin-amd64/$(APP) $(PKG)

windows: windows-amd64

windows-amd64: check-mingw
	CGO_ENABLED=1 GOOS=windows GOARCH=amd64 \
	CC="$(WIN_CC)" CXX="$(WIN_CXX)" \
	go build $(GOFLAGS) -ldflags "$(LDFLAGS) -extldflags=-static" -o $(DIST)/windows-amd64/$(APP).exe $(PKG)
	@echo "Windows binary: $(DIST)/windows-amd64/$(APP).exe"

check-mingw:
	@command -v $(WIN_CXX) >/dev/null 2>&1 || { \
		echo "error: $(WIN_CXX) not found. Install it with: brew install mingw-w64"; exit 1; }

linux: linux-amd64 linux-arm64

linux-amd64: check-zig
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
	CC="$(ZIG) cc -target x86_64-linux-musl" CXX="$(ZIG) c++ -target x86_64-linux-musl" \
	go build $(GOFLAGS) -ldflags "$(LDFLAGS) -extldflags=-static" -o $(DIST)/linux-amd64/$(APP) $(PKG)
	@echo "Linux x64 binary: $(DIST)/linux-amd64/$(APP)"

linux-arm64: check-zig
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 \
	CC="$(ZIG) cc -target aarch64-linux-musl" CXX="$(ZIG) c++ -target aarch64-linux-musl" \
	go build $(GOFLAGS) -ldflags "$(LDFLAGS) -extldflags=-static" -o $(DIST)/linux-arm64/$(APP) $(PKG)
	@echo "Linux arm64 binary: $(DIST)/linux-arm64/$(APP)"

check-zig:
	@command -v $(ZIG) >/dev/null 2>&1 || { \
		echo "error: $(ZIG) not found. Install it with: brew install zig"; exit 1; }

# Build on the current machine with its default C/C++ compiler
# (on Linux: needs gcc/g++ or clang, e.g. apt install build-essential).
native:
	CGO_ENABLED=1 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/native/$(APP) $(PKG)

# Static glibc builds on Ubuntu (apt: build-essential, g++-aarch64-linux-gnu).
# The program uses no NSS/DNS functions, so static glibc is safe here.
ci-linux-amd64:
	CGO_ENABLED=1 GOOS=linux GOARCH=amd64 CC=gcc CXX=g++ \
	go build $(GOFLAGS) -ldflags "$(LDFLAGS) -extldflags=-static" -o $(DIST)/linux-amd64/$(APP) $(PKG)

ci-linux-arm64:
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 \
	CC=aarch64-linux-gnu-gcc CXX=aarch64-linux-gnu-g++ \
	go build $(GOFLAGS) -ldflags "$(LDFLAGS) -extldflags=-static" -o $(DIST)/linux-arm64/$(APP) $(PKG)

deps:
	go mod tidy

vet:
	go vet ./...

clean:
	rm -rf $(DIST)
