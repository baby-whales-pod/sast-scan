# Installation

## Prerequisites

- Go 1.24 or later
- GCC (required for tree-sitter CGO compilation)

### Linux / macOS

```bash
# Ubuntu / Debian
sudo apt-get install gcc

# macOS (via Xcode Command Line Tools)
xcode-select --install
```

## Install from Source

```bash
git clone https://github.com/baby-whales-pod/sast-scan.git
cd sast-scan/gosast
CGO_ENABLED=1 go build -o bin/gosast ./cmd/gosast
sudo cp bin/gosast /usr/local/bin/
```

## Install with go install

```bash
CGO_ENABLED=1 go install github.com/baby-whales-pod/sast-scan/cmd/gosast@latest
```

## Docker

```bash
docker pull ghcr.io/baby-whales-pod/sast-scan:latest
docker run --rm -v $(pwd):/scan ghcr.io/baby-whales-pod/sast-scan:latest scan /scan
```

## Verify Installation

```bash
gosast version
```

## Notes

- **Windows**: not supported in v1.0 (CGO + tree-sitter on Windows requires MSYS2/MinGW; deferred to v1.1).
- **Cross-compilation**: use `zig cc` as the C cross-compiler for `linux/arm64` and `darwin/*` targets.
