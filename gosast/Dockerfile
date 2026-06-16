# ── Builder stage ─────────────────────────────────────────────────────────────
FROM golang:1.24-bookworm AS builder

# Install gcc for CGO (tree-sitter grammars require CGO)
RUN apt-get update && apt-get install -y --no-install-recommends gcc && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Cache module dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build
COPY . .

ARG VERSION=v1.0.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=1 go build \
    -ldflags "-s -w \
      -X github.com/baby-whales-pod/sast-scan/internal/scan.Version=${VERSION} \
      -X main.gitCommit=${COMMIT} \
      -X main.buildDate=${BUILD_DATE}" \
    -o /gosast ./cmd/gosast

# ── Runtime stage ─────────────────────────────────────────────────────────────
# We need glibc for CGO-compiled binary, so use debian:slim (not scratch).
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /gosast /usr/local/bin/gosast
# Copy built-in rules (embedded at compile time — not needed at runtime)

WORKDIR /scan
ENTRYPOINT ["/usr/local/bin/gosast"]
CMD ["--help"]
