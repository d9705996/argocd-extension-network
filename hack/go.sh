#!/usr/bin/env bash
# Run the go tool on the backend in a container, e.g.: bash hack/go.sh test ./...
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export MSYS_NO_PATHCONV=1
HOST="$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))"
exec docker run --rm -v "$HOST/backend:/src" -v calico-ext-go:/go -v calico-ext-gocache:/root/.cache/go-build \
  -e CGO_ENABLED=0 -w /src golang:1.26-alpine go "$@"
