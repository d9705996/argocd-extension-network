#!/usr/bin/env bash
# Regenerate the Go code of Goldmane's API (backend/internal/goldmane/proto) and
# of Hubble's (backend/internal/hubble/proto, from Cilium's api/v1), in a
# container: no local Go or protoc needed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export MSYS_NO_PATHCONV=1
HOST="$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))"
docker run --rm -v "$HOST/backend:/src" -v calico-ext-go:/go -w /src golang:1.26-alpine sh -ec '
  apk add -q --no-cache protoc protobuf-dev
  go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6
  go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
  cd internal/goldmane/proto
  protoc --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative \
    --go_opt=Mapi.proto=./proto --go-grpc_opt=Mapi.proto=./proto api.proto
  cd ../../hubble/proto
  P=github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble/proto
  M=""
  for f in flow observer relay; do M="$M --go_opt=M$f/$f.proto=$P/$f --go-grpc_opt=M$f/$f.proto=$P/$f"; done
  protoc -I . --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative $M \
    flow/flow.proto observer/observer.proto relay/relay.proto'
