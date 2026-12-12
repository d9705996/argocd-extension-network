#!/usr/bin/env bash
# Build the release artifacts: UI bundle + checksums, backend image.
#   bash hack/release.sh v0.1.0 [--push]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:?usage: release.sh <version> [--push]}"
PUSH="${2:-}"
IMAGE="ghcr.io/kazmkorkmaz/argocd-extension-network/backend"

echo "==> UI bundle"
(cd "$ROOT/ui" && npm ci --no-fund --no-audit && npm run typecheck && npm run package)
# "<sha256>  <file>": argocd-extension-installer matches the name exactly
# (no "*" binary marker, which sha256sum adds on Windows).
(cd "$ROOT/ui/dist" && printf '%s  %s
' "$(sha256sum < extension-calico.tar | cut -d' ' -f1)" extension-calico.tar > checksums.txt && cat checksums.txt)

echo "==> Backend image $IMAGE:$VERSION (runs the tests)"
if [ "$PUSH" = "--push" ]; then
  docker buildx build --platform linux/amd64,linux/arm64 \
    -t "$IMAGE:$VERSION" -t "$IMAGE:latest" --push "$ROOT/backend"
else
  docker build -t "$IMAGE:$VERSION" "$ROOT/backend"
fi

echo "Artifacts: ui/dist/extension-calico.tar ui/dist/checksums.txt, image $IMAGE:$VERSION"
