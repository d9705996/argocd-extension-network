#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../ui"
npm run typecheck
npm run package
cd dist
tar -tf extension-calico.tar | grep -Fx 'resources/calico/extension-calico.js'
# The Argo CD installer expects the bare archive name, not a path or a * marker.
sha256sum extension-calico.tar > checksums.txt
sha256sum -c checksums.txt
