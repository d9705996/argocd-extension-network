#!/usr/bin/env bash
# Build the UI bundle and reload it into argocd-server.
source "$(dirname "$0")/common.sh"

log "Building UI bundle"
(cd "$ROOT/ui" && { [ -d node_modules ] || npm install --no-fund --no-audit; } && npm run build)

log "Updating ConfigMap calico-argocd-extension-ui"
k create namespace "$NS" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n "$NS" create configmap calico-argocd-extension-ui \
  --from-file=extension-calico.js="$ROOT/ui/dist/resources/calico/extension-calico.js" \
  --dry-run=client -o yaml | k apply -f -

if k -n "$NS" get deploy argocd-server >/dev/null 2>&1; then
  log "Restarting argocd-server so its init container copies the new bundle"
  k -n "$NS" rollout restart deploy/argocd-server
  k -n "$NS" rollout status deploy/argocd-server --timeout=180s
  echo "Reload the Argo CD page in your browser (hard refresh)."
fi
