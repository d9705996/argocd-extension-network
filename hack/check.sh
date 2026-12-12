#!/usr/bin/env bash
# End-to-end check of the local environment (see hack/check.py).
source "$(dirname "$0")/common.sh"
PORT="${PORT:-18080}"
k -n "$NS" port-forward svc/argocd-server "$PORT:80" >/dev/null &
PF=$!
# On Windows kubectl can be a shim: stop the process it started as well.
stop() {
  if [ -r "/proc/$PF/winpid" ] && command -v taskkill >/dev/null; then
    taskkill //F //T //PID "$(cat "/proc/$PF/winpid")" >/dev/null 2>&1 || true
  fi
  kill $PF 2>/dev/null || true
}
trap stop EXIT
for _ in $(seq 1 30); do curl -s -o /dev/null "http://localhost:$PORT/healthz" && break; sleep 1; done
PYTHON="$(command -v python3 || command -v python)"
"$PYTHON" "$(dirname "$0")/check.py" "http://localhost:$PORT" \
  "$(k -n "$NS" get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d)" "$ROOT/.cache/suggested.yaml"

log "Validating the suggested policies (dry run)"
k apply --dry-run=server -f - <"$ROOT/.cache/suggested.yaml" | awk '{print $NF}' | sort | uniq -c
