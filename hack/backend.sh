#!/usr/bin/env bash
# Build the backend image inside minikube and (re)deploy it.
source "$(dirname "$0")/common.sh"

log "Building backend image inside minikube (runs go vet + tests)"
minikube -p "$PROFILE" image build -t calico-argocd-backend:dev "$ROOT/backend"

log "Deploying backend"
k apply -f "$ROOT/deploy/backend.yaml" -f "$ROOT/deploy/calico.yaml"
# deploy/backend.yaml points at the released image; use the local build.
k -n "$NS" set image deploy/calico-argocd-backend backend=calico-argocd-backend:dev
k -n "$NS" rollout restart deploy/calico-argocd-backend
k -n "$NS" rollout status deploy/calico-argocd-backend --timeout=120s
