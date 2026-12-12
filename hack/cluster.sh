#!/usr/bin/env bash
# minikube without a CNI + Calico (Tigera operator) with Goldmane and Whisker.
source "$(dirname "$0")/common.sh"

if ! minikube -p "$PROFILE" status >/dev/null 2>&1; then
  log "Starting minikube profile '$PROFILE' (current kubectl context is left unchanged)"
  minikube start -p "$PROFILE" --driver=docker --network-plugin=cni --cni=false \
    --cpus="${CPUS:-4}" --memory="${MEMORY:-3500}" --keep-context --wait=apiserver
fi

log "Installing Calico $CALICO_VERSION (Tigera operator, Goldmane, Whisker)"
# Since Calico 3.32 the CRDs are a chart of their own, too large for a Helm
# release secret: render it and apply it server side.
helm template calico-crds crd.projectcalico.org.v1 --repo https://docs.tigera.io/calico/charts \
  --version "$CALICO_VERSION" | k apply --server-side --force-conflicts -f - >/dev/null
k wait --for=condition=Established crd/installations.operator.tigera.io crd/goldmanes.operator.tigera.io --timeout=60s
h upgrade --install calico tigera-operator --repo https://docs.tigera.io/calico/charts \
  --version "$CALICO_VERSION" -n tigera-operator --create-namespace \
  -f "$ROOT/deploy/local/calico-values.yaml" --timeout 10m

log "Waiting for Calico and Goldmane"
for _ in $(seq 1 120); do
  k -n calico-system get deploy goldmane >/dev/null 2>&1 && break
  sleep 5
done
k wait --for=condition=Ready node --all --timeout=600s
k -n calico-system rollout status deploy/goldmane --timeout=600s
