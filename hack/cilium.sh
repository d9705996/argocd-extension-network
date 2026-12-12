#!/usr/bin/env bash
# Optional: a local cluster, "cilium", with Cilium and Hubble instead of Calico,
# and traffic of its own. Registers it in the main cluster's Argo CD. Needs
# about 2 GB of memory: `minikube stop -p calico-ext-edge` if it gets tight.
# Safe to rerun, and to be rerun when the cluster got another address.
source "$(dirname "$0")/common.sh"
source "$ROOT/hack/remote.sh"
CILIUM="$PROFILE-cilium"
CILIUM_VERSION="${CILIUM_VERSION:-1.20.5}"

if ! minikube -p "$CILIUM" status >/dev/null 2>&1; then
  log "Starting minikube profile '$CILIUM' (current kubectl context is left unchanged)"
  minikube start -p "$CILIUM" --driver=docker --network-plugin=cni --cni=false \
    --cpus=2 --memory=2000 --keep-context --wait=apiserver
fi

log "Installing Cilium $CILIUM_VERSION with Hubble Relay"
helm --kube-context "$CILIUM" upgrade --install cilium cilium --repo https://helm.cilium.io \
  --version "$CILIUM_VERSION" -n kube-system -f "$ROOT/deploy/local/cilium-values.yaml"
kubectl --context "$CILIUM" -n kube-system rollout status ds/cilium --timeout=600s
kubectl --context "$CILIUM" -n kube-system rollout status deploy/hubble-relay --timeout=300s

log "Demo traffic and policies on $CILIUM"
kubectl --context "$CILIUM" apply -f "$ROOT/deploy/local/demo/cilium-traffic.yaml"

register_cluster "$CILIUM" cilium "$ROOT/deploy/local/demo/cilium-applications.yaml"
