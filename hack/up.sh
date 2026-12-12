#!/usr/bin/env bash
# Create the whole local environment: minikube + Calico (Goldmane, Whisker) +
# Argo CD + extension + demo apps and traffic. Safe to rerun.
source "$(dirname "$0")/common.sh"

"$ROOT/hack/cluster.sh"

# Pods that started before Calico was ready have no Calico network.
k -n kube-system rollout restart deploy/coredns
k -n kube-system rollout status deploy/coredns --timeout=180s
k -n calico-system rollout status deploy/calico-apiserver --timeout=300s

# The UI ConfigMap must exist before argocd-server starts (its init container reads it).
"$ROOT/hack/ui.sh"

log "Installing Argo CD"
h upgrade --install argocd argo-cd --repo https://argoproj.github.io/argo-helm \
  $(version_flag "$ARGOCD_CHART_VERSION") \
  -n "$NS" --create-namespace -f "$ROOT/deploy/local/argocd-values.yaml" --wait --timeout 10m

"$ROOT/hack/backend.sh"

log "Applying demo traffic, policies and applications"
k apply -f "$ROOT/deploy/local/demo/traffic.yaml"
k apply -f "$ROOT/deploy/local/demo/applications.yaml"

log "Done"
echo "Check it (after a minute or two of traffic): bash hack/check.sh"
echo "Open the UI:                                 bash hack/port-forward.sh"
echo "Add a second cluster (2 GB more memory):     bash hack/edge.sh"
echo "Or one with Cilium:                          bash hack/cilium.sh"
