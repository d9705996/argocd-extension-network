#!/usr/bin/env bash
# Optional: a second local cluster, "edge", with its own Calico and traffic, and
# no Argo CD. Registers it in the main cluster's Argo CD and turns on remote
# clusters in the backend. Needs about 2 GB of memory. Safe to rerun, and to be
# rerun when minikube gave the cluster another address.
source "$(dirname "$0")/common.sh"
source "$ROOT/hack/remote.sh"
EDGE="$PROFILE-edge"
e() { kubectl --context "$EDGE" "$@"; }

PROFILE="$EDGE" CPUS=2 MEMORY=2000 "$ROOT/hack/cluster.sh"
# Pods that started before Calico was ready have no Calico network.
e -n kube-system rollout restart deploy/coredns
e -n kube-system rollout status deploy/coredns --timeout=180s
e -n calico-system rollout status deploy/calico-apiserver --timeout=300s

log "Demo traffic and policies on $EDGE"
e apply -f "$ROOT/deploy/local/demo/edge-traffic.yaml"

register_cluster "$EDGE" edge "$ROOT/deploy/local/demo/edge-applications.yaml"
