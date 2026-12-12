#!/usr/bin/env bash
# Optional: a second local cluster, "edge", with its own Calico and traffic, and
# no Argo CD. Registers it in the main cluster's Argo CD and turns on remote
# clusters in the backend. Needs about 2 GB of memory. Safe to rerun, and to be
# rerun when minikube gave the cluster another address.
source "$(dirname "$0")/common.sh"
EDGE="$PROFILE-edge"
e() { kubectl --context "$EDGE" "$@"; }

PROFILE="$EDGE" CPUS=2 MEMORY=2000 "$ROOT/hack/cluster.sh"
# Pods that started before Calico was ready have no Calico network.
e -n kube-system rollout restart deploy/coredns
e -n kube-system rollout status deploy/coredns --timeout=180s
e -n calico-system rollout status deploy/calico-apiserver --timeout=300s

log "Demo traffic and policies on $EDGE"
e apply -f "$ROOT/deploy/local/demo/edge-traffic.yaml"

# LOCAL DEMO ONLY: a cluster-admin token, as `argocd cluster add` creates.
log "Service account for Argo CD on $EDGE"
e -n kube-system create serviceaccount argocd-manager --dry-run=client -o yaml | e apply -f -
e create clusterrolebinding argocd-manager --clusterrole=cluster-admin --serviceaccount=kube-system:argocd-manager \
  --dry-run=client -o yaml | e apply -f -
e apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: argocd-manager-token
  namespace: kube-system
  annotations:
    kubernetes.io/service-account.name: argocd-manager
type: kubernetes.io/service-account-token
EOF
TOKEN=""
for _ in $(seq 1 20); do
  TOKEN="$(e -n kube-system get secret argocd-manager-token -o jsonpath='{.data.token}' | base64 -d)"
  [ -n "$TOKEN" ] && break
  sleep 1
done
CA="$(e -n kube-system get secret argocd-manager-token -o jsonpath='{.data.ca\.crt}')"
SERVER="https://$(minikube -p "$EDGE" ip):8443"

log "Registering the cluster in Argo CD as \"edge\" ($SERVER)"
k apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: cluster-edge
  namespace: $NS
  labels:
    argocd.argoproj.io/secret-type: cluster
type: Opaque
stringData:
  name: edge
  server: $SERVER
  config: |
    {"bearerToken": "$TOKEN", "tlsClientConfig": {"caData": "$CA"}}
EOF
k apply -f "$ROOT/deploy/local/demo/edge-applications.yaml"

log "Turning on remote clusters in the backend"
k apply -f "$ROOT/deploy/remote-clusters.yaml"
k -n "$NS" set env deploy/calico-argocd-backend REMOTE_CLUSTERS=true
k -n "$NS" rollout status deploy/calico-argocd-backend --timeout=120s
