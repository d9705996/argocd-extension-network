# Registers a second local cluster in the main cluster's Argo CD, and turns on
# remote clusters in the backend. Source after common.sh.
#
#   register_cluster <minikube profile> <name in Argo CD> <applications.yaml>
register_cluster() {
local ctx="$1" name="$2" apps="$3"
r() { kubectl --context "$ctx" "$@"; }

# LOCAL DEMO ONLY: a cluster-admin token, as `argocd cluster add` creates.
log "Service account for Argo CD on $ctx"
r -n kube-system create serviceaccount argocd-manager --dry-run=client -o yaml | r apply -f -
r create clusterrolebinding argocd-manager --clusterrole=cluster-admin --serviceaccount=kube-system:argocd-manager \
  --dry-run=client -o yaml | r apply -f -
r apply -f - <<EOF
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
  TOKEN="$(r -n kube-system get secret argocd-manager-token -o jsonpath='{.data.token}' | base64 -d)"
  [ -n "$TOKEN" ] && break
  sleep 1
done
CA="$(r -n kube-system get secret argocd-manager-token -o jsonpath='{.data.ca\.crt}')"
SERVER="https://$(minikube -p "$ctx" ip):8443"

log "Registering the cluster in Argo CD as \"$name\" ($SERVER)"
# A stopped demo cluster's address goes to the next one that starts. Two
# clusters with one address confuse Argo CD, so the old entry has to go.
for other in edge cilium; do
  [ "$other" = "$name" ] && continue
  if [ "$(k -n "$NS" get secret "cluster-$other" -o jsonpath='{.data.server}' 2>/dev/null | base64 -d)" = "$SERVER" ]; then
    log "Removing the entry of \"$other\", which had this address: rerun its script to bring it back"
    k -n "$NS" delete secret "cluster-$other"
  fi
done
k apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: cluster-$name
  namespace: $NS
  labels:
    argocd.argoproj.io/secret-type: cluster
type: Opaque
stringData:
  name: $name
  server: $SERVER
  config: |
    {"bearerToken": "$TOKEN", "tlsClientConfig": {"caData": "$CA"}}
EOF
k apply -f "$apps"

log "Turning on remote clusters in the backend"
k apply -f "$ROOT/deploy/remote-clusters.yaml"
k -n "$NS" set env deploy/calico-argocd-backend REMOTE_CLUSTERS=true
k -n "$NS" rollout status deploy/calico-argocd-backend --timeout=120s
}
