# argocd-extension-network

Which namespaces talk to each other, what leaves the cluster, what gets denied, and **what is permitted but never used**: the traffic that Calico or Cilium saw, compared with your network policies, inside the Argo CD UI.

> Supports [Calico](#requirements), [Cilium](#cilium) and [GKE Dataplane V2](#gke-dataplane-v2). Community project, not affiliated with the Argo, Calico or Cilium projects.

![Network map](docs/screenshots/map.png)

## What it shows

- **"Network" page** in the left navigation, for a whole cluster. With [several clusters](#other-clusters), choose one at the top:
  - *Map:* one box per namespace, one arrow per pair. Solid gray is allowed, dashed red is denied, dotted amber is allowed now but would be denied. An open lock marks namespaces where some pods accept traffic without any ingress policy.
  - *Matrix:* who reaches whom as a table. The page starts with it above 25 boxes, where a map is a tangle; select a name to see only that namespace's map.
  - *Connections:* every connection by workload, with port, Service, counts, data and **the policy that decided**.
  - *Access:* for every port of every workload, who may connect, who did, and who never used it; and for every workload, what it may reach and whether it uses the internet. Opens to a **suggested policy** that permits only the traffic that was seen.
  - *Policies:* every policy with the connections each of its rules matched, so left-over rules stand out; and for staged policies, what they would deny, or that they would deny nothing.
  - Filters for the result, 5 minutes to 24 hours, and free text (namespace, workload, port, policy). Traffic of system namespaces, the nodes and the Kubernetes API is hidden by default, unless it is denied.
- **"Network" application view** and **status panel item** on every application: the same for the application's namespace.
- **"Network" tab** on Deployments, StatefulSets, DaemonSets, Rollouts and Pods.

| Why is it denied? | Application view |
| --- | --- |
| ![Denied connection](docs/screenshots/denied.png) | ![Application view](docs/screenshots/application-view.png) |
| **Access, with a suggested policy** | **Policies** |
| ![Access](docs/screenshots/access.png) | ![Policies](docs/screenshots/policies.png) |
| **Matrix, with permitted but unused access** | **Dark theme** |
| ![Matrix](docs/screenshots/matrix.png) | ![Dark theme](docs/screenshots/map-dark.png) |

### How to read it

- **The map shows traffic that happened, not what is permitted.** For that, see Access, or "Permitted but unused" in the matrix.
- **"Never used" is only as good as the window.** It is 24 hours at most, and nothing from before the last restart of Goldmane (Calico) or of the extension's backend (Cilium); the page says when its data starts. A monthly job looks unused.
- **Denied at ingress / egress:** which end dropped it. Calico and Cilium report a connection at both ends, and one that the destination drops is *allowed* in the source's report. The backend reads both.
- **Would be denied** has these causes, told apart in the "Decided by" column: a [staged policy](https://docs.tigera.io/calico/latest/network-policy/staged-network-policies) that would deny it once enforced, or an enforced policy that is newer than the connection, which then breaks when it reconnects. On Cilium: a policy in audit mode.
- **Allowed, but no reply:** no policy stops it, yet nothing came back. Typically a Service without ready pods. With Calico these show as "Private network", because it only sees the Service's address.
- **Private network / Internet:** addresses outside the cluster. Calico's flow logs say no more than that. Cilium adds the DNS name for pods whose policy has a `dns` rule.

### From open to closed

1. In *Access*, open a port that accepts any pod and choose "Suggest a policy". Read it: it permits everything that was seen, wanted or not, and lists what it had to leave out.
2. Commit the *staged* version to the application's repository. It blocks nothing.
3. Watch it in *Policies*. "Would deny" lists connections it lacks a rule for.
4. When it would deny nothing over a window that covers your rarest jobs, commit the *enforced* version in its place.

The extension never changes a policy itself.

On Cilium there are no staged policies: instead of steps 2 to 4, commit the policy, put the pods in [policy audit mode](https://docs.cilium.io/en/stable/security/policy-creation/), and leave audit mode once "Would be denied" stays empty.

### How access is calculated

The backend evaluates Kubernetes NetworkPolicies, [Cilium's policies](#cilium), and Calico's NetworkPolicies and GlobalNetworkPolicies, with tiers, order, `Pass`, network sets, named ports and service accounts, for every pair of workloads and every known port (declared by a container, targeted by a Service, or seen in traffic). Both ends count: the source's egress and the destination's ingress policies. One pod stands for all pods of a workload.

- Not evaluated: ClusterNetworkPolicy, HTTP matches, source ports, and Calico rules that narrow down the policy's own pods. The page says so when the cluster has them.
- Pods on the host's network are left out, since pod policies don't apply to them, as are connections from a pod's own node (probes, `kubectl port-forward`), which are always permitted.
- "From outside: permitted" is about policies only. Something must also expose the workload.
- Rules are counted by their position. After reordering a policy's rules, counts are mixed up until the window has passed.

## How it works

```
browser ──► argocd-server ──(proxy extension, RBAC checked)──► calico-argocd-backend ──► Goldmane or Hubble Relay
            /extensions/calico/api/v1/map                        :8080 one namespace       (gRPC, mTLS)
            /extensions/calico-cluster/api/v1/map                :8081 whole cluster
                                        .../access, .../suggest      └──► Kubernetes API (policies, pods)
```

[Goldmane](https://docs.tigera.io/calico/latest/observability/flow-logs-api) is Calico's flow log API (tech preview as of writing). It keeps 24 hours in memory. The backend asks it at most once per window every 15 seconds, and reads policies and pods at most every 30 seconds, however many users and applications are looking.

### Cilium

![A cluster with Cilium](docs/screenshots/cilium.png)

Whether a cluster runs Calico or Cilium is found out by itself: Goldmane's pods are looked for first, then Hubble Relay's.

- **Hubble keeps no history**, only the last few thousand events per node. So the backend follows Hubble Relay all the time and sums up 24 hours in its own memory: from its start for its own cluster, and from the first visit for others. A restart of the backend starts over with what Hubble still has.
- Evaluated are NetworkPolicy, CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy, with deny rules, `enableDefaultDeny`, entities, CIDR groups, `toFQDNs`, `toServices`, named ports and port ranges. Layer 7 rules, ICMP rules, policies for nodes and ClusterMesh are not.
- Cilium reports the policy that decided, but not the rule, and no policy at all if no rule matched. Both are worked out from today's policies, also for older traffic.
- Suggestions are CiliumNetworkPolicies, because a plain NetworkPolicy can't permit the Kubernetes API or a DNS name there.
- There are no byte counts.
- At most 20,000 different connections are kept per time slice (1 to 30 minutes). Above that, the page says that traffic is missing.

## Requirements

- **With Calico:** installed by the Tigera operator or its Helm chart, with Goldmane enabled (the default for new installations; after an upgrade from 3.29 or earlier, [enable it](https://docs.tigera.io/calico/latest/observability/enable-whisker)).
- **With Cilium:** Hubble Relay (`hubble.relay.enabled=true` in Cilium's Helm values). Its server must not require TLS (`hubble.relay.tls.server.enabled=false`, the default).
- Tested with Calico v3.33.1, Cilium v1.20.5 and Argo CD v3.6. Other versions may work but are untested.
- For applications on other clusters, the same there, and see [Other clusters](#other-clusters).

### GKE Dataplane V2

Enable [GKE flow observability](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/observe-your-traffic). The backend recognizes the managed Hubble Relay in `gke-managed-dpv2-observability` and connects over mutual TLS on service port 443 (pod port 4245 when forwarding through a remote API server). It verifies the relay's DNS name and uses only the CA and client key pair from `hubble-relay-client-certs`, reread on reconnect.

`HUBBLE_ADDR` overrides the local relay address, for example when using a port-forward. The verified relay DNS name does not change.

Use [`deploy/gke-dataplane-v2.yaml`](deploy/gke-dataplane-v2.yaml) in place of `calico.yaml` in the base deployment. It grants `get` on that one Secret, not `list` or `get` on the relay's server keys. For a remote cluster, grant that named permission to the extension's remote identity in the relay namespace as well as the usual read and port-forward permissions. This does not require exposing the relay through a public endpoint.

GKE shows Hubble traffic and evaluates Kubernetes NetworkPolicies only. Policy suggestions and analysis of GKE-specific policy types are not supported. The same in-memory history limits as Cilium apply.

## Installation

The deployment examples target release `v0.2.1`. After publishing that release, its backend image is available from GHCR and its UI archive and checksum from [GitHub Releases](https://github.com/d9705996/argocd-extension-network/releases).

1. **Backend:** set your image in `deploy/kustomization.yaml` and select the plugin-specific manifest for Argo CD's own cluster; then `kubectl apply -k deploy`.
2. **Argo CD:** merge [`deploy/argocd-values.yaml`](deploy/argocd-values.yaml) into your Helm values.
3. **RBAC:** decide who may see the whole cluster:

```csv
p, role:admin, extensions, invoke, calico, allow
p, role:admin, extensions, invoke, calico-cluster, allow
p, role:developer, extensions, invoke, calico, allow
```

Without `calico-cluster`, the Network page combines the maps of the user's own applications. Don't grant `extensions, invoke, *` to everyone: it includes the cluster map.

### Publishing a release

1. Run **Prepare release** from the default branch with a tag such as `v1.2.3` or `v1.2.3-rc.1`. It opens the version bump PR and dispatches CI for that branch. GitHub Actions must be allowed to create pull requests in the repository settings. If the references already match the tag, there is no version bump PR to merge.
2. Push that tag on the merged commit. **CI** runs verification before publishing, and refuses to publish if the tag does not match the deployment and UI versions. If publication fails after a draft was created, rerun the failed job to refresh the draft's assets and retry. Published releases are not overwritten.
3. Check that the release contains `extension-calico.tar` and `checksums.txt`, and that `ghcr.io/d9705996/argocd-extension-network/backend` has the matching tag for `linux/amd64` and `linux/arm64`. Prereleases do not change `latest`.

## Other clusters

![Cluster selector](docs/screenshots/second-cluster.png)

Clusters registered in Argo CD can be shown as well. Remote support is off by default.

To avoid access to Argo CD Secrets, set `CLUSTER_CONFIGMAP_NAMESPACE` to a namespace containing ConfigMaps labelled `keda.argocd-extension.io/cluster=true`. Each ConfigMap provides `name`, `server` and Argo CD-compatible `config` fields. Grant the backend only `list` access to these ConfigMaps, restrict who can write them, and use its own cloud workload identity with an appropriate credential plugin. The image includes `argocd-k8s-auth`. Set `REMOTE_CLUSTERS=true` and restrict `ALLOWED_EXEC_COMMANDS` to the required plugin.

Alternatively, if `CLUSTER_CONFIGMAP_NAMESPACE` is unset, the backend uses the credentials in Argo CD's cluster Secrets:

```bash
kubectl apply -f deploy/remote-clusters.yaml   # may list Secrets in the argocd namespace
kubectl -n argocd set env deploy/calico-argocd-backend REMOTE_CLUSTERS=true
```

- Nothing is installed on the other cluster, and Goldmane or Hubble Relay stays internal: the backend reaches it through the cluster's API server, as `kubectl port-forward` does. An application's views show the cluster it is deployed to; the Network page has a selector.
- If Argo CD's credentials there are not cluster-admin, they must permit what `deploy/backend.yaml` grants the backend at home (except Applications), and `get` and `create` on `pods/portforward` in the namespace of Goldmane (`calico-system`) or Hubble Relay (usually `kube-system`).
- Bearer tokens, basic auth and client certificates work as they are. The image includes `argocd-k8s-auth`; other credential plugins must be added to it. Its service account needs the cloud identity. `ALLOWED_EXEC_COMMANDS` limits which may run. This part is covered by unit tests only.
- Clusters are shown one at a time. Traffic between two of them appears in each as "Private network" or "Internet", since neither flow log knows the other side.
- `calico-cluster` is one permission for all clusters: whoever has it sees every cluster on which they can see an application.

## Security model

Argo CD checks `get` on the application, `invoke` on the extension, and that the project permits the application's destination, before it forwards a request. The backend then:

- serves `calico` and `calico-cluster` on separate ports, so no header or path turns one into the other;
- for `calico`, returns only links that start or end in the application's **destination namespace**, the one Argo CD checked. This includes the names of the namespaces, workloads and policies at the other end. With several teams in one namespace, each sees the traffic of all;
  In Access, other namespaces that may connect but never did are counted, not named, and the rules of cluster-wide policies are not shown;
- trusts the `Argocd-*` headers, so it must only be reachable from argocd-server. The included NetworkPolicy does that;
- reads one Secret in `calico-system`, `whisker-backend-key-pair`, as its client certificate for Goldmane. Its Role names that Secret only;
- on Cilium, reads Hubble Relay without credentials, as anything in the cluster can that policies let reach it;
- on GKE Dataplane V2, reads only the named managed Hubble client Secret to authenticate to Hubble Relay;
- lists pods, namespaces, Services, service accounts and network policies of the cluster, to compare them with the traffic. No other Secrets, and no ConfigMaps but Goldmane's CA or `cilium-config`;
- chooses the cluster by the application's destination, which Argo CD checked against the project, never by anything in the request. Each cluster has its own cache;
- in legacy Secret mode with other clusters enabled, can read all Secrets in the Argo CD namespace (RBAC can't narrow it down). It asks only for cluster secrets, and uses them only to read and to reach Goldmane or Hubble Relay;
- with `CLUSTER_CONFIGMAP_NAMESPACE` set, reads labelled cluster ConfigMaps instead of Argo CD Secrets; cluster credentials can come from the backend's own workload identity;
- writes nothing.

## Local development

Needs Docker, minikube, kubectl, helm, Node 20+ and Python 3. Go runs in a container. On Windows use Git Bash.

```bash
bash hack/up.sh            # minikube profile "calico-ext": Calico, Argo CD, the extension, demo traffic
bash hack/check.sh         # end-to-end check through Argo CD, after a minute or two of traffic
bash hack/port-forward.sh  # http://localhost:8080
bash hack/edge.sh          # optional: a second cluster, "edge", with traffic of its own (2 GB more)
bash hack/cilium.sh        # optional: a cluster with Cilium, "cilium", with traffic of its own (2 GB more)
bash hack/down.sh          # delete the profiles
```

The scripts always name the `calico-ext`, `calico-ext-edge` and `calico-ext-cilium` contexts and never change your current one. `hack/check.sh` also sets the password of the demo user `dev`, who sees only two applications.

| Path | What |
| --- | --- |
| `backend/internal/flows` | Flow logs to links: both reports combined, policies, staged results |
| `backend/internal/goldmane` | Goldmane client; `proto/` is Calico v3.33.1's API (Apache 2.0), regenerate with `hack/proto.sh` |
| `backend/internal/hubble` | Follows Hubble Relay and sums up its events; `proto/` is Cilium v1.20.5's API (Apache 2.0) |
| `backend/internal/policy` | Evaluates policies, compares them with traffic, writes suggestions |
| `backend/internal/clusters` | Detects Calico or Cilium; other clusters, from Argo CD's cluster secrets |
| `backend/internal/kube` | Small Kubernetes client, with port-forwarding over WebSocket |
| `backend/internal/server` | HTTP API and scoping |
| `backend/cmd/flowdump` | Prints raw flows, for debugging |
| `ui/src` | React UI; `layout.ts` is the map's layout, without a graph library |

`hack/backend.sh` and `hack/ui.sh` redeploy one part; `hack/go.sh test ./...` runs the Go tests.

## Limitations / next steps

- One namespace per application (its destination).
- On Calico, suggestions can't name addresses outside the cluster, because its flow logs don't. They permit the whole internet on the ports used, and leave out private addresses with a warning.
- Windows longer than 24 hours would need storing flows elsewhere.
- Not tested on a large cluster. The map's behavior with 40 namespaces was checked with generated data only.

## License

[Apache License 2.0](LICENSE).
