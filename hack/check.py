#!/usr/bin/env python3
"""End-to-end check of the local environment, through Argo CD's proxy.

Creates the demo user's password (dev / calico-demo, local cluster only), then
checks the links of the demo traffic and that RBAC holds. Needs a port-forward
to argocd-server; used by hack/check.sh.

    python hack/check.py http://localhost:18080 <admin password> [file]

With a file name, writes every suggested policy to it, for hack/check.sh to
validate against the cluster's API server.
"""
import json
import sys
import urllib.error
import urllib.request

BASE, ADMIN_PASSWORD = sys.argv[1], sys.argv[2]
DEV_PASSWORD = "calico-demo"
failed = False


def call(method, path, token=None, body=None, app=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Cookie"] = "argocd.token=" + token
    if app:
        headers["Argocd-Application-Name"] = "argocd:" + app
        headers["Argocd-Project-Name"] = "default"
    req = urllib.request.Request(BASE + path, method=method, headers=headers, data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def login(user, password):
    status, body = call("POST", "/api/v1/session", body={"username": user, "password": password})
    if status != 200:
        sys.exit(f"login {user}: {status} {body}")
    return body["token"]


def check(name, ok, detail=""):
    global failed
    failed = failed or not ok
    print(("ok    " if ok else "FAIL  ") + name + (f"   {detail}" if detail and not ok else ""))


def node(e):
    return e.get("namespace") or e["type"]


admin = login("admin", ADMIN_PASSWORD)
call("PUT", "/api/v1/account/password", admin, {"name": "dev", "currentPassword": ADMIN_PASSWORD, "newPassword": DEV_PASSWORD})
dev = login("dev", DEV_PASSWORD)

MAP = "/extensions/calico/api/v1/map?window=5m"
CLUSTER = "/extensions/calico-cluster/api/v1/map?window=5m"

status, full = call("GET", CLUSTER, admin, app="web")
check("admin reads the cluster map", status == 200, f"{status} {full}")
if status != 200:
    sys.exit(1)


def links(frm, to, port):
    return [l for l in full["links"] if node(l["from"]) == frm and node(l["to"]) == to and l["port"] == port]


def totals(frm, to, port):
    found = links(frm, to, port)
    return tuple(sum(l[k] for l in found) for k in ("allowed", "denied", "wouldDeny"))


for frm, to, port, want in [
    ("web", "api", 9898, "allowed"),
    ("web", "public", 80, "allowed"),
    ("api", "db", 6379, "allowed"),
    ("api", "payments", 9898, "allowed"),
    ("payments", "public", 80, "allowed"),
    ("monitoring", "payments", 9898, "allowed"),
    ("legacy", "db", 6379, "denied at ingress"),
    ("payments", "api", 9898, "denied at egress"),
    ("legacy", "api", 9898, "staged"),
    ("monitoring", "api", 9898, "staged"),
]:
    allowed, denied, would = totals(frm, to, port)
    if want.startswith("denied"):
        at = {d for l in links(frm, to, port) for d in l.get("deniedAt", [])}
        ok = denied > 0 and allowed == 0 and at == {want.split()[-1]}
    else:
        ok = allowed > 0 and denied == 0 and (would > 0) == (want == "staged")
    check(f"{frm} -> {to}:{port} is {want}", ok, f"allowed={allowed} denied={denied} wouldDeny={would}")

status, body = call("GET", MAP, dev, app="web")
check("dev reads the map of web", status == 200, f"{status} {body}")
if status == 200:
    check("  and only links that touch web", bool(body["links"]) and all("web" in (node(l["from"]), node(l["to"])) for l in body["links"]))
for name, path, app in [("the map of payments", MAP, "payments"), ("the cluster map", CLUSTER, "web")]:
    status, body = call("GET", path, dev, app=app)
    check(f"dev may not read {name}", status in (401, 403), f"{status} {body}")

# --- policies against traffic
ACCESS = "/extensions/calico/api/v1/access?window=5m"
CLUSTER_ACCESS = "/extensions/calico-cluster/api/v1/access?window=5m"
SUGGEST = "/extensions/calico-cluster/api/v1/suggest?window=5m"

status, full = call("GET", CLUSTER_ACCESS, admin, app="web")
check("admin reads the cluster's access", status == 200, f"{status} {full}")
if status != 200:
    sys.exit(1)
check("every policy could be analysed", not full.get("notes"), full.get("notes"))
closed = [(r["workload"], u["name"]) for r in full["incoming"] for u in r["users"] if u.get("closed")]
check("no traffic that the analysis says is impossible", not closed, closed)


def row(ns, workload, port):
    return next(r for r in full["incoming"] if (r["namespace"], r["workload"], r["port"]) == (ns, workload, port))


def policy(ns, name):
    return next(p for p in full["policies"] if (p.get("namespace"), p["name"]) == (ns, name))


redis = row("db", "redis", 6379)
may = [(p["namespace"], sorted(p["workloads"])) for p in redis["peers"]]
check("db is open to the two workloads of api, one of which uses it", may == [("api", ["api", "worker"])] and redis["unused"] == 1, redis)
check("api is open to any pod", row("api", "api", 9898)["policies"] == [] and row("api", "api", 9898)["unused"] > 0)
for ns, name, dir_, hits in [("db", "redis-from-api", "ingress", [True, False]), ("payments", "settlement-egress", "egress", [True, True])]:
    p = policy(ns, name)
    check(f"{name}: rules used {hits}, and the rest denied", [r["hits"] > 0 for r in p["rules"]] == hits and p["unmatched"][dir_] > 0, p)
check("the staged policy on api would deny legacy and monitoring", {l["from"]["namespace"] for l in policy("api", "api-from-web-only")["wouldDeny"]} == {"legacy", "monitoring"})
p = policy("web", "web-from-monitoring")
check("the staged policy on web would deny nothing", not p.get("wouldDeny") and p["rules"][0]["hits"] > 0, p)

suggested = []
for r in full["outgoing"]:
    status, body = call("GET", f"{SUGGEST}&namespace={r['namespace']}&workload={r['workload']}", admin, app="web")
    if status != 200 or len(body["suggestions"]) != 2:
        check(f"suggestion for {r['workload']}", False, body)
        continue
    suggested += [s[k] for s in body["suggestions"] for k in ("staged", "enforced")]
check("a suggestion for every workload", len(suggested) == 4 * len(full["outgoing"]))
if len(sys.argv) > 3:
    with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as f:
        f.write("---\n".join(suggested))

status, body = call("GET", ACCESS, dev, app="web")
check("dev reads the access of web, and only that", status == 200 and {r["namespace"] for r in body["incoming"] + body["outgoing"]} == {"web"} and "pairs" not in body, f"{status} {body}")
check("  without names of namespaces that had no traffic with it", "legacy" not in json.dumps(body) and "argocd" not in json.dumps(body))
for name, path, app in [
    ("the access of payments", ACCESS, "payments"),
    ("the cluster's access", CLUSTER_ACCESS, "web"),
    ("a suggestion for another namespace", SUGGEST.replace("calico-cluster", "calico") + "&namespace=db&workload=redis", "web"),
]:
    status, body = call("GET", path, dev, app=app)
    check(f"dev may not read {name}", status in (401, 403), f"{status} {body}")

# --- the second cluster (hack/edge.sh), if there is one
_, body = call("GET", "/api/v1/clusters", admin)
registered = {c["name"] for c in body["items"]}
if "edge" in registered:
    status, edge = call("GET", CLUSTER, admin, app="web-edge")
    check("admin reads the edge cluster's map", status == 200 and edge["cluster"] == "edge", f"{status} {edge}")
    if status == 200:
        seen = {(node(l["from"]), node(l["to"]), l["port"], "denied" if l["denied"] else "allowed") for l in edge["links"]}
        for want in [("sensors", "web", 9898, "allowed"), ("sensors", "public", 80, "allowed"), ("web", "vault", 6379, "allowed"), ("sensors", "vault", 6379, "denied")]:
            check(f"  edge: {want[0]} -> {want[1]}:{want[2]} is {want[3]}", want in seen, seen)
        names = {node(e) for l in edge["links"] for e in (l["from"], l["to"])}
        check("  edge: nothing of the first cluster", not names & {"api", "payments", "legacy", "monitoring", "db"}, names)
    status, body = call("GET", CLUSTER, admin, app="web")
    names = {node(e) for l in body["links"] for e in (l["from"], l["to"])}
    check("the first cluster's map has nothing of edge", body["cluster"] == "in-cluster" and not names & {"sensors", "vault"}, names)
    status, body = call("GET", MAP, admin, app="web-edge")
    check("web on edge is not web on the first cluster", {l["from"].get("name") for l in body["links"] if l["from"].get("namespace") == "web"} == {"sync"}, body)
    status, body = call("GET", CLUSTER_ACCESS, admin, app="web-edge")
    ok = status == 200 and any(r["workload"] == "store" and r["policies"] == ["vault/store-from-web"] for r in body["incoming"])
    check("the edge cluster's policies are compared with its own traffic", ok and "legacy" not in json.dumps(body), f"{status} {body}")
    status, body = call("GET", CLUSTER_ACCESS.replace("access", "suggest") + "&namespace=vault&workload=store", admin, app="web-edge")
    check("suggestions on edge permit web/sync", status == 200 and 'app: "sync"' in body["suggestions"][0]["staged"], body)
    for path in (MAP, CLUSTER):
        status, body = call("GET", path, dev, app="web-edge")
        check("dev may not read the edge cluster", status in (401, 403), f"{status} {body}")

# --- the cluster with Cilium (hack/cilium.sh), if there is one
if "cilium" in registered:
    status, body = call("GET", CLUSTER, admin, app="catalog")
    check("admin reads the Cilium cluster's map", status == 200 and body["cni"] == "cilium", f"{status} {body}")
    if status == 200:
        seen = {(node(l["from"]), node(l["to"]), l["port"], "denied" if l["denied"] else "allowed"): l for l in body["links"]}
        for want in [("storefront", "catalog", 9898, "allowed"), ("storefront", "public", 80, "allowed"), ("catalog", "orders", 6379, "allowed"), ("scanner", "catalog", 9898, "denied"), ("storefront", "orders", 6379, "denied")]:
            check(f"  cilium: {want[0]} -> {want[1]}:{want[2]} is {want[3]}", want in seen and (want[3] == "allowed" or seen[want]["allowed"] == 0), list(seen))
        by = lambda k: [(p["name"], p.get("implicit", False)) for p in seen[k]["policies"] if p["action"] == "deny"]
        check("  cilium: denied by the rule that says so", by(("scanner", "catalog", 9898, "denied")) == [("no-scanners", False)], seen)
        check("  cilium: denied because no rule allows it", by(("storefront", "orders", 6379, "denied")) == [("queue-from-catalog", True)], seen)
        check("  cilium: the internet address has its name", seen[("storefront", "public", 80, "allowed")].get("domains") == ["example.com"], seen)
    status, body = call("GET", CLUSTER_ACCESS, admin, app="catalog")
    rules = {p["name"]: [r["hits"] > 0 for r in p["rules"]] for p in body["policies"]} if status == 200 else {}
    check("cilium: web-egress uses all rules but the address range", rules.get("web-egress") == [True, True, True, False], f"{status} {rules}")
    queue = [r for r in body["incoming"] if r["workload"] == "queue"] if status == 200 else []
    check("cilium: two workloads may connect to queue, one does", [(r["allowed"], r["unused"]) for r in queue] == [(2, 1)], queue)
    check("cilium: no traffic that the analysis says is impossible", status == 200 and not [u for r in body["incoming"] for u in r["users"] if u.get("closed")], body)
    status, body = call("GET", MAP, dev, app="catalog")
    check("dev may not read the Cilium cluster", status in (401, 403), f"{status} {body}")

sys.exit(1 if failed else 0)
