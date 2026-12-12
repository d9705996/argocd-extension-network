package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

// cluster fakes the Kubernetes API: path -> items.
type cluster map[string][]string

func (c cluster) Get(_ context.Context, path string, out any) error {
	path, _, _ = strings.Cut(path, "?")
	if strings.Contains(path, "/namespaces/default/endpointslices/") {
		return json.Unmarshal([]byte(`{"endpoints":[{"addresses":["172.17.0.2"]}],"ports":[{"port":8443}]}`), out)
	}
	if strings.Contains(path, "policy.networking.k8s.io") {
		return kube.ErrNotFound
	}
	return json.Unmarshal([]byte(`{"items":[`+strings.Join(c[path], ",")+`]}`), out)
}

func podJSON(ns, app, ip string, port int) string {
	return fmt.Sprintf(`{"metadata":{"name":"%[2]s-5c767686d-x","generateName":"%[2]s-5c767686d-","namespace":"%[1]s","labels":{"app":"%[2]s","pod-template-hash":"5c767686d"}},
	"spec":{"serviceAccountName":"default","containers":[{"ports":[{"name":"main","containerPort":%[4]d}]}]},"status":{"phase":"Running","podIP":"%[3]s"}}`, ns, app, ip, port)
}

const (
	knpPath    = "/apis/networking.k8s.io/v1/networkpolicies"
	cnpPath    = calicoAPI + "networkpolicies"
	gnpPath    = calicoAPI + "globalnetworkpolicies"
	stagedPath = calicoAPI + "stagednetworkpolicies"
)

func demo(policies cluster) cluster {
	c := cluster{
		"/api/v1/namespaces": {
			`{"metadata":{"name":"web","labels":{"kubernetes.io/metadata.name":"web","team":"a"}}}`,
			`{"metadata":{"name":"api","labels":{"kubernetes.io/metadata.name":"api","team":"a"}}}`,
			`{"metadata":{"name":"db","labels":{"kubernetes.io/metadata.name":"db","team":"b"}}}`,
		},
		"/api/v1/pods": {podJSON("web", "web", "10.0.0.1", 80), podJSON("api", "api", "10.0.0.2", 8080), podJSON("api", "worker", "10.0.0.3", 9000), podJSON("db", "redis", "10.0.0.4", 6379)},
		"/api/v1/services": {
			`{"metadata":{"name":"redis","namespace":"db"},"spec":{"selector":{"app":"redis"},"ports":[{"port":1234,"targetPort":"main"},{"port":26379}]}}`,
		},
		calicoAPI + "tiers": {
			`{"metadata":{"name":"default"},"spec":{"order":1000000,"defaultAction":"Deny"}}`,
			`{"metadata":{"name":"security"},"spec":{"order":10,"defaultAction":"Pass"}}`,
		},
	}
	for k, v := range policies {
		c[k] = v
	}
	return c
}

func load(t *testing.T, c cluster) *Snapshot {
	t.Helper()
	s, err := Load(context.Background(), c, flows.Calico)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// who lists the workloads that may connect to a port.
func who(s *Snapshot, ns, name string, port int) string {
	for _, r := range s.Analyze(nil, nil).Incoming {
		if r.Namespace == ns && r.Workload == name && r.Port == port {
			if r.Allowed == r.Total {
				return "everyone"
			}
			var out []string
			for _, p := range r.Peers {
				for _, w := range p.Workloads {
					out = append(out, p.Namespace+"/"+w)
				}
			}
			return strings.Join(out, " ")
		}
	}
	return "no such port"
}

func knp(ns, name, spec string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":%q},"spec":%s}`, name, ns, spec)
}

func TestSelectors(t *testing.T) {
	l := map[string]string{"app": "web", "a/b.c": "x-1", labelNamespace: "ns"}
	for s, want := range map[string]bool{
		"": true, "all()": true, "global()": false, "!global()": true,
		"app == 'web'": true, `app == "api"`: false, "app != 'api'": true, "other != 'x'": true,
		"app in {'api', 'web'}": true, "app not in { 'web' }": false, "other not in {'x'}": true, "app in {}": false,
		"has(a/b.c)": true, "!has(other)": true, "has(other) || app=='web'": true,
		"a/b.c starts with 'x'": true, "a/b.c ends with '2'": false, "app contains 'e'": true,
		"has(other) && has(other) || has(app)": true, "has(other) && (has(other) || has(app))": false,
	} {
		sel, err := ParseSelector(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
		} else if sel(l) != want {
			t.Errorf("%q: %v, want %v", s, !want, want)
		}
	}
	for _, s := range []string{"app ==", "app == web", "has(", "(all()", "all() all()", "app in {'a'", "'x'", "foo()", "&& all()", "app == 'x"} {
		if _, err := ParseSelector(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}

func TestAccess(t *testing.T) {
	apiOnly := `{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"api"}}}],"ports":[{"port":6379}]}]}`
	for _, c := range []struct {
		name  string
		extra cluster
		want  string // who reaches db/redis:6379
	}{
		{"no policy", nil, "everyone"},
		{"kubernetes: one namespace", cluster{knpPath: {knp("db", "p", apiOnly)}}, "api/api api/worker"},
		{"kubernetes: policies add up", cluster{knpPath: {knp("db", "p", apiOnly), knp("db", "q", `{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{},"podSelector":{"matchLabels":{"app":"web"}}}]}]}`)}}, "everyone"},
		{"kubernetes: named port", cluster{knpPath: {knp("db", "p", `{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"team":"a"}}}],"ports":[{"port":"main"}]}]}`)}}, "everyone"},
		{"kubernetes: port range", cluster{knpPath: {knp("db", "p", `{"podSelector":{},"ingress":[{"ports":[{"port":6000,"endPort":6378}]}]}`)}}, ""},
		{"kubernetes: own namespace only", cluster{knpPath: {knp("db", "p", `{"podSelector":{},"ingress":[{"from":[{"podSelector":{}}]}]}`)}}, ""},
		{"kubernetes: another workload is selected", cluster{knpPath: {knp("db", "p", `{"podSelector":{"matchLabels":{"app":"x"}},"ingress":[]}`)}}, "everyone"},
		{"kubernetes: egress policy only", cluster{knpPath: {knp("db", "p", `{"podSelector":{},"policyTypes":["Egress"]}`)}}, "everyone"},
		{"source's egress denies", cluster{knpPath: {knp("api", "p", `{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Egress"],"egress":[]}`)}}, "api/worker web/web"},
		{"ipBlock covers a pod", cluster{knpPath: {knp("db", "p", `{"podSelector":{},"ingress":[{"from":[{"ipBlock":{"cidr":"10.0.0.0/24","except":["10.0.0.2/32"]}}]}]}`)}}, "api/worker web/web"},
		{"calico: order decides", cluster{cnpPath: {
			knp("db", "late-allow", `{"order":20,"selector":"all()","types":["Ingress"],"ingress":[{"action":"Allow"}]}`),
			knp("db", "early-deny", `{"order":10,"selector":"app == 'redis'","types":["Ingress"],"ingress":[{"action":"Deny","source":{"namespaceSelector":"team == 'a'","selector":"app == 'web'"}}]}`),
		}}, "api/api api/worker"},
		{"calico: a selector alone means this namespace", cluster{cnpPath: {knp("db", "p", `{"selector":"all()","ingress":[{"action":"Allow","source":{"selector":"app == 'web'"}}]}`)}}, ""},
		{"calico: protocol", cluster{cnpPath: {knp("db", "p", `{"selector":"all()","ingress":[{"action":"Allow","protocol":"UDP"},{"action":"Allow","protocol":6,"source":{"namespaceSelector":"projectcalico.org/name == 'web'"}}]}`)}}, "web/web"},
		{"tier passes when nothing matches", cluster{gnpPath: {knp("", "security.p", `{"tier":"security","selector":"all()","types":["Ingress"],"ingress":[{"action":"Deny","source":{"selector":"app == 'worker'"}}]}`)}}, "api/api web/web"},
		{"Pass skips the rest of the tier", cluster{
			gnpPath: {knp("", "security.p", `{"tier":"security","selector":"all()","types":["Ingress"],"ingress":[{"action":"Pass","source":{"selector":"app == 'api'"}},{"action":"Deny"}]}`)},
			knpPath: {knp("db", "p", apiOnly)}}, "api/api"},
		{"staged policies change nothing", cluster{stagedPath: {knp("db", "p", `{"selector":"all()","types":["Ingress"]}`)}}, "everyone"},
		{"host policies are not for pods", cluster{gnpPath: {knp("", "p", `{"selector":"all()","types":["Ingress"],"preDNAT":true,"applyOnForward":true}`)}}, "everyone"},
	} {
		if got := who(load(t, demo(c.extra)), "db", "redis", 6379); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestPortsFromServices(t *testing.T) {
	s := load(t, demo(nil))
	if got := who(s, "db", "redis", 26379); got != "everyone" {
		t.Errorf("targetPort defaults to port: %s", got)
	}
	if got := who(s, "db", "redis", 1234); got != "no such port" {
		t.Errorf("a named targetPort is the container's: %s", got)
	}
}

func TestInternet(t *testing.T) {
	for spec, want := range map[string]string{
		`{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8"]}}]}]}`:            "all",
		`{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}],"ports":[{"port":443}]}]}`:             "some",
		`{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"1.2.3.0/24"}}]}]}`:                                   "some",
		`{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]},{"to":[{"namespaceSelector":{}}]}]}`: "none",
		`{"podSelector":{},"policyTypes":["Ingress"]}`: "all",
	} {
		for _, o := range load(t, demo(cluster{knpPath: {knp("web", "p", spec)}})).Analyze(nil, nil).Outgoing {
			if o.Workload == "web" && o.Internet != want {
				t.Errorf("%s: %s, want %s", spec, o.Internet, want)
			}
		}
	}
}

func ep(ns, name string) flows.Endpoint {
	return flows.Endpoint{Type: flows.Workload, Namespace: ns, Name: name}
}

func link(from, to flows.Endpoint, port int64) flows.Link {
	return flows.Link{From: from, To: to, Port: port, Proto: "TCP", Allowed: 5, BytesRecv: 1}
}

func TestUsedAndUnused(t *testing.T) {
	s := load(t, demo(nil))
	a := s.Analyze([]flows.Link{
		link(ep("api", "api"), ep("db", "redis"), 6379),
		link(flows.Endpoint{Type: flows.Public}, ep("db", "redis"), 6379),
		link(ep("web", "web"), ep("api", "api"), 5555), // a port nobody declared
		link(ep("web", "web"), flows.Endpoint{Type: flows.Public}, 443),
		{From: ep("web", "web"), To: ep("db", "redis"), Port: 6379, Proto: "TCP", Denied: 3},
	}, nil)
	for _, r := range a.Incoming {
		if r.Workload == "redis" && r.Port == 6379 && (r.Total != 3 || r.Allowed != 3 || r.Unused != 2 || len(r.Users) != 2) {
			t.Errorf("%+v", r)
		}
	}
	if !slices.ContainsFunc(a.Incoming, func(r Incoming) bool { return r.Workload == "api" && r.Port == 5555 && r.Unused == 2 }) {
		t.Error("a port known from traffic only is missing")
	}
	for _, o := range a.Outgoing {
		if o.Workload == "web" && (o.InternetUsed != 5 || o.Reached != 1) {
			t.Errorf("%+v", o)
		}
	}
	for _, p := range a.Pairs {
		if p.From == "api" && p.To == "db" && (p.Total != 4 || p.Allowed != 4 || p.Used != 1) {
			t.Errorf("%+v", p)
		}
	}
}

// Calico numbers a Kubernetes rule's protocols alphabetically, then its peers.
func TestRuleHits(t *testing.T) {
	s := load(t, demo(cluster{knpPath: {knp("web", "p", `{"podSelector":{},"policyTypes":["Egress","Ingress"],
		"ingress":[{"ports":[{"port":80}]}],
		"egress":[{"to":[{"podSelector":{}},{"namespaceSelector":{}}],"ports":[{"port":53,"protocol":"UDP"},{"port":53,"protocol":"TCP"}]},{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}`)}}))
	hit := func(dir string, rule int, ns string) flows.Hit {
		return flows.Hit{Kind: "NetworkPolicy", Namespace: "web", Name: "p", Direction: dir, Rule: rule, Endpoint: ns}
	}
	a := s.Analyze(nil, map[flows.Hit]int64{
		hit(egress, 0, "web"): 1, hit(egress, 3, "web"): 10, hit(egress, 4, "web"): 100, hit(ingress, 0, "web"): 7,
		hit(egress, flows.Implicit, "web"): 3, hit(egress, 9, "web"): 1000,
	})
	r := a.Policies[0]
	if len(r.Rules) != 3 || r.Rules[0].Hits != 7 || r.Rules[1].Hits != 11 || r.Rules[2].Hits != 100 || r.Unmatched[egress] != 3 {
		t.Errorf("%+v", r)
	}
	if len(r.Rules[1].Peers) != 2 || len(r.Rules[1].Ports) != 2 {
		t.Errorf("a rule of the YAML is one line: %+v", r.Rules[1])
	}
}

func TestForNamespace(t *testing.T) {
	s := load(t, demo(cluster{
		knpPath: {knp("db", "p", `{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"team":"a"}},"podSelector":{"matchExpressions":[{"key":"app","operator":"NotIn","values":["worker"]}]}}]}]}`), knp("web", "secret-policy", `{"podSelector":{},"ingress":[{}]}`)},
		gnpPath: {knp("", "global", `{"tier":"security","selector":"has(secret-label)","types":["Ingress"]}`), knp("", "everywhere", `{"tier":"security","namespaceSelector":"has(secret-label) || all()","types":["Ingress"]}`)},
	}))
	a := s.Analyze([]flows.Link{link(ep("api", "api"), ep("db", "redis"), 6379)}, nil).ForNamespace("db")
	b, _ := json.Marshal(a)
	for _, secret := range []string{`"web"`, `"worker"`, "secret", `"global"`} {
		if strings.Contains(string(b), secret) {
			t.Errorf("%s leaked: %s", secret, b)
		}
	}
	if len(a.Incoming) != 2 || len(a.Outgoing) != 1 || len(a.Policies) != 2 || a.Pairs != nil {
		t.Errorf("%s", b)
	}
	for _, r := range a.Incoming {
		if r.Port == 6379 && (r.HiddenPeers != 1 || len(r.Peers) != 1 || r.Peers[0].Namespace != "api") {
			t.Errorf("%+v", r)
		}
	}
}

func TestSuggest(t *testing.T) {
	s := load(t, demo(nil))
	links := []flows.Link{
		link(ep("web", "web"), ep("api", "api"), 8080),
		link(ep("api", "worker"), ep("api", "api"), 8080),
		{From: ep("db", "redis"), To: ep("api", "api"), Port: 8080, Proto: "TCP", Denied: 1},
		link(ep("api", "api"), flows.Endpoint{Type: flows.KubeAPI}, 6443),
		link(ep("api", "api"), flows.Endpoint{Type: flows.Private}, 5432),
	}
	got := s.Suggest("api", "api", "24h", links)
	want := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: "api-ingress"
  namespace: "api"
spec:
  podSelector:
    matchLabels:
      app: "api"
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: "web"
          podSelector:
            matchLabels:
              app: "web"
        - podSelector:
            matchLabels:
              app: "worker"
      ports:
        - port: 8080
          protocol: TCP
`
	if !strings.HasSuffix(got[0].Enforced, want) {
		t.Errorf("got:\n%s\nwant:\n%s", got[0].Enforced, want)
	}
	if !strings.Contains(got[0].Staged, "kind: StagedKubernetesNetworkPolicy") {
		t.Error(got[0].Staged)
	}
	if !strings.Contains(got[1].Enforced, "cidr: 172.17.0.2/32") || !strings.Contains(strings.Join(got[1].Warnings, " "), "5432") {
		t.Errorf("%s\n%v", got[1].Enforced, got[1].Warnings)
	}
}

// 600 workloads that all may reach each other, as in a cluster without policies.
func BenchmarkAnalyze(b *testing.B) {
	c := demo(cluster{knpPath: {}})
	for i := range 600 {
		c["/api/v1/pods"] = append(c["/api/v1/pods"], podJSON("web", fmt.Sprintf("app%d", i), "10.1.0.1", 8080))
		c[knpPath] = append(c[knpPath], knp("web", fmt.Sprintf("p%d", i), fmt.Sprintf(`{"podSelector":{"matchLabels":{"app":"app%d"}},"ingress":[{"from":[{"podSelector":{}}]}]}`, i)))
	}
	s, err := Load(context.Background(), c, flows.Calico)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		s.Analyze(nil, nil)
	}
}
