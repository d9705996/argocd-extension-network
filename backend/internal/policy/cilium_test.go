package policy

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
)

const (
	cilPath  = ciliumAPI + "v2/ciliumnetworkpolicies"
	ccnpPath = ciliumAPI + "v2/ciliumclusterwidenetworkpolicies"
)

func loadCNI(t *testing.T, policies cluster, cni string) *Snapshot {
	t.Helper()
	s, err := Load(context.Background(), demo(policies), cni)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCiliumAccess(t *testing.T) {
	const redis = `"endpointSelector":{"matchLabels":{"app":"redis"}}`
	for _, c := range []struct {
		name     string
		policies cluster
		want     string // who may connect to db/redis:6379
	}{
		{"no policy", nil, "everyone"},
		{"another namespace", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromEndpoints":[{"matchLabels":{"k8s:io.kubernetes.pod.namespace":"api"}}]}]}`)}}, "api/api api/worker"},
		{"its labels", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromEndpoints":[{"matchLabels":{"k8s:io.cilium.k8s.namespace.labels.team":"a","any:app":"web"}}]}]}`)}}, "web/web"},
		// Without a namespace, only this one.
		{"own namespace", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromEndpoints":[{}]}]}`)}}, ""},
		{"every pod", cluster{ccnpPath: {knp("", "p", `{`+redis+`,"ingress":[{"fromEndpoints":[{}]}]}`)}}, "everyone"},
		{"nothing but default deny", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{}]}`)}}, ""},
		{"other port", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"toPorts":[{"ports":[{"port":"80","protocol":"TCP"}]}]}]}`)}}, ""},
		{"port, any protocol", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"toPorts":[{"ports":[{"port":"6379","protocol":"ANY"}]}]}]}`)}}, "everyone"},
		{"named port", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromEntities":["cluster"],"toPorts":[{"ports":[{"port":"main"}]}]}]}`)}}, "everyone"},
		{"port range", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromEntities":["all"],"toPorts":[{"ports":[{"port":"6000","endPort":7000}]}]}]}`)}}, "everyone"},
		{"the world is no pod", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromEntities":["world","kube-apiserver"]}]}`)}}, ""},
		{"nor is an address", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromCIDR":["10.0.0.0/8"]}]}`)}}, ""},
		{"nor an ipBlock", cluster{knpPath: {knp("db", "p", `{"podSelector":{},"ingress":[{"from":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}`)}}, ""},
		{"deny wins", cluster{
			knpPath:  {knp("db", "p", `{"podSelector":{},"ingress":[{}]}`)},
			ccnpPath: {knp("", "d", `{"endpointSelector":{},"ingressDeny":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}]}]}`)},
		}, "api/api api/worker"},
		{"deny alone closes the rest", cluster{ccnpPath: {knp("", "d", `{`+redis+`,"ingressDeny":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}]}]}`)}}, ""},
		{"unless told not to", cluster{ccnpPath: {knp("", "d", `{`+redis+`,"enableDefaultDeny":{"ingress":false},"ingressDeny":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}]}]}`)}}, "api/api api/worker"},
		{"egress counts too", cluster{cilPath: {knp("api", "e", `{"endpointSelector":{},"egress":[{"toEndpoints":[{}]}]}`)}}, "web/web"},
		{"expressions", cluster{cilPath: {knp("db", "p", `{`+redis+`,"ingress":[{"fromEndpoints":[{"matchExpressions":[{"key":"k8s:io.kubernetes.pod.namespace","operator":"In","values":["web","api"]},{"key":"app","operator":"NotIn","values":["worker"]}]}]}]}`)}}, "api/api web/web"},
		{"a service", cluster{cilPath: {knp("web", "e", `{"endpointSelector":{},"egress":[{"toServices":[{"k8sService":{"serviceName":"redis","namespace":"db"}}]}]}`)}}, "everyone"},
		{"for nodes", cluster{ccnpPath: {knp("", "n", `{"nodeSelector":{},"ingress":[{}]}`)}}, "everyone"},
		{"specs", cluster{cilPath: {`{"metadata":{"name":"two","namespace":"db"},"specs":[{"endpointSelector":{"matchLabels":{"app":"x"}},"ingress":[{}]},{` + redis + `,"ingress":[{"fromEndpoints":[{"matchLabels":{"io.kubernetes.pod.namespace":"web"}}]}]}]}`}}, "web/web"},
	} {
		s := loadCNI(t, c.policies, flows.Cilium)
		if got := who(s, "db", "redis", 6379); got != c.want {
			t.Errorf("%s: %q, want %q (notes %v)", c.name, got, c.want, s.Notes)
		}
	}
}

func TestGKEPolicyExcludesPodIPsFromIPBlock(t *testing.T) {
	s := loadCNI(t, cluster{
		knpPath: {knp("db", "p", `{"podSelector":{},"ingress":[{"from":[{"ipBlock":{"cidr":"10.0.0.0/8"}},{"namespaceSelector":{"matchLabels":{"team":"a"}},"podSelector":{"matchLabels":{"app":"web"}}}]}]}`)},
	}, flows.GKE)
	if got := who(s, "db", "redis", 6379); got != "web/web" {
		t.Fatalf("allowed pods = %q, want only the pod matched by selectors", got)
	}
}

func TestGKEAPIHitsMatchIPBlock(t *testing.T) {
	s := loadCNI(t, cluster{
		knpPath: {knp("web", "control-plane", `{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"192.0.2.0/24","except":["192.0.2.11/32"]}}],"ports":[{"port":443}]}]}`)},
	}, flows.GKE)
	link := func(ip string, count int64) flows.Link {
		l := flows.Link{From: ep("web", "web"), To: flows.Endpoint{Type: flows.KubeAPI}, Port: 443, Proto: "TCP", Allowed: count}
		if ip != "" {
			l.Addrs = []netip.Addr{netip.MustParseAddr(ip)}
		}
		return l
	}
	hits := s.ciliumHits([]flows.Link{link("192.0.2.10", 2), link("192.0.2.11", 3), link("192.0.3.10", 5), link("", 7)})
	key := flows.Hit{Kind: "NetworkPolicy", Namespace: "web", Name: "control-plane", Direction: egress, Rule: 0, Endpoint: "web"}
	if got := hits[key]; got != 2 {
		t.Fatalf("got %d rule hits, want only the two matching API connections", got)
	}
}

func TestCiliumInternet(t *testing.T) {
	for rule, want := range map[string]string{
		`{"toEntities":["world"]}`: "all", `{"toEntities":["all"]}`: "all", `{"toCIDR":["0.0.0.0/0"]}`: "all", `{"toFQDNs":[{"matchName":"example.com"}]}`: "some",
		`{"toCIDR":["203.0.113.0/24"]}`: "some", `{"toCIDR":["10.0.0.0/8"]}`: "none", `{"toEntities":["cluster"]}`: "none", `{"toEndpoints":[{}]}`: "none",
		`{"toEntities":["world"],"toPorts":[{"ports":[{"port":"443"}]}]}`: "some", `{"toCIDRSet":[{"cidrGroupRef":"partners"}]}`: "some", `{"toCIDRSet":[{"cidrGroupRef":"gone"}]}`: "none",
	} {
		s := loadCNI(t, cluster{
			cilPath:                           {knp("web", "e", `{"endpointSelector":{},"egress":[`+rule+`]}`)},
			ciliumAPI + "v2/ciliumcidrgroups": {`{"metadata":{"name":"partners"},"spec":{"externalCIDRs":["203.0.113.0/24"]}}`},
		}, flows.Cilium)
		for _, o := range s.Analyze(nil, nil).Outgoing {
			if o.Workload == "web" && o.Internet != want {
				t.Errorf("%s: %s, want %s", rule, o.Internet, want)
			}
		}
	}
}

func TestCiliumHitsAndExplain(t *testing.T) {
	s := loadCNI(t, cluster{
		knpPath: {knp("db", "from-api", `{"podSelector":{},"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"api"}}}]},{"from":[{"podSelector":{}}]}]}`)},
		cilPath: {knp("web", "out", `{"endpointSelector":{},"egress":[{"toEndpoints":[{"matchLabels":{"io.kubernetes.pod.namespace":"db"}}]},{"toFQDNs":[{"matchPattern":"*.example.com"}]},{"toFQDNs":[{"matchName":"other.org"}]},{"toCIDR":["203.0.113.0/24"]},{"toCIDR":["93.184.0.0/16"]}]}`)},
	}, flows.Cilium)
	links := []flows.Link{
		{From: ep("api", "api"), To: ep("db", "redis"), Port: 6379, Proto: "TCP", Allowed: 5},
		{From: ep("web", "web"), To: ep("db", "redis"), Port: 6379, Proto: "TCP", Denied: 3, DeniedAt: []string{"ingress"}},
		{From: ep("web", "web"), To: flows.Endpoint{Type: flows.Public}, Port: 443, Proto: "TCP", Allowed: 2, Domains: []string{"www.example.com"}, Addrs: probes[:1]},
	}
	s.Explain(links)
	if p := links[1].Policies; len(p) != 1 || p[0].Name != "from-api" || !p[0].Implicit || p[0].Direction != "ingress" {
		t.Errorf("denied by %+v", p)
	}
	if fmt.Sprint(links[0].Open) != "[egress]" || links[1].Open != nil {
		t.Errorf("open: %v %v", links[0].Open, links[1].Open)
	}
	got := map[string]string{}
	for _, r := range s.Analyze(links, nil).Policies {
		hits := []int64{}
		for _, x := range r.Rules {
			hits = append(hits, x.Hits)
		}
		got[r.Name] = fmt.Sprint(hits, r.Unmatched)
	}
	if got["from-api"] != "[5 0] map[ingress:3]" || got["out"] != "[3 2 0 0 2] map[]" {
		t.Errorf("%v", got)
	}
}

func TestCiliumAuditMode(t *testing.T) {
	s := loadCNI(t, cluster{cilPath: {knp("db", "p", `{"endpointSelector":{},"ingress":[{}]}`)}}, flows.Cilium)
	link := flows.Link{From: ep("web", "web"), To: ep("db", "redis"), Port: 6379, Proto: "TCP", Allowed: 1, WouldDeny: 1}
	both := link // audit mode was switched within the window
	both.Denied, both.DeniedAt = 2, []string{"ingress"}
	links := []flows.Link{link, both}
	s.Explain(links)
	for _, l := range links {
		if st := l.Staged; len(st) != 1 || st[0].Name != "p" || st[0].Action != "audit" {
			t.Errorf("%+v", st)
		}
	}
	if p := links[1].Policies; len(p) != 1 || p[0].Action != "deny" {
		t.Errorf("%+v", p)
	}
}

func TestCiliumSuggest(t *testing.T) {
	s := loadCNI(t, nil, flows.Cilium)
	links := []flows.Link{
		{From: ep("web", "web"), To: ep("api", "api"), Port: 8080, Proto: "TCP", Allowed: 5},
		{From: ep("web", "web"), To: flows.Endpoint{Type: flows.Public}, Port: 443, Proto: "TCP", Allowed: 5, Domains: []string{"a.example.com", "b.example.com"}},
		{From: ep("web", "web"), To: flows.Endpoint{Type: flows.KubeAPI}, Port: 6443, Proto: "TCP", Allowed: 5},
		{From: ep("web", "web"), To: flows.Endpoint{Type: flows.Private}, Port: 5432, Proto: "TCP", Allowed: 5, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.9")}},
	}
	out := s.Suggest("web", "web", "1h", links)[1]
	if out.Staged != "" {
		t.Error("Cilium has no staged policies")
	}
	for _, want := range []string{
		"kind: CiliumNetworkPolicy", `"k8s:io.kubernetes.pod.namespace": "api"`, `app: "api"`, `- matchName: "a.example.com"`, `- matchName: "b.example.com"`,
		"- kube-apiserver", "- 192.168.1.9/32", `- matchPattern: "*"`, `port: "8080"`,
	} {
		if !strings.Contains(out.Enforced, want) {
			t.Errorf("no %q in\n%s", want, out.Enforced)
		}
	}
	if in := s.Suggest("web", "web", "1h", links)[0]; !strings.Contains(in.Enforced, "ingress:\n    - {}") {
		t.Errorf("nothing came in:\n%s", in.Enforced)
	}
}

func TestMatchesName(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{{"example.com", "Example.com", true}, {"*.example.com", "a.example.com", true}, {"*.example.com", "a.b.example.com", false}, {"**.example.com", "a.b.example.com", true}, {"*.example.com", "example.com", false}, {"*", "x.y", true}, {"api-*.x.io", "api-1.x.io", true}} {
		if matchesName([]string{c.pattern}, c.name) != c.want {
			t.Errorf("%s ~ %s: want %v", c.pattern, c.name, c.want)
		}
	}
}
