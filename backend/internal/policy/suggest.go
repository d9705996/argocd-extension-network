package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
)

// Suggestion is a policy that permits exactly the traffic that was seen.
type Suggestion struct {
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
	Direction string `json:"direction"`
	Name      string `json:"name"`
	// The same policy twice: to try out, and to enforce. Cilium has no staged
	// policies, so Staged is empty there.
	Staged   string `json:"staged"`
	Enforced string `json:"enforced"`
	// What to check before enforcing it.
	Warnings []string `json:"warnings"`
	// Enforced policies that already select the workload in this direction. A
	// suggestion would add to what they permit, not narrow it.
	Covered []string `json:"covered"`
	// Staged policies that already do.
	Trying []string `json:"trying"`
}

type suggestRule struct {
	peer  string // YAML of one peer, indented
	ports map[Port]bool
}

// Suggest writes the ingress and egress policy of one workload.
func (s *Snapshot) Suggest(ns, name, window string, links []flows.Link) []Suggestion {
	w := s.byName[ns+"/"+name]
	if w == nil {
		return []Suggestion{}
	}
	write := s.suggest
	if s.cilium {
		write = s.suggestCilium
	}
	out := []Suggestion{}
	for _, dir := range []string{ingress, egress} {
		out = append(out, write(w, dir, window, links))
	}
	return out
}

func (s *Snapshot) suggest(w *Workload, dir, window string, links []flows.Link) Suggestion {
	_, covered := s.stages(w, dir)
	g := Suggestion{Namespace: w.Namespace, Workload: w.Name, Direction: dir, Name: policyName(w.Name, dir), Covered: labels(covered), Trying: []string{}, Warnings: []string{}}
	for _, p := range s.Policies {
		if p.Staged && !p.Delete && p.applies(dir) && s.Selects(p, w) {
			g.Trying = append(g.Trying, join(p.Namespace, p.Name))
		}
	}
	selector, exact := s.podSelector(w)
	if !exact {
		g.warn("The labels also select other pods in the namespace: the policy would apply to them as well.")
	}

	rules := map[string]*suggestRule{}
	allow := func(peer string, p Port) {
		if rules[peer] == nil {
			rules[peer] = &suggestRule{peer: peer, ports: map[Port]bool{}}
		}
		rules[peer].ports[Port{Number: p.Number, Proto: p.Proto}] = true
	}
	denied := 0
	for _, l := range links {
		self, other := l.To, l.From
		if dir == egress {
			self, other = l.From, l.To
		}
		if s.workload(self) != w {
			continue
		}
		if l.Allowed == 0 {
			denied++
			continue
		}
		p := Port{Number: int(l.Port), Proto: l.Proto}
		if p.Proto != "TCP" && p.Proto != "UDP" && p.Proto != "SCTP" {
			g.warn(fmt.Sprintf("%s traffic is left out: Kubernetes policies can't permit it.", p.Proto))
			continue
		}
		switch other.Type {
		case flows.Workload:
			peer := s.byName[other.Namespace+"/"+other.Name]
			if peer == nil {
				g.warn(fmt.Sprintf("%s/%s no longer runs and is left out.", other.Namespace, other.Name))
				continue
			}
			sel, exact := s.podSelector(peer)
			if !exact {
				g.warn(fmt.Sprintf("The labels of %s/%s also select other pods in its namespace.", peer.Namespace, peer.Name))
			}
			text := "podSelector:\n" + indent(sel, 2)
			if peer.Namespace != w.Namespace {
				text = "namespaceSelector:\n  matchLabels:\n    kubernetes.io/metadata.name: " + quote(peer.Namespace) + "\n" + text
			}
			allow(text, p)
		case flows.Public:
			allow("ipBlock:\n  cidr: 0.0.0.0/0\n  except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]\n", p)
			g.warn(fmt.Sprintf("Permits the whole internet on port %d: flow logs don't say which addresses. Narrow the ipBlock if you know them.", p.Number))
		case flows.KubeAPI:
			if len(s.apiServer) == 0 {
				g.warn("Uses the Kubernetes API, whose address is unknown: add an ipBlock for it, or enforcing this breaks the workload.")
			}
			for _, a := range s.apiServer {
				allow("ipBlock:\n  cidr: "+netip.PrefixFrom(a.Addr(), a.Addr().BitLen()).String()+" # Kubernetes API\n", Port{Number: int(a.Port()), Proto: "TCP"})
			}
		case flows.Host:
			g.warn(fmt.Sprintf("Traffic with the cluster's nodes on port %d is left out. Calico always permits a pod's own node (probes), other nodes need an ipBlock.", p.Number))
		default:
			if dir == egress && noReply(l) {
				g.warn(fmt.Sprintf("Connections to a private address on port %d got no reply and are left out.", p.Number))
				continue
			}
			g.warn(fmt.Sprintf("Traffic with a private address or network set on port %d is left out, because flow logs don't say which. Add an ipBlock, or enforcing this breaks it.", p.Number))
		}
	}
	if denied > 0 {
		g.warn("Connections that are denied today stay denied.")
	}
	if len(rules) == 0 {
		if dir == egress {
			g.warn("No traffic to permit was seen: this policy denies everything but DNS.")
		} else {
			g.warn("No traffic to permit was seen: this policy denies all incoming connections.")
		}
	}
	if dir == egress {
		allow("namespaceSelector:\n  matchLabels:\n    kubernetes.io/metadata.name: \"kube-system\"\n", Port{Number: 53, Proto: "UDP"})
		allow("namespaceSelector:\n  matchLabels:\n    kubernetes.io/metadata.name: \"kube-system\"\n", Port{Number: 53, Proto: "TCP"})
		for peer := range rules { // the same port, seen with the DNS pods
			if strings.Contains(peer, `"kube-system"`) && strings.Contains(peer, "podSelector") {
				delete(rules[peer].ports, Port{Number: 53, Proto: "UDP"})
				delete(rules[peer].ports, Port{Number: 53, Proto: "TCP"})
				if len(rules[peer].ports) == 0 {
					delete(rules, peer)
				}
			}
		}
	}

	g.Staged = render(g, selector, window, rules, true)
	g.Enforced = render(g, selector, window, rules, false)
	return g
}

func (g *Suggestion) warn(s string) { g.Warnings = appendNew(g.Warnings, s) }

// noReply: allowed, but nothing came back.
func noReply(l flows.Link) bool { return l.NoReply }

func render(g Suggestion, selector, window string, rules map[string]*suggestRule, staged bool) string {
	var b strings.Builder
	dir, key := "Ingress", "from"
	if g.Direction == egress {
		dir, key = "Egress", "to"
	}
	fmt.Fprintf(&b, "# Permits the %s traffic Calico saw in the last %s, wanted or not: review it.\n", g.Direction, window)
	for _, w := range g.Warnings {
		fmt.Fprintf(&b, "# - %s\n", w)
	}
	if staged {
		b.WriteString("apiVersion: projectcalico.org/v3\nkind: StagedKubernetesNetworkPolicy\n")
	} else {
		b.WriteString("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n")
	}
	fmt.Fprintf(&b, "metadata:\n  name: %s\n  namespace: %s\nspec:\n", quote(g.Name), quote(g.Namespace))
	if staged {
		b.WriteString("  stagedAction: Set\n")
	}
	fmt.Fprintf(&b, "  podSelector:\n%s  policyTypes: [%s]\n", indent(selector, 4), dir)

	// Peers with the same ports share a rule.
	byPorts := map[string][]string{}
	for peer, r := range rules {
		byPorts[portsYAML(r.ports)] = append(byPorts[portsYAML(r.ports)], peer)
	}
	if len(byPorts) == 0 {
		fmt.Fprintf(&b, "  %s: []\n", g.Direction)
		return b.String()
	}
	fmt.Fprintf(&b, "  %s:\n", g.Direction)
	for _, ports := range sortedKeys(byPorts) {
		peers := byPorts[ports]
		sort.Strings(peers)
		fmt.Fprintf(&b, "    - %s:\n", key)
		for _, p := range peers {
			lines := indent(p, 10)
			b.WriteString("        - " + lines[10:])
		}
		b.WriteString("      ports:\n" + ports)
	}
	return b.String()
}

func portsYAML(set map[Port]bool) string {
	var ports []Port
	for p := range set {
		ports = append(ports, p)
	}
	sortPorts(ports)
	var b strings.Builder
	for _, p := range ports {
		fmt.Fprintf(&b, "        - port: %d\n          protocol: %s\n", p.Number, p.Proto)
	}
	return b.String()
}

// Labels that change with every version or replica of a workload.
var volatile = map[string]bool{
	"pod-template-hash": true, "controller-revision-hash": true, "pod-template-generation": true, "rollouts-pod-template-hash": true,
	"statefulset.kubernetes.io/pod-name": true, "apps.kubernetes.io/pod-index": true, "batch.kubernetes.io/controller-uid": true, "controller-uid": true,
	"batch.kubernetes.io/job-completion-index": true, "app.kubernetes.io/version": true, "helm.sh/chart": true,
}

// podSelector returns the YAML of the shortest set of labels that selects the
// workload's pods, starting with the usual ones. exact: and no others.
func (s *Snapshot) podSelector(w *Workload) (yaml string, exact bool) {
	common := map[string]string{}
	for k, v := range w.podLabels[0] {
		if !volatile[k] {
			common[k] = v
		}
	}
	for _, l := range w.podLabels {
		for k, v := range common {
			if l[k] != v {
				delete(common, k)
			}
		}
	}
	rank := func(k string) int {
		for i, known := range []string{"app.kubernetes.io/name", "app", "k8s-app", "app.kubernetes.io/instance", "app.kubernetes.io/component"} {
			if k == known {
				return i
			}
		}
		return 9
	}
	keys := sortedKeys(common)
	sort.SliceStable(keys, func(i, j int) bool { return rank(keys[i]) < rank(keys[j]) })

	selected := map[string]string{}
	others := func() int {
		n := 0
		for _, o := range s.Workloads {
			if o != w && o.Namespace == w.Namespace && subset(selected, o.podLabels[0]) {
				n++
			}
		}
		return n
	}
	left := others()
	for i, k := range keys {
		if left == 0 && i > 0 {
			break
		}
		selected[k] = common[k]
		if n := others(); n < left || len(selected) == 1 {
			left = n
		} else {
			delete(selected, k) // doesn't narrow it down
		}
	}
	if len(selected) == 0 {
		return "{}\n", left == 0
	}
	var b strings.Builder
	b.WriteString("matchLabels:\n")
	for _, k := range sortedKeys(selected) {
		fmt.Fprintf(&b, "  %s: %s\n", k, quote(selected[k]))
	}
	return b.String(), left == 0
}

func policyName(workload, dir string) string {
	const limit = 253
	if len(workload) > limit-len(dir)-1 {
		workload = workload[:limit-len(dir)-1]
	}
	return strings.TrimRight(workload, "-.") + "-" + dir
}

// quote writes a YAML string; JSON's are valid YAML.
func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func indent(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+pad) + "\n"
}
