package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

// Cilium's policies in the terms of this package. The differences to Calico:
//
//   - no tiers and no order: a rule that denies wins over any that allows;
//   - a policy can add rules without turning on default deny;
//   - rules for addresses never apply to pods;
//   - flows name the policy that decided, not the rule, and nothing at all when
//     no rule matched. Both are worked out here from the policies.

const (
	ciliumAPI = "/apis/cilium.io/"

	// Labels Cilium adds to every pod.
	ciliumNamespace      = "io.kubernetes.pod.namespace"
	ciliumNamespaceLabel = "io.cilium.k8s.namespace.labels."
	ciliumServiceAccount = "io.cilium.k8s.policy.serviceaccount"
	ciliumCluster        = "io.cilium.k8s.policy.cluster"
)

func (s *Snapshot) loadCilium(ctx context.Context, g kube.Getter) error {
	// Best effort: may not be readable, and the defaults fit most clusters.
	var cfg struct {
		Data map[string]string `json:"data"`
	}
	_ = g.Get(ctx, "/api/v1/namespaces/kube-system/configmaps/cilium-config", &cfg)
	switch cfg.Data["enable-policy"] {
	case "always":
		s.Notes = append(s.Notes, "Cilium's policy enforcement mode is \"always\": pods that no policy selects are closed, not open as shown")
	case "never":
		s.Notes = append(s.Notes, "Cilium's policy enforcement mode is \"never\": no policy has an effect")
	}
	if cfg.Data["policy-audit-mode"] == "true" {
		s.Notes = append(s.Notes, "Cilium runs in policy audit mode: what policies deny is let through, and shown as \"would be denied\"")
	}
	if cfg.Data["policy-cidr-match-mode"] != "" {
		s.Notes = append(s.Notes, "Cilium matches address ranges to nodes as well (policy-cidr-match-mode), which is not analysed")
	}
	cluster := cfg.Data["cluster-name"]
	if cluster == "" {
		cluster = "default"
	}
	for _, w := range s.Workloads {
		w.Labels[ciliumNamespace] = w.Namespace
		w.Labels[ciliumServiceAccount] = w.Labels[labelServiceAccount]
		w.Labels[ciliumCluster] = cluster
		for k, v := range s.namespaces[w.Namespace] {
			w.Labels[ciliumNamespaceLabel+k] = v
		}
	}

	groups := map[string][]string{}
	for _, version := range []string{"v2", "v2alpha1"} { // older Cilium has the latter
		list, err := list[object](ctx, g, ciliumAPI+version+"/ciliumcidrgroups")
		if errors.Is(err, kube.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		for _, o := range list {
			var spec struct {
				ExternalCIDRs []string `json:"externalCIDRs"`
			}
			if err := json.Unmarshal(o.Spec, &spec); err != nil {
				return err
			}
			groups[o.Metadata.Name] = spec.ExternalCIDRs
		}
		break
	}
	parse := func(o object, kind string) ([]*Policy, error) { return parseCilium(o, kind, groups) }
	err := s.parsePolicies(ctx, g, []collection{
		{"/apis/networking.k8s.io/v1/networkpolicies", "NetworkPolicy", parseKubernetes},
		{ciliumAPI + "v2/ciliumnetworkpolicies", "CiliumNetworkPolicy", parse},
		{ciliumAPI + "v2/ciliumclusterwidenetworkpolicies", "CiliumClusterwideNetworkPolicy", parse},
	})
	if err != nil {
		return err
	}
	s.excludePodCIDRs()
	return s.noteClusterPolicies(ctx, g)
}

func (s *Snapshot) excludePodCIDRs() {
	for _, p := range s.Policies {
		for _, r := range p.Rules {
			if len(r.peer.nets) > 0 { // a plain policy's ipBlock
				r.peer.outside = true
			}
		}
	}
}

type ciliumCIDR struct {
	CIDR              string          `json:"cidr"`
	CIDRGroupRef      string          `json:"cidrGroupRef"`
	CIDRGroupSelector json.RawMessage `json:"cidrGroupSelector"`
	Except            []string        `json:"except"`
}

// ciliumPeers is one side of a rule: its from* or to* fields.
type ciliumPeers struct {
	endpoints *[]LabelSelector
	requires  []LabelSelector
	cidr      []string
	cidrSet   []ciliumCIDR
	entities  []string
	nodes     []LabelSelector
	groups    []json.RawMessage
}

type ciliumDNS struct {
	MatchPattern string `json:"matchPattern"`
}

type ciliumPorts struct {
	Ports []struct {
		Port     string `json:"port"`
		EndPort  int    `json:"endPort"`
		Protocol string `json:"protocol"`
	} `json:"ports"`
	ServerNames []string        `json:"serverNames"`
	Listener    json.RawMessage `json:"listener"`
	Rules       struct {
		DNS   []ciliumDNS       `json:"dns"`
		HTTP  []json.RawMessage `json:"http"`
		Kafka []json.RawMessage `json:"kafka"`
		L7    []json.RawMessage `json:"l7"`
	} `json:"rules"`
}

type ciliumRule struct {
	FromEndpoints *[]LabelSelector  `json:"fromEndpoints"`
	FromRequires  []LabelSelector   `json:"fromRequires"`
	FromCIDR      []string          `json:"fromCIDR"`
	FromCIDRSet   []ciliumCIDR      `json:"fromCIDRSet"`
	FromEntities  []string          `json:"fromEntities"`
	FromNodes     []LabelSelector   `json:"fromNodes"`
	FromGroups    []json.RawMessage `json:"fromGroups"`

	ToEndpoints *[]LabelSelector  `json:"toEndpoints"`
	ToRequires  []LabelSelector   `json:"toRequires"`
	ToCIDR      []string          `json:"toCIDR"`
	ToCIDRSet   []ciliumCIDR      `json:"toCIDRSet"`
	ToEntities  []string          `json:"toEntities"`
	ToNodes     []LabelSelector   `json:"toNodes"`
	ToGroups    []json.RawMessage `json:"toGroups"`
	ToFQDNs     []struct {
		MatchName    string `json:"matchName"`
		MatchPattern string `json:"matchPattern"`
	} `json:"toFQDNs"`
	ToServices []struct {
		K8sService *struct {
			ServiceName string `json:"serviceName"`
			Namespace   string `json:"namespace"`
		} `json:"k8sService"`
	} `json:"toServices"`

	ToPorts []ciliumPorts `json:"toPorts"`
	ICMPs   []struct {
		Fields []struct {
			Family string `json:"family"`
		} `json:"fields"`
	} `json:"icmps"`
	Authentication *struct {
		Mode string `json:"mode"`
	} `json:"authentication"`
}

type ciliumSpec struct {
	EndpointSelector  *LabelSelector `json:"endpointSelector"`
	EnableDefaultDeny struct {
		Ingress *bool `json:"ingress"`
		Egress  *bool `json:"egress"`
	} `json:"enableDefaultDeny"`
	Ingress     []ciliumRule `json:"ingress"`
	IngressDeny []ciliumRule `json:"ingressDeny"`
	Egress      []ciliumRule `json:"egress"`
	EgressDeny  []ciliumRule `json:"egressDeny"`
}

// parseCilium reads a CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy. One
// object can hold several policies, with a selector each.
func parseCilium(o object, kind string, groups map[string][]string) ([]*Policy, error) {
	var specs []ciliumSpec
	if len(o.Spec) > 0 && string(o.Spec) != "null" {
		specs = make([]ciliumSpec, 1)
		if err := json.Unmarshal(o.Spec, &specs[0]); err != nil {
			return nil, err
		}
	}
	if len(o.Specs) > 0 {
		var more []ciliumSpec
		if err := json.Unmarshal(o.Specs, &more); err != nil {
			return nil, err
		}
		specs = append(specs, more...)
	}
	var out []*Policy
	for i, spec := range specs {
		p := &Policy{
			Kind: kind, Namespace: o.Metadata.Namespace, Name: o.Metadata.Name, Tier: "default",
			Created: o.Metadata.CreationTimestamp, noDefaultDeny: map[string]bool{},
		}
		if i > 0 {
			p.Name += fmt.Sprintf(" (%d)", i+1)
		}
		if spec.EndpointSelector == nil { // selects nodes
			p.notPod, p.Selector, p.sel = true, "nodes", func(map[string]string) bool { return false }
		} else {
			e, text := ciliumSelector(*spec.EndpointSelector, "")
			p.sel, p.Selector, p.notPod = e.sel, strings.TrimPrefix(text, "pods with "), e.special != ""
		}
		for _, d := range []struct {
			dir         string
			allow, deny []ciliumRule
			closed      *bool
			applies     *bool
		}{
			{ingress, spec.Ingress, spec.IngressDeny, spec.EnableDefaultDeny.Ingress, &p.Ingress},
			{egress, spec.Egress, spec.EgressDeny, spec.EnableDefaultDeny.Egress, &p.Egress},
		} {
			rules := len(d.allow)+len(d.deny) > 0
			closed := rules
			if d.closed != nil {
				closed = *d.closed
			}
			*d.applies, p.noDefaultDeny[d.dir] = rules || closed, !closed
			origin, index := 0, 0
			for _, x := range []struct {
				action string
				rules  []ciliumRule
			}{{"Allow", d.allow}, {"Deny", d.deny}} {
				for _, cr := range x.rules {
					split, err := cr.split(p.Namespace, d.dir, groups)
					if err != nil {
						return nil, err
					}
					for _, r := range split {
						r.Direction, r.Action, r.Index, r.Origin = d.dir, x.action, index, origin
						index++
						p.Rules = append(p.Rules, r)
					}
					origin++
				}
			}
		}
		out = append(out, p)
	}
	return out, nil
}

type ciliumTarget struct {
	e            entity
	text, unsure string
}

// split turns a rule into one per peer and port list.
func (c ciliumRule) split(ns, dir string, groups map[string][]string) ([]*Rule, error) {
	in := ciliumPeers{c.FromEndpoints, c.FromRequires, c.FromCIDR, c.FromCIDRSet, c.FromEntities, c.FromNodes, c.FromGroups}
	if dir == egress {
		in = ciliumPeers{c.ToEndpoints, c.ToRequires, c.ToCIDR, c.ToCIDRSet, c.ToEntities, c.ToNodes, c.ToGroups}
	}
	peers, err := in.targets(ns, groups)
	if err != nil {
		return nil, err
	}
	if dir == egress {
		for _, f := range c.ToFQDNs {
			name := f.MatchName
			if name == "" {
				name = f.MatchPattern
			}
			peers = append(peers, ciliumTarget{e: entity{outside: true, names: []string{strings.ToLower(strings.TrimSuffix(name, "."))}}, text: name})
		}
		for _, svc := range c.ToServices {
			if svc.K8sService == nil {
				peers = append(peers, ciliumTarget{entity{special: "service"}, "services by label", "services selected by label"})
				continue
			}
			name := svc.K8sService.Namespace + "/" + svc.K8sService.ServiceName
			if svc.K8sService.Namespace == "" {
				name = ns + "/" + svc.K8sService.ServiceName
			}
			peers = append(peers, ciliumTarget{e: entity{service: name}, text: "service " + name})
		}
	}

	type on struct {
		proto  string
		ports  []portRange
		unsure string
	}
	var where []on
	for _, tp := range c.ToPorts {
		byProto, unsure := tp.byProtocol(), tp.unsure()
		for _, proto := range sortedKeys(byProto) {
			where = append(where, on{proto, byProto[proto], unsure})
		}
	}
	for _, icmp := range c.ICMPs {
		for _, f := range icmp.Fields {
			proto := "ICMP"
			if f.Family == "IPv6" {
				proto = "ICMP6"
			}
			where = append(where, on{proto: proto})
		}
	}
	// Ports without peers mean anywhere. Neither of both matches nothing: the
	// way to write a policy that only turns on default deny.
	if len(peers) == 0 && len(where) > 0 && in.endpoints == nil {
		peers = []ciliumTarget{{e: entity{any: true}, text: "anywhere"}}
	}
	if len(where) == 0 {
		where = []on{{}}
	}

	var out []*Rule
	for _, w := range where {
		for _, t := range peers {
			r := &Rule{Peer: t.text, Ports: portsText(w.proto, w.ports), proto: w.proto, ports: w.ports, peer: t.e}
			switch {
			case t.unsure != "":
				r.unsure = t.unsure
			case w.unsure != "":
				r.unsure = w.unsure
			case len(in.requires) > 0:
				r.unsure = "fromRequires or toRequires"
			case c.Authentication != nil && c.Authentication.Mode == "required":
				r.unsure = "mutual authentication"
			}
			out = append(out, r)
		}
	}
	return out, nil
}

func (in ciliumPeers) targets(ns string, groups map[string][]string) ([]ciliumTarget, error) {
	var out []ciliumTarget
	if in.endpoints != nil {
		for _, sel := range *in.endpoints {
			e, text := ciliumSelector(sel, ns)
			out = append(out, ciliumTarget{e: e, text: text})
		}
	}
	sets := slices.Clone(in.cidrSet)
	for _, n := range in.cidr {
		sets = append(sets, ciliumCIDR{CIDR: n})
	}
	for _, set := range sets {
		nets, text := []string{set.CIDR}, netsText([]string{set.CIDR}, set.Except)
		if len(set.CIDRGroupSelector) > 0 {
			out = append(out, ciliumTarget{entity{special: "group"}, "address groups by label", "address groups selected by label"})
			continue
		}
		if set.CIDRGroupRef != "" {
			nets, text = groups[set.CIDRGroupRef], "address group "+set.CIDRGroupRef
		}
		if len(nets) == 0 { // an empty or unknown group matches nothing
			out = append(out, ciliumTarget{e: entity{special: "group"}, text: text})
			continue
		}
		e, err := netEntity(nets, set.Except)
		if err != nil {
			return nil, err
		}
		e.outside = true
		out = append(out, ciliumTarget{e: e, text: text})
	}
	for _, name := range in.entities {
		e, text := ciliumEntity(name)
		out = append(out, ciliumTarget{e: e, text: text})
	}
	for range in.nodes {
		out = append(out, ciliumTarget{e: entity{special: "remote-node"}, text: "nodes by label"})
	}
	for range in.groups {
		out = append(out, ciliumTarget{entity{special: "group"}, "cloud provider groups", "cloud provider groups"})
	}
	return out, nil
}

// byProtocol lists the ports of each protocol ("" for any); none means all.
func (tp ciliumPorts) byProtocol() map[string][]portRange {
	out, all := map[string][]portRange{}, map[string]bool{}
	for _, p := range tp.Ports {
		proto := strings.ToUpper(p.Protocol)
		if proto == "ANY" {
			proto = ""
		}
		n, err := strconv.Atoi(p.Port)
		switch {
		case p.Port == "" || err == nil && n == 0:
			all[proto] = true
		case err == nil:
			out[proto] = append(out[proto], portRange{min: n, max: max(n, p.EndPort)})
		default:
			out[proto] = append(out[proto], portRange{name: p.Port})
		}
	}
	if len(tp.Ports) == 0 {
		all[""] = true
	}
	for proto := range all {
		out[proto] = nil
	}
	return out
}

// unsure names what else a connection must satisfy.
func (tp ciliumPorts) unsure() string {
	anyName := func(d ciliumDNS) bool { return d.MatchPattern == "*" }
	switch {
	case len(tp.Rules.HTTP) > 0:
		return "HTTP rules"
	case len(tp.Rules.Kafka)+len(tp.Rules.L7) > 0:
		return "rules for an application protocol"
	case len(tp.ServerNames) > 0:
		return "TLS server names"
	case len(tp.Rules.DNS) > 0 && !slices.ContainsFunc(tp.Rules.DNS, anyName):
		return "DNS rules"
	case len(tp.Listener) > 0:
		return "an Envoy listener"
	}
	return ""
}

// ciliumSelector reads an endpoint selector. In a namespace's policy it only
// selects pods there, unless it names namespaces itself.
func ciliumSelector(sel LabelSelector, ns string) (entity, string) {
	e, scoped := entity{}, false
	// Labels can name their source: "k8s:app". "reserved:" ones are entities.
	source := func(k string) (string, bool) {
		for _, prefix := range []string{"reserved:", "reserved."} {
			if name, ok := strings.CutPrefix(k, prefix); ok {
				e.special = name
				return "", false
			}
		}
		for _, prefix := range []string{"k8s:", "any:", "k8s."} {
			if name, ok := strings.CutPrefix(k, prefix); ok {
				k = name
				break
			}
		}
		scoped = scoped || k == ciliumNamespace || strings.HasPrefix(k, ciliumNamespaceLabel)
		return k, true
	}
	all := LabelSelector{MatchLabels: map[string]string{}}
	rest, where := LabelSelector{MatchLabels: map[string]string{}}, "" // for the text
	for k, v := range sel.MatchLabels {
		k, ok := source(k)
		if !ok {
			continue
		}
		all.MatchLabels[k] = v
		if k == ciliumNamespace {
			where = " in namespace " + v
		} else {
			rest.MatchLabels[k] = v
		}
	}
	for _, x := range sel.MatchExpressions {
		k, ok := source(x.Key)
		if !ok {
			continue
		}
		x.Key = k
		all.MatchExpressions = append(all.MatchExpressions, x)
		if k != ciliumNamespace || x.Operator != "Exists" {
			rest.MatchExpressions = append(rest.MatchExpressions, x)
		}
	}
	if e.special != "" {
		return ciliumEntity(e.special)
	}
	e.sel = all.Match()
	text := "all pods"
	if t := rest.String(); t != "all()" {
		text = "pods with " + t
	}
	if ns != "" && !scoped {
		e.sameNS, where = ns, " in this namespace"
	}
	return e, text + where
}

func ciliumEntity(name string) (entity, string) {
	switch name {
	case "all":
		return entity{any: true}, "anywhere"
	case "world", "world-ipv4", "world-ipv6":
		return entity{outside: true}, "addresses outside the cluster"
	case "cluster":
		return entity{special: name}, "anything in the cluster"
	case "host":
		return entity{special: name}, "the pod's node"
	case "remote-node":
		return entity{special: name}, "other nodes"
	case "kube-apiserver":
		return entity{special: name}, "the Kubernetes API"
	}
	return entity{special: name}, name
}

// ciliumStages returns the policies that apply as one stage: rules that deny
// come first, and unless a policy turned on default deny the rest passes.
func (s *Snapshot) ciliumStages(w *Workload, dir string) (out []stage, policies []*Policy) {
	st := stage{pass: true}
	for _, p := range s.Policies {
		if !p.applies(dir) || !s.Selects(p, w) {
			continue
		}
		policies = append(policies, p)
		st.pass = st.pass && p.noDefaultDeny[dir]
		for _, r := range p.Rules {
			if r.Direction == dir {
				st.rules = append(st.rules, r)
			}
		}
	}
	if len(policies) == 0 {
		return nil, nil
	}
	sort.SliceStable(st.rules, func(i, j int) bool { return st.rules[i].Action == "Deny" && st.rules[j].Action != "Deny" })
	return []stage{st}, policies
}

// matchesLink: the rule matches a link's other end and its port.
func (s *Snapshot) matchesLink(r *Rule, l *flows.Link) bool {
	other, port := l.To, Port{Number: int(l.Port), Proto: l.Proto}
	if r.Direction == ingress {
		other = l.From
	}
	if !r.matchesPort(s.workload(l.To), port) {
		return false
	}
	e := &r.peer
	if e.any {
		return true
	}
	switch other.Type {
	case flows.Workload:
		w := s.workload(other)
		return w != nil && s.matchesPeer(r, peer{w: w}, port)
	case flows.Public:
		if len(e.names) > 0 && len(l.Domains) > 0 {
			return slices.ContainsFunc(l.Domains, func(d string) bool { return matchesName(e.names, d) })
		}
		if len(e.names) == 0 && len(e.nets) > 0 && len(l.Addrs) > 0 && !l.MoreAddrs {
			return e.outside && slices.ContainsFunc(l.Addrs, e.matchesNets)
		}
		return s.mayMatchInternet(e) // not known: any rule that could have
	case flows.Private:
		if len(l.Addrs) > 0 && !l.MoreAddrs {
			return e.outside && len(e.names) == 0 && slices.ContainsFunc(l.Addrs, e.matchesNets)
		}
		private := func(p netip.Prefix) bool { return slices.ContainsFunc(flows.PrivateNets, p.Overlaps) }
		return e.outside && len(e.names) == 0 && (len(e.nets) == 0 || slices.ContainsFunc(e.nets, private))
	case flows.Host:
		return slices.Contains([]string{"host", "remote-node", "cluster"}, e.special)
	case flows.KubeAPI:
		if s.gke {
			return e.outside && slices.ContainsFunc(l.Addrs, e.matchesNets)
		}
		// Also a node, on clusters that run their own control plane.
		return slices.Contains([]string{"kube-apiserver", "host", "remote-node", "cluster"}, e.special)
	}
	return false
}

// matchesName compares with toFQDNs' patterns, where * stands for any characters
// but dots, and a leading ** for any number of labels.
func matchesName(patterns []string, name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(patterns, func(p string) bool {
		if p == "*" || p == name {
			return true
		}
		if rest, ok := strings.CutPrefix(p, "**."); ok {
			return strings.HasSuffix(name, "."+rest)
		}
		ok, _ := path.Match(strings.ReplaceAll(p, ".", "/"), strings.ReplaceAll(name, ".", "/"))
		return ok
	})
}

// side returns the workload at the end of a link where dir's policies apply.
func (s *Snapshot) side(l *flows.Link, dir string) *Workload {
	if dir == ingress {
		return s.workload(l.To)
	}
	return s.workload(l.From)
}

// ciliumHits counts connections per rule, by evaluating the rules again. Several
// can permit the same connection, and then each counts.
func (s *Snapshot) ciliumHits(links []flows.Link) map[flows.Hit]int64 {
	out := map[flows.Hit]int64{}
	for i := range links {
		l := &links[i]
		for _, dir := range []string{egress, ingress} {
			w := s.side(l, dir)
			if w == nil {
				continue
			}
			passed, denied := l.Allowed, int64(0)
			if slices.Contains(l.DeniedAt, dir) {
				denied = l.Denied
			} else if dir == egress {
				passed += l.Denied // let out, and denied on arrival
			}
			count := func(p *Policy, rule int, n int64) {
				if n > 0 {
					out[flows.Hit{Kind: p.Kind, Namespace: p.Namespace, Name: p.Name, Direction: dir, Rule: rule, Endpoint: w.Namespace}] += n
				}
			}
			_, policies := s.ciliumStages(w, dir)
			explicit := false
			for _, p := range policies {
				for _, r := range p.Rules {
					if r.Direction != dir || !s.matchesLink(r, l) {
						continue
					}
					if r.Action == "Deny" {
						explicit = true
						count(p, r.Index, denied)
					} else {
						count(p, r.Index, passed)
					}
				}
			}
			for _, p := range policies {
				if !explicit && !p.noDefaultDeny[dir] {
					count(p, flows.Implicit, denied)
				}
			}
		}
	}
	return out
}

// Explain adds to Cilium's links what its flows don't say: the policies behind
// a denial that no rule made, and where no policy applies at all.
func (s *Snapshot) Explain(links []flows.Link) {
	if !s.cilium {
		return
	}
	for i := range links {
		l := &links[i]
		l.Open = nil
		for _, dir := range []string{egress, ingress} {
			w := s.side(l, dir)
			if w == nil {
				continue
			}
			_, policies := s.ciliumStages(w, dir)
			if len(policies) == 0 {
				if l.Allowed > 0 {
					l.Open = append(l.Open, dir)
				}
				continue
			}
			if slices.ContainsFunc(l.Policies, func(p flows.Policy) bool { return p.Direction == dir && p.Action == "deny" }) {
				continue // the flow named it
			}
			permitted := slices.ContainsFunc(policies, func(p *Policy) bool {
				return slices.ContainsFunc(p.Rules, func(r *Rule) bool { return r.Direction == dir && r.Action == "Allow" && s.matchesLink(r, l) })
			})
			for _, p := range policies {
				if p.noDefaultDeny[dir] {
					continue
				}
				by := flows.Policy{Kind: p.Kind, Namespace: p.Namespace, Name: p.Name, Direction: dir, Action: "deny", Implicit: true}
				if slices.Contains(l.DeniedAt, dir) {
					l.Policies = append([]flows.Policy{by}, l.Policies...)
				}
				// Both, when audit mode was switched within the window.
				if l.WouldDeny > 0 && !permitted {
					by.Action = "audit"
					l.Staged = append(l.Staged, by)
				}
			}
		}
	}
}

// --- suggestions

// suggestCilium writes a CiliumNetworkPolicy: on Cilium, a plain one can't
// permit the Kubernetes API, nodes or DNS names.
func (s *Snapshot) suggestCilium(w *Workload, dir, window string, links []flows.Link) Suggestion {
	_, covered := s.ciliumStages(w, dir)
	g := Suggestion{Namespace: w.Namespace, Workload: w.Name, Direction: dir, Name: policyName(w.Name, dir), Covered: labels(covered), Trying: []string{}, Warnings: []string{}}
	selector, exact := s.podSelector(w)
	if !exact {
		g.warn("The labels also select other pods in the namespace: the policy would apply to them as well.")
	}

	from := "from"
	if dir == egress {
		from = "to"
	}
	type target struct{ key, peer string } // "toEntities" and one YAML item of it
	byPeer := map[target]map[Port]bool{}
	allow := func(key, peer string, p Port) {
		t := target{key, peer}
		if byPeer[t] == nil {
			byPeer[t] = map[Port]bool{}
		}
		byPeer[t][p] = true
	}
	denied, named := false, false
	for i := range links {
		l := &links[i]
		other := l.From
		if dir == egress {
			other = l.To
		}
		if s.side(l, dir) != w {
			continue
		}
		if l.Allowed == 0 {
			denied = true
			continue
		}
		p := Port{Number: int(l.Port), Proto: l.Proto}
		if p.Proto != "TCP" && p.Proto != "UDP" && p.Proto != "SCTP" {
			g.warn(fmt.Sprintf("%s traffic is left out: add an icmps rule if it is needed.", p.Proto))
			continue
		}
		switch other.Type {
		case flows.Workload:
			if dir == egress && other.Namespace == "kube-system" && p.Number == 53 {
				continue // DNS is always permitted, below
			}
			peer := s.byName[other.Namespace+"/"+other.Name]
			if peer == nil {
				g.warn(fmt.Sprintf("%s/%s no longer runs and is left out.", other.Namespace, other.Name))
				continue
			}
			sel, exact := s.podSelector(peer)
			if !exact {
				g.warn(fmt.Sprintf("The labels of %s/%s also select other pods in its namespace.", peer.Namespace, peer.Name))
			}
			if peer.Namespace != w.Namespace {
				rest := strings.TrimPrefix(strings.TrimPrefix(sel, "matchLabels:\n"), "{}\n")
				sel = "matchLabels:\n  \"k8s:" + ciliumNamespace + "\": " + quote(peer.Namespace) + "\n" + rest
			}
			allow(from+"Endpoints", sel, p)
		case flows.Public:
			if dir == egress && len(l.Domains) > 0 && !l.Unnamed {
				named = true
				for _, d := range l.Domains {
					allow("toFQDNs", "matchName: "+quote(d)+"\n", p)
				}
				continue
			}
			allow(from+"Entities", "world\n", p)
			g.warn(fmt.Sprintf("Permits every address outside the cluster on port %d: flows don't say which they were.", p.Number))
			if dir == egress {
				g.warn("Cilium only knows DNS names where a policy has a dns rule for port 53. Add one, and after a while this suggestion can name them.")
			}
		case flows.KubeAPI:
			allow(from+"Entities", "kube-apiserver\n", p)
		case flows.Host:
			if dir == ingress {
				g.warn(fmt.Sprintf("Traffic from the cluster's nodes to port %d is left out. Cilium always permits a pod's own node (probes), others need the entity remote-node.", p.Number))
				continue
			}
			allow("toEntities", "host\n", p)
			allow("toEntities", "remote-node\n", p)
		default:
			if dir == egress && noReply(*l) {
				g.warn(fmt.Sprintf("Connections to a private address on port %d got no reply and are left out.", p.Number))
				continue
			}
			if len(l.Addrs) == 0 || l.MoreAddrs {
				g.warn(fmt.Sprintf("Traffic with many private addresses on port %d is left out. Add a CIDR rule, or enforcing this breaks it.", p.Number))
				continue
			}
			for _, a := range l.Addrs {
				allow(from+"CIDR", netip.PrefixFrom(a, a.BitLen()).String()+"\n", p)
			}
			g.warn(fmt.Sprintf("Permits the private addresses seen on port %d one by one. Use a range if they change.", p.Number))
		}
	}
	if denied {
		g.warn("Connections that are denied today stay denied.")
	}
	if len(byPeer) == 0 && dir == egress {
		g.warn("No traffic to permit was seen: this policy denies everything but DNS.")
	} else if len(byPeer) == 0 {
		g.warn("No traffic to permit was seen: this policy denies all incoming connections.")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Permits the %s traffic Cilium saw in the last %s, wanted or not: review it.\n", dir, window)
	for _, x := range g.Warnings {
		fmt.Fprintf(&b, "# - %s\n", x)
	}
	fmt.Fprintf(&b, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: %s\n  namespace: %s\nspec:\n  endpointSelector:\n%s  %s:\n",
		quote(g.Name), quote(g.Namespace), indent(selector, 4), dir)
	if dir == egress {
		b.WriteString("    - toEndpoints:\n        - matchLabels:\n            \"k8s:" + ciliumNamespace + "\": \"kube-system\"\n            k8s-app: \"kube-dns\"\n" +
			"      toPorts:\n        - ports:\n            - port: \"53\"\n              protocol: ANY\n")
		if named { // toFQDNs only works with names Cilium saw being looked up
			b.WriteString("          rules:\n            dns:\n              - matchPattern: \"*\"\n")
		}
	} else if len(byPeer) == 0 {
		b.WriteString("    - {} # nothing\n")
	}
	// Peers of a kind with the same ports share a rule.
	rules := map[string][]string{}
	for t, ports := range byPeer {
		k := t.key + "\n" + ciliumPortsYAML(ports)
		rules[k] = append(rules[k], t.peer)
	}
	for _, k := range sortedKeys(rules) {
		key, ports, _ := strings.Cut(k, "\n")
		sort.Strings(rules[k])
		fmt.Fprintf(&b, "    - %s:\n", key)
		for _, p := range rules[k] {
			b.WriteString("        - " + indent(p, 10)[10:])
		}
		b.WriteString("      toPorts:\n        - ports:\n" + ports)
	}
	g.Enforced = b.String()
	return g
}

func ciliumPortsYAML(set map[Port]bool) string {
	var ports []Port
	for p := range set {
		ports = append(ports, p)
	}
	sortPorts(ports)
	var b strings.Builder
	for _, p := range ports {
		fmt.Fprintf(&b, "            - port: \"%d\"\n              protocol: %s\n", p.Number, p.Proto)
	}
	return b.String()
}
