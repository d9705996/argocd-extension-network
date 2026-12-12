package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
)

const (
	egress  = "egress"
	ingress = "ingress"
)

// Policy is a Kubernetes, Calico or Cilium network policy in Calico's terms.
type Policy struct {
	Kind, Namespace, Name, Tier string
	Staged                      bool
	Delete                      bool // a staged deletion
	Created                     time.Time
	Selector                    string // text
	Ingress, Egress             bool   // directions it applies to
	Rules                       []*Rule

	order  float64
	sel    Selector // on the pod
	nsSel  Selector // on its namespace; nil: any
	saSel  Selector // on its service account; nil: any
	notPod bool     // applies to hosts only
	// Directions in which it adds rules, but denies nothing else (Cilium).
	noDefaultDeny map[string]bool
}

// Rule is one rule as Calico numbers them in flow logs.
type Rule struct {
	Direction string
	Index     int // within the direction
	// The rule of the policy's own YAML. Calico splits a Kubernetes rule into
	// one per protocol and peer.
	Origin int
	Action string // Allow, Deny, Pass, Log
	Peer   string // text
	Ports  string // text

	proto, notProto string
	peer            entity
	ports, notPorts []portRange // of the destination
	unsure          string      // a match the analysis can't evaluate

	match []int8 // per workload: 0 unknown, 1 yes, -1 no
}

type portRange struct {
	min, max int
	name     string
}

// entity is the other end of a rule.
type entity struct {
	any           bool
	sel, notSel   Selector
	nsSel         Selector
	sameNS        string // only this namespace
	saNames       []string
	saSel         Selector
	nets, notNets []netip.Prefix
	service       string

	// Cilium: only addresses outside the cluster, never pods.
	outside bool
	names   []string // patterns of DNS names
	special string   // neither pod nor address: host, kube-apiserver, ...
}

func orderOr(o *float64) float64 {
	if o == nil {
		return math.Inf(1)
	}
	return *o
}

// --- Kubernetes NetworkPolicy and StagedKubernetesNetworkPolicy

type k8sPort struct {
	Protocol *string         `json:"protocol"`
	Port     json.RawMessage `json:"port"`
	EndPort  *int            `json:"endPort"`
}

type k8sPeer struct {
	PodSelector       *LabelSelector `json:"podSelector"`
	NamespaceSelector *LabelSelector `json:"namespaceSelector"`
	IPBlock           *struct {
		CIDR   string   `json:"cidr"`
		Except []string `json:"except"`
	} `json:"ipBlock"`
}

type k8sRule struct {
	From  []k8sPeer `json:"from"`
	To    []k8sPeer `json:"to"`
	Ports []k8sPort `json:"ports"`
}

func parseKubernetes(o object, kind string) ([]*Policy, error) {
	var spec struct {
		StagedAction string        `json:"stagedAction"`
		PodSelector  LabelSelector `json:"podSelector"`
		PolicyTypes  []string      `json:"policyTypes"`
		Ingress      []k8sRule     `json:"ingress"`
		Egress       []k8sRule     `json:"egress"`
	}
	if err := json.Unmarshal(o.Spec, &spec); err != nil {
		return nil, err
	}
	p := &Policy{
		Kind: kind, Namespace: o.Metadata.Namespace, Name: o.Metadata.Name, Tier: "default", Created: o.Metadata.CreationTimestamp,
		Staged: strings.HasPrefix(kind, "Staged"), Delete: spec.StagedAction == "Delete", order: 1000, Selector: spec.PodSelector.String(),
		Ingress: slices.Contains(spec.PolicyTypes, "Ingress") || len(spec.PolicyTypes) == 0,
		Egress:  slices.Contains(spec.PolicyTypes, "Egress"),
	}
	var err error
	if p.sel, err = ParseSelector(p.Selector); err != nil {
		return nil, err
	}
	for _, d := range []struct {
		dir   string
		rules []k8sRule
	}{{ingress, spec.Ingress}, {egress, spec.Egress}} {
		index := 0
		for origin, r := range d.rules {
			peers := r.From
			if d.dir == egress {
				peers = r.To
			}
			split, err := splitKubernetesRule(p.Namespace, peers, r.Ports)
			if err != nil {
				return nil, err
			}
			for _, rule := range split {
				rule.Direction, rule.Index, rule.Origin = d.dir, index, origin
				index++
				p.Rules = append(p.Rules, rule)
			}
		}
	}
	return []*Policy{p}, nil
}

// splitKubernetesRule numbers rules as Calico's k8sRuleToCalico does: for each
// protocol, alphabetically, one rule per peer.
func splitKubernetesRule(ns string, peers []k8sPeer, ports []k8sPort) ([]*Rule, error) {
	byProto := map[string][]portRange{}
	if len(ports) == 0 {
		byProto[""] = nil
	}
	for _, kp := range ports {
		proto := "TCP"
		if kp.Protocol != nil {
			proto = strings.ToUpper(*kp.Protocol)
		}
		if len(kp.Port) == 0 || string(kp.Port) == "null" {
			byProto[proto] = nil // every port
			continue
		}
		if have, ok := byProto[proto]; ok && have == nil {
			continue
		}
		pr, err := parsePort(kp.Port)
		if err != nil {
			return nil, err
		}
		if kp.EndPort != nil {
			pr.max = *kp.EndPort
		}
		byProto[proto] = append(byProto[proto], pr)
	}

	type target struct {
		e    entity
		text string
	}
	var targets []target
	for _, peer := range peers {
		if b := peer.IPBlock; b != nil {
			e, err := netEntity([]string{b.CIDR}, b.Except)
			if err != nil {
				return nil, err
			}
			targets = append(targets, target{e, netsText([]string{b.CIDR}, b.Except)})
			continue
		}
		e, text := entity{}, "all pods"
		var err error
		if peer.PodSelector != nil {
			if s := peer.PodSelector.String(); s != "all()" {
				text = "pods with " + s
				if e.sel, err = ParseSelector(s); err != nil {
					return nil, err
				}
			}
		}
		if peer.NamespaceSelector == nil {
			e.sameNS = ns
			text += " in this namespace"
		} else {
			s := peer.NamespaceSelector.String()
			if e.nsSel, err = ParseSelector(s); err != nil {
				return nil, err
			}
			text += namespaceText(s)
		}
		targets = append(targets, target{e, text})
	}
	if len(peers) == 0 {
		targets = []target{{entity{any: true}, "anywhere"}}
	}

	var out []*Rule
	for _, proto := range sortedKeys(byProto) {
		for _, t := range targets {
			out = append(out, &Rule{Action: "Allow", Peer: t.text, Ports: portsText(proto, byProto[proto]), proto: proto, peer: t.e, ports: byProto[proto]})
		}
	}
	return out, nil
}

// --- Calico policies

type calicoEntity struct {
	Nets              []string          `json:"nets"`
	NotNets           []string          `json:"notNets"`
	Selector          string            `json:"selector"`
	NotSelector       string            `json:"notSelector"`
	NamespaceSelector string            `json:"namespaceSelector"`
	Ports             []json.RawMessage `json:"ports"`
	NotPorts          []json.RawMessage `json:"notPorts"`
	ServiceAccounts   *struct {
		Names    []string `json:"names"`
		Selector string   `json:"selector"`
	} `json:"serviceAccounts"`
	Services *struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"services"`
}

type calicoRule struct {
	Action      string          `json:"action"`
	IPVersion   *int            `json:"ipVersion"`
	Protocol    json.RawMessage `json:"protocol"`
	NotProtocol json.RawMessage `json:"notProtocol"`
	HTTP        json.RawMessage `json:"http"`
	Source      calicoEntity    `json:"source"`
	Destination calicoEntity    `json:"destination"`
}

func parseCalico(o object, kind string) ([]*Policy, error) {
	var spec struct {
		StagedAction           string       `json:"stagedAction"`
		Tier                   string       `json:"tier"`
		Order                  *float64     `json:"order"`
		Selector               string       `json:"selector"`
		NamespaceSelector      string       `json:"namespaceSelector"`
		ServiceAccountSelector string       `json:"serviceAccountSelector"`
		Types                  []string     `json:"types"`
		Ingress                []calicoRule `json:"ingress"`
		Egress                 []calicoRule `json:"egress"`
		DoNotTrack             bool         `json:"doNotTrack"`
		PreDNAT                bool         `json:"preDNAT"`
	}
	if err := json.Unmarshal(o.Spec, &spec); err != nil {
		return nil, err
	}
	p := &Policy{
		Kind: kind, Namespace: o.Metadata.Namespace, Name: o.Metadata.Name, Tier: spec.Tier, Created: o.Metadata.CreationTimestamp,
		Staged: strings.HasPrefix(kind, "Staged"), Delete: spec.StagedAction == "Delete", order: orderOr(spec.Order),
		Ingress: slices.Contains(spec.Types, "Ingress"), Egress: slices.Contains(spec.Types, "Egress"),
		notPod: spec.DoNotTrack || spec.PreDNAT,
	}
	if p.Tier == "" {
		p.Tier = "default"
	}
	if len(spec.Types) == 0 { // Calico's default
		p.Egress = len(spec.Egress) > 0
		p.Ingress = len(spec.Ingress) > 0 || !p.Egress
	}
	var parts []string
	for _, s := range []struct {
		text, prefix string
		out          *Selector
	}{
		{spec.Selector, "", &p.sel},
		{spec.NamespaceSelector, "namespace: ", &p.nsSel},
		{spec.ServiceAccountSelector, "service account: ", &p.saSel},
	} {
		sel, err := ParseSelector(s.text)
		if err != nil {
			return nil, err
		}
		if s.prefix == "" || s.text != "" {
			*s.out = sel
		}
		if s.text != "" {
			parts = append(parts, s.prefix+s.text)
		}
	}
	if p.Selector = strings.Join(parts, ", "); p.Selector == "" {
		p.Selector = "all()"
	}
	for _, d := range []struct {
		dir   string
		rules []calicoRule
	}{{ingress, spec.Ingress}, {egress, spec.Egress}} {
		for i, r := range d.rules {
			rule, err := calicoToRule(p.Namespace, d.dir, r)
			if err != nil {
				return nil, err
			}
			rule.Direction, rule.Index, rule.Origin = d.dir, i, i
			p.Rules = append(p.Rules, rule)
		}
	}
	return []*Policy{p}, nil
}

func calicoToRule(ns, dir string, r calicoRule) (*Rule, error) {
	peer, self := r.Source, r.Destination
	if dir == egress {
		peer, self = self, peer
	}
	out := &Rule{Action: r.Action, proto: protocol(r.Protocol), notProto: protocol(r.NotProtocol)}
	var err error
	if out.ports, err = parsePorts(r.Destination.Ports); err != nil {
		return nil, err
	}
	if out.notPorts, err = parsePorts(r.Destination.NotPorts); err != nil {
		return nil, err
	}
	if out.peer, out.Peer, err = calicoPeer(ns, peer); err != nil {
		return nil, err
	}
	out.Ports = portsText(out.proto, out.ports)
	if len(out.notPorts) > 0 {
		out.Ports += " except " + portsText("", out.notPorts)
	}
	switch {
	case len(r.HTTP) > 0 && string(r.HTTP) != "null":
		out.unsure = "an HTTP match"
	case len(r.Source.Ports)+len(r.Source.NotPorts) > 0:
		out.unsure = "source ports"
	case self.Selector != "" || self.NotSelector != "" || self.NamespaceSelector != "" || len(self.Nets)+len(self.NotNets) > 0 || self.ServiceAccounts != nil || self.Services != nil:
		out.unsure = "a match on the selected pods inside a rule"
	}
	return out, nil
}

func calicoPeer(ns string, c calicoEntity) (entity, string, error) {
	e, err := netEntity(c.Nets, c.NotNets)
	if err != nil {
		return e, "", err
	}
	e.any = false
	var text []string
	if c.Selector != "" {
		if e.sel, err = ParseSelector(c.Selector); err != nil {
			return e, "", err
		}
		text = append(text, "pods with "+c.Selector)
	}
	if c.NotSelector != "" {
		if e.notSel, err = ParseSelector(c.NotSelector); err != nil {
			return e, "", err
		}
		text = append(text, "not "+c.NotSelector)
	}
	if sa := c.ServiceAccounts; sa != nil {
		e.saNames = sa.Names
		if sa.Selector != "" {
			if e.saSel, err = ParseSelector(sa.Selector); err != nil {
				return e, "", err
			}
		}
		text = append(text, "service account "+strings.Join(append(append([]string{}, sa.Names...), sa.Selector), " "))
	}
	if c.NamespaceSelector != "" {
		if e.nsSel, err = ParseSelector(c.NamespaceSelector); err != nil {
			return e, "", err
		}
		if len(text) == 0 {
			text = append(text, "all pods")
		}
		text[len(text)-1] += namespaceText(c.NamespaceSelector)
	} else if ns != "" && len(text) > 0 {
		e.sameNS = ns
		text[len(text)-1] += " in this namespace"
	}
	if c.Services != nil {
		svcNS := c.Services.Namespace
		if svcNS == "" {
			svcNS = ns
		}
		e.service = svcNS + "/" + c.Services.Name
		text = append(text, "service "+e.service)
	}
	if len(c.Nets)+len(c.NotNets) > 0 {
		text = append(text, netsText(c.Nets, c.NotNets))
	}
	if len(text) == 0 {
		e.any = true
		return e, "anywhere", nil
	}
	return e, strings.Join(text, ", "), nil
}

// --- parts

func netEntity(nets, notNets []string) (entity, error) {
	var e entity
	for _, x := range []struct {
		in  []string
		out *[]netip.Prefix
	}{{nets, &e.nets}, {notNets, &e.notNets}} {
		for _, n := range x.in {
			p, err := parseNet(n)
			if err != nil {
				return e, err
			}
			*x.out = append(*x.out, p)
		}
	}
	return e, nil
}

func parseNet(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err
}

func publicNet(s string) bool {
	p, err := parseNet(s)
	return err == nil && isPublic(p)
}

// isPublic: the range is not entirely private.
func isPublic(p netip.Prefix) bool {
	for _, private := range flows.PrivateNets {
		if private.Bits() <= p.Bits() && private.Contains(p.Addr()) {
			return false
		}
	}
	return true
}

func protocol(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.ToUpper(s)
	}
	var n int
	if json.Unmarshal(raw, &n) != nil {
		return ""
	}
	switch n {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 132:
		return "SCTP"
	case 1:
		return "ICMP"
	}
	return strconv.Itoa(n)
}

func parsePorts(in []json.RawMessage) ([]portRange, error) {
	var out []portRange
	for _, raw := range in {
		p, err := parsePort(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// parsePort reads 80, "80", "8000:9000" or "http".
func parsePort(raw json.RawMessage) (portRange, error) {
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return portRange{min: n, max: n}, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return portRange{}, fmt.Errorf("port %s: %w", raw, err)
	}
	if n, err := strconv.Atoi(s); err == nil {
		return portRange{min: n, max: n}, nil
	}
	if a, b, ok := strings.Cut(s, ":"); ok {
		lo, err1 := strconv.Atoi(a)
		hi, err2 := strconv.Atoi(b)
		if err1 != nil || err2 != nil {
			return portRange{}, fmt.Errorf("port %q", s)
		}
		return portRange{min: lo, max: hi}, nil
	}
	return portRange{name: s}, nil
}

func portsText(proto string, ports []portRange) string {
	var parts []string
	for _, p := range ports {
		switch {
		case p.name != "":
			parts = append(parts, p.name)
		case p.min == p.max:
			parts = append(parts, strconv.Itoa(p.min))
		default:
			parts = append(parts, fmt.Sprintf("%d-%d", p.min, p.max))
		}
	}
	list := strings.Join(parts, ", ")
	switch {
	case proto == "" && list == "":
		return "any port"
	case list == "":
		return "any " + proto + " port"
	case proto == "":
		return list
	}
	return proto + " " + list
}

func netsText(nets, not []string) string {
	s := "addresses"
	if len(nets) > 0 {
		s += " in " + strings.Join(nets, ", ")
	}
	if len(not) > 0 {
		s += " except " + strings.Join(not, ", ")
	}
	return s
}

func namespaceText(sel string) string {
	if sel == "all()" {
		return " in any namespace"
	}
	for _, q := range []string{"'", `"`} {
		if name, ok := strings.CutPrefix(sel, "kubernetes.io/metadata.name == "+q); ok && strings.Count(name, q) == 1 && strings.HasSuffix(name, q) {
			return " in namespace " + strings.TrimSuffix(name, q)
		}
	}
	return " in namespaces with " + sel
}

// --- evaluation

func (p *Policy) applies(dir string) bool {
	if dir == ingress {
		return p.Ingress
	}
	return p.Egress
}

// Selects reports whether the policy polices a workload.
func (s *Snapshot) Selects(p *Policy, w *Workload) bool {
	return !p.notPod && (p.Namespace == "" || p.Namespace == w.Namespace) && p.sel(w.Labels) &&
		(p.nsSel == nil || p.nsSel(s.namespaces[w.Namespace])) && (p.saSel == nil || p.saSel(w.saLabels))
}

// stage is a tier's policies that apply to a workload in one direction.
type stage struct {
	pass  bool // what happens when no rule matches
	rules []*Rule
}

// stages returns the enforced policies that apply, in evaluation order.
func (s *Snapshot) stages(w *Workload, dir string) (out []stage, policies []*Policy) {
	if s.cilium {
		return s.ciliumStages(w, dir)
	}
	for _, t := range s.tiers {
		st, found := stage{pass: t.defaultPass}, false
		for _, p := range s.Policies {
			if p.Staged || p.Tier != t.name || !p.applies(dir) || !s.Selects(p, w) {
				continue
			}
			found = true
			policies = append(policies, p)
			for _, r := range p.Rules {
				if r.Direction == dir {
					st.rules = append(st.rules, r)
				}
			}
		}
		if found {
			out = append(out, st)
		}
	}
	return out, policies
}

// peer is the other end of a connection: a workload, or an address.
type peer struct {
	w  *Workload
	ip netip.Addr
}

// allows evaluates policies for a connection to port on dst (nil: outside).
func (s *Snapshot) allows(stages []stage, other peer, dst *Workload, port Port) bool {
next:
	for _, st := range stages {
		for _, r := range st.rules {
			if r.unsure != "" && r.Action == "Deny" || !r.matchesPort(dst, port) || !s.matchesPeer(r, other, port) {
				continue
			}
			switch r.Action {
			case "Allow":
				return true
			case "Deny":
				return false
			case "Pass":
				continue next
			}
		}
		if !st.pass {
			return false
		}
	}
	return true // no policy applies, or every tier passed: Calico's profile allows
}

func (r *Rule) matchesPort(dst *Workload, port Port) bool {
	if r.proto != "" && r.proto != port.Proto || r.notProto != "" && r.notProto == port.Proto {
		return false
	}
	in := func(ranges []portRange) bool {
		for _, pr := range ranges {
			if pr.name == "" {
				if port.Number >= pr.min && port.Number <= pr.max {
					return true
				}
			} else if dst != nil {
				for _, n := range dst.named {
					if n.Name == pr.name && n.Number == port.Number && n.Proto == port.Proto {
						return true
					}
				}
			}
		}
		return false
	}
	return (len(r.ports) == 0 || in(r.ports)) && !in(r.notPorts)
}

func (s *Snapshot) matchesPeer(r *Rule, other peer, port Port) bool {
	if r.peer.any {
		return true
	}
	if other.w == nil {
		return r.peer.matchesAddr(other.ip)
	}
	if r.peer.service != "" && !slices.ContainsFunc(other.w.services[r.peer.service], func(p Port) bool {
		return r.Direction == ingress || p.Number == port.Number && p.Proto == port.Proto
	}) {
		return false
	}
	// The rest doesn't depend on the port: evaluate it once per workload.
	if r.match == nil {
		r.match = make([]int8, len(s.Workloads))
	}
	if m := &r.match[other.w.idx]; *m == 0 {
		*m = -1
		if s.matchesWorkload(&r.peer, other.w) {
			*m = 1
		}
	}
	return r.match[other.w.idx] == 1
}

func (s *Snapshot) matchesWorkload(e *entity, w *Workload) bool {
	return !e.outside && (e.special == "" || e.special == "cluster") && (e.sameNS == "" || e.sameNS == w.Namespace) &&
		(e.nsSel == nil || e.nsSel(nsLabels(s.namespaces[w.Namespace]))) &&
		(e.sel == nil || e.sel(w.Labels)) && (e.notSel == nil || !e.notSel(w.Labels)) &&
		(len(e.saNames) == 0 || slices.Contains(e.saNames, w.Labels[labelServiceAccount])) &&
		(e.saSel == nil || e.saSel(w.saLabels)) &&
		e.matchesNets(w.ip)
}

// nsLabels lets global() tell a pod's namespace from no namespace.
func nsLabels(l map[string]string) map[string]string {
	out := map[string]string{labelNamespace: l[labelName]}
	for k, v := range l {
		out[k] = v
	}
	return out
}

func (e *entity) matchesNets(ip netip.Addr) bool {
	in := func(p netip.Prefix) bool { return p.Contains(ip) }
	return (len(e.nets) == 0 || slices.ContainsFunc(e.nets, in)) && !slices.ContainsFunc(e.notNets, in)
}

// matchesAddr: an address without labels only matches rules without selectors.
func (e *entity) matchesAddr(ip netip.Addr) bool {
	return e.special == "" && len(e.names) == 0 && e.sel == nil && e.nsSel == nil && e.sameNS == "" && len(e.saNames) == 0 && e.saSel == nil && e.service == "" && e.matchesNets(ip)
}

// Two unrelated public addresses: rules that allow both allow "the internet",
// rather than one partner's range.
var probes = []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("203.119.1.1")}

// outside tells how much of the internet the policies let through: all, some
// (certain addresses or ports), or none.
func (s *Snapshot) outside(stages []stage, dst *Workload, port Port) string {
	all := true
	for _, ip := range probes {
		all = all && s.allows(stages, peer{ip: ip}, dst, port)
	}
	if all {
		return "all"
	}
	for _, st := range stages {
		for _, r := range st.rules {
			if r.Action == "Allow" && (dst == nil || r.matchesPort(dst, port)) && s.mayMatchInternet(&r.peer) {
				return "some"
			}
		}
	}
	return "none"
}

func (s *Snapshot) mayMatchInternet(e *entity) bool {
	if e.special != "" {
		return false
	}
	if len(e.names) > 0 || e.outside && len(e.nets) == 0 {
		return true
	}
	if len(e.nets) > 0 {
		return slices.ContainsFunc(e.nets, isPublic)
	}
	if e.any || len(e.notNets) > 0 && e.sel == nil && e.nsSel == nil {
		return true
	}
	if e.service != "" || len(e.saNames) > 0 || e.saSel != nil {
		return false
	}
	return slices.ContainsFunc(s.sets, func(n networkSet) bool {
		return n.public && (e.sameNS == "" || e.sameNS == n.namespace) && (e.sel == nil || e.sel(n.labels)) && (e.notSel == nil || !e.notSel(n.labels)) &&
			(e.nsSel == nil || n.namespace == "" && e.nsSel(map[string]string{}) || n.namespace != "" && e.nsSel(nsLabels(s.namespaces[n.namespace])))
	})
}

func sortPorts(p []Port) {
	sort.Slice(p, func(i, j int) bool {
		return p[i].Number < p[j].Number || p[i].Number == p[j].Number && p[i].Proto < p[j].Proto
	})
}
