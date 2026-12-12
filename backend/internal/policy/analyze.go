package policy

import (
	"sort"
	"strings"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
)

// Analysis compares permitted access with traffic.
type Analysis struct {
	Incoming []Incoming `json:"incoming"`
	Outgoing []Outgoing `json:"outgoing"`
	Policies []Report   `json:"policies"`
	// Pairs of namespaces, for the matrix. Only for the whole cluster.
	Pairs []Pair   `json:"pairs,omitempty"`
	Notes []string `json:"notes,omitempty"`
}

// Incoming is who may, and who did, connect to one port of a workload.
type Incoming struct {
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
	Port      int    `json:"port"`
	Proto     string `json:"proto"`
	PortName  string `json:"portName,omitempty"`
	// Enforced ingress policies that select the workload; none: open to all.
	Policies []string `json:"policies"`
	// Other workloads in the cluster, how many of them may connect (their own
	// egress policies included), and how many of those did not.
	Total    int    `json:"total"`
	Allowed  int    `json:"allowed"`
	Unused   int    `json:"unused"`
	Internet string `json:"internet"` // what policies admit from outside: all, some, none
	// Who may connect, by namespace. Left out when everyone may.
	Peers []Peer `json:"peers,omitempty"`
	// Namespaces left out of Peers because the reader may not know them.
	HiddenPeers int    `json:"hiddenPeers,omitempty"`
	Users       []User `json:"users"`
}

type Peer struct {
	Namespace string   `json:"namespace"`
	Allowed   int      `json:"allowed"`
	Total     int      `json:"total"`
	Workloads []string `json:"workloads"` // that may connect
}

// User is an endpoint with allowed traffic.
type User struct {
	flows.Endpoint
	Connections int64 `json:"connections"`
	// The current policies don't permit it: they changed after the traffic.
	Closed bool `json:"closed,omitempty"`
}

// Outgoing is what a workload may, and did, reach.
type Outgoing struct {
	Namespace string   `json:"namespace"`
	Workload  string   `json:"workload"`
	Policies  []string `json:"policies"` // enforced egress policies
	Internet  string   `json:"internet"` // all, some, none
	// Connections to the internet that were allowed.
	InternetUsed int64 `json:"internetUsed"`
	// Ports of other workloads it may reach, and how many of those it did.
	Reachable int `json:"reachable"`
	Reached   int `json:"reached"`
}

type Pair struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Of every combination of workload and port between the two namespaces.
	Total   int `json:"total"`
	Allowed int `json:"allowed"`
	Used    int `json:"used"`
}

// Report is a policy and what its rules did.
type Report struct {
	Kind      string       `json:"kind"`
	Namespace string       `json:"namespace,omitempty"`
	Name      string       `json:"name"`
	Tier      string       `json:"tier"`
	Staged    bool         `json:"staged"`
	Delete    bool         `json:"delete,omitempty"`
	Created   time.Time    `json:"created"`
	Selector  string       `json:"selector"`
	Types     []string     `json:"types"`
	Workloads []string     `json:"workloads"` // selected, "<namespace>/<name>"
	Rules     []RuleReport `json:"rules"`
	// Connections that no rule matched, and were dropped for it (staged: would
	// be). Calico names one policy when several select the pod.
	Unmatched map[string]int64 `json:"unmatched,omitempty"` // by direction
	// Staged policies: the traffic it would deny.
	WouldDeny []flows.Link `json:"wouldDeny,omitempty"`
	// The reader may not see the rules (a cluster-wide policy).
	RulesHidden bool `json:"rulesHidden,omitempty"`

	hits map[flows.Hit]int64
	// Position in Rules of each of Calico's rules, by direction and index.
	position map[string][]int
}

type RuleReport struct {
	Direction string   `json:"direction"`
	Action    string   `json:"action"`
	Peers     []string `json:"peers"`
	Ports     []string `json:"ports"`
	Hits      int64    `json:"hits"`
}

// Analyze compares the snapshot with a window's traffic. Not safe for
// concurrent use of one snapshot.
func (s *Snapshot) Analyze(links []flows.Link, hits map[flows.Hit]int64) *Analysis {
	a := &Analysis{Incoming: []Incoming{}, Outgoing: []Outgoing{}, Policies: []Report{}, Notes: s.Notes}

	if s.cilium {
		hits = s.ciliumHits(links)
	}

	// Who did connect to whom.
	type target struct {
		w    *Workload
		port Port
	}
	seen := map[target][]flows.Link{}
	internet := map[*Workload]int64{}
	observed := map[*Workload][]Port{}
	for _, l := range links {
		from, to := s.workload(l.From), s.workload(l.To)
		if from != nil && l.To.Type == flows.Public {
			internet[from] += l.Allowed
		}
		if to == nil || l.Port == 0 {
			continue
		}
		p := Port{Number: int(l.Port), Proto: l.Proto}
		if l.Allowed > 0 {
			observed[to] = append(observed[to], p)
			seen[target{to, p}] = append(seen[target{to, p}], l)
		}
	}

	in, out := make([][]stage, len(s.Workloads)), make([][]stage, len(s.Workloads))
	for i, w := range s.Workloads {
		var egressPolicies []*Policy
		in[i], _ = s.stages(w, ingress)
		out[i], egressPolicies = s.stages(w, egress)
		a.Outgoing = append(a.Outgoing, Outgoing{
			Namespace: w.Namespace, Workload: w.Name, Policies: labels(egressPolicies),
			Internet: s.outside(out[i], nil, Port{Number: 61234, Proto: "TCP"}), InternetUsed: internet[w],
		})
	}

	pairs := map[[2]string]*Pair{}
	for _, dst := range s.Workloads {
		ports := &Workload{Ports: append([]Port{}, dst.Ports...)}
		for _, p := range observed[dst] {
			ports.addPort(p)
		}
		sortPorts(ports.Ports)
		_, policies := s.stages(dst, ingress)
		for _, port := range ports.Ports {
			row := Incoming{
				Namespace: dst.Namespace, Workload: dst.Name, Port: port.Number, Proto: port.Proto, PortName: port.Name,
				Policies: labels(policies), Internet: s.outside(in[dst.idx], dst, port), Users: []User{},
			}
			used := map[*Workload]bool{}
			var links []flows.Link
			links = append(links, seen[target{dst, Port{Number: port.Number, Proto: port.Proto}}]...)
			peers := map[string]*Peer{}
			closed := map[*Workload]bool{}
			for _, l := range links {
				if w := s.workload(l.From); w != nil {
					used[w] = true
				}
			}
			for _, src := range s.Workloads {
				if src == dst {
					continue
				}
				row.Total++
				group := peers[src.Namespace]
				if group == nil {
					group = &Peer{Namespace: src.Namespace, Workloads: []string{}}
					peers[src.Namespace] = group
				}
				group.Total++
				key := [2]string{src.Namespace, dst.Namespace}
				pair := pairs[key]
				if pair == nil {
					pair = &Pair{From: src.Namespace, To: dst.Namespace}
					pairs[key] = pair
				}
				pair.Total++
				if used[src] {
					pair.Used++
				}
				if !s.allows(out[src.idx], peer{w: dst}, dst, port) || !s.allows(in[dst.idx], peer{w: src}, dst, port) {
					closed[src] = true
					continue
				}
				row.Allowed++
				group.Allowed++
				group.Workloads = append(group.Workloads, src.Name)
				pair.Allowed++
				a.Outgoing[src.idx].Reachable++
				if used[src] {
					a.Outgoing[src.idx].Reached++
				} else {
					row.Unused++
				}
			}
			if row.Allowed < row.Total {
				for _, ns := range sortedKeys(peers) {
					if peers[ns].Allowed > 0 {
						row.Peers = append(row.Peers, *peers[ns])
					}
				}
			}
			for _, l := range links {
				row.Users = append(row.Users, User{Endpoint: l.From, Connections: l.Allowed, Closed: closed[s.workload(l.From)]})
			}
			sort.SliceStable(row.Users, func(i, j int) bool { return row.Users[i].Connections > row.Users[j].Connections })
			a.Incoming = append(a.Incoming, row)
		}
	}
	sort.Slice(a.Incoming, func(i, j int) bool {
		x, y := a.Incoming[i], a.Incoming[j]
		if x.Namespace+"/"+x.Workload != y.Namespace+"/"+y.Workload {
			return x.Namespace+"/"+x.Workload < y.Namespace+"/"+y.Workload
		}
		return x.Port < y.Port
	})
	sort.Slice(a.Outgoing, func(i, j int) bool {
		x, y := a.Outgoing[i], a.Outgoing[j]
		return x.Namespace+"/"+x.Workload < y.Namespace+"/"+y.Workload
	})
	for _, p := range pairs {
		a.Pairs = append(a.Pairs, *p)
	}
	sort.Slice(a.Pairs, func(i, j int) bool {
		x, y := a.Pairs[i], a.Pairs[j]
		return x.From < y.From || x.From == y.From && x.To < y.To
	})

	byPolicy := map[[3]string]map[flows.Hit]int64{}
	for h, n := range hits {
		k := [3]string{h.Kind, h.Namespace, h.Name}
		if byPolicy[k] == nil {
			byPolicy[k] = map[flows.Hit]int64{}
		}
		byPolicy[k][h] = n
	}
	for _, p := range s.Policies {
		r := s.report(p, links)
		r.hits = byPolicy[[3]string{p.Kind, p.Namespace, p.Name}]
		r.count("")
		a.Policies = append(a.Policies, r)
	}
	return a
}

func (s *Snapshot) workload(e flows.Endpoint) *Workload {
	if e.Type != flows.Workload {
		return nil
	}
	return s.byName[e.Namespace+"/"+e.Name]
}

func labels(policies []*Policy) []string {
	out := []string{}
	for _, p := range policies {
		out = append(out, join(p.Namespace, p.Name))
	}
	return out
}

func (s *Snapshot) report(p *Policy, links []flows.Link) Report {
	r := Report{
		Kind: p.Kind, Namespace: p.Namespace, Name: p.Name, Tier: p.Tier, Staged: p.Staged, Delete: p.Delete,
		Created: p.Created, Selector: p.Selector, Types: []string{}, Workloads: []string{}, Rules: []RuleReport{},
		position: map[string][]int{},
	}
	for _, dir := range []string{ingress, egress} {
		if p.applies(dir) {
			r.Types = append(r.Types, dir)
		}
	}
	for _, w := range s.Workloads {
		if s.Selects(p, w) {
			r.Workloads = append(r.Workloads, w.Namespace+"/"+w.Name)
		}
	}
	var last [2]any
	for _, rule := range p.Rules {
		if !p.applies(rule.Direction) {
			continue
		}
		// Rules are in order, so a new origin is a new line.
		key := [2]any{rule.Direction, rule.Origin}
		if key != last {
			r.Rules, last = append(r.Rules, RuleReport{Direction: rule.Direction, Action: rule.Action}), key
		}
		i := len(r.Rules) - 1
		r.position[rule.Direction] = append(r.position[rule.Direction], i)
		x := &r.Rules[i]
		x.Peers, x.Ports = appendNew(x.Peers, rule.Peer), appendNew(x.Ports, rule.Ports)
	}
	if p.Staged {
		for _, l := range links {
			for _, d := range l.Staged {
				if d.Kind == p.Kind && d.Namespace == p.Namespace && d.Name == p.Name {
					r.WouldDeny = append(r.WouldDeny, l)
					break
				}
			}
		}
	}
	return r
}

// count fills in the numbers from the flows of one namespace's pods, or all.
func (r *Report) count(ns string) {
	for i := range r.Rules {
		r.Rules[i].Hits = 0
	}
	r.Unmatched = nil
	for h, n := range r.hits {
		if ns != "" && h.Endpoint != ns {
			continue
		}
		if h.Rule == flows.Implicit {
			if r.Unmatched == nil {
				r.Unmatched = map[string]int64{}
			}
			r.Unmatched[h.Direction] += n
		} else if pos := r.position[h.Direction]; h.Rule >= 0 && h.Rule < len(pos) {
			// Out of range: the policy had more rules when the traffic passed.
			r.Rules[pos[h.Rule]].Hits += n
		}
	}
}

func appendNew(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// ForNamespace keeps what concerns the pods of one namespace, for readers who
// may only see that one. Other namespaces appear only where there was traffic
// with them, as on the map.
func (a *Analysis) ForNamespace(ns string) *Analysis {
	out := &Analysis{Incoming: []Incoming{}, Outgoing: []Outgoing{}, Policies: []Report{}}
	if len(a.Notes) > 0 {
		// The notes themselves name other namespaces' policies.
		out.Notes = []string{"Some of the cluster's policies could not be fully analysed: the access shown may differ from what they permit"}
	}
	for _, r := range a.Incoming {
		if r.Namespace != ns {
			continue
		}
		known := map[string]bool{ns: true}
		for _, u := range r.Users {
			known[u.Namespace] = true
		}
		peers := r.Peers
		r.Peers = nil
		for _, p := range peers {
			if known[p.Namespace] {
				r.Peers = append(r.Peers, p.visible(ns, r.Users))
			} else {
				r.HiddenPeers++
			}
		}
		out.Incoming = append(out.Incoming, r)
	}
	for _, r := range a.Outgoing {
		if r.Namespace == ns {
			out.Outgoing = append(out.Outgoing, r)
		}
	}
	for _, r := range a.Policies {
		var mine []string
		for _, w := range r.Workloads {
			if strings.HasPrefix(w, ns+"/") {
				mine = append(mine, w)
			}
		}
		if r.Namespace != ns && (r.Namespace != "" || len(mine) == 0) {
			continue
		}
		r.Workloads = append([]string{}, mine...)
		r.Rules = append([]RuleReport{}, r.Rules...)
		r.count(ns)
		r.WouldDeny = flows.ForNamespace(r.WouldDeny, ns)
		if r.Namespace == "" {
			r.Rules, r.RulesHidden, r.Selector = []RuleReport{}, true, ""
		}
		out.Policies = append(out.Policies, r)
	}
	return out
}

// visible names only the workloads of another namespace that had traffic.
func (p Peer) visible(ns string, users []User) Peer {
	if p.Namespace == ns {
		return p
	}
	names := []string{}
	for _, u := range users {
		if u.Namespace == p.Namespace {
			names = appendNew(names, u.Name)
		}
	}
	p.Workloads = names
	return p
}
