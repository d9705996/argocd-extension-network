package hubble

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unique"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	flowpb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble/proto/flow"
)

const (
	keep       = 24 * time.Hour
	maxKeys    = 20_000 // links per bucket: bounds memory on very busy clusters
	maxDomains = 20     // per link
	maxAddrs   = 50     // per link
)

// Types of Hubble events (Cilium's monitor API).
const (
	eventDrop    = 1
	eventTrace   = 4
	eventVerdict = 5
	eventL7      = 129
)

// key identifies a link.
type key struct {
	from, to flows.Endpoint
	proto    string
	port     int64
}

// pair is two endpoints, the one that connected first.
type pair struct{ from, to flows.Endpoint }

// count is what was seen of a link. One connection causes several events, on
// up to two nodes, so each kind is counted on its own and finish combines them.
type count struct {
	arrived int64 // reached the destination pod
	left    int64 // left the source's node, or for something outside the cluster
	active  bool  // packets of a connection, maybe older than the window
	// By direction: 0 egress, 1 ingress.
	allowed [2]int64 // policy verdicts; none where no policy applies
	denied  [2]int64 // policy verdicts
	dropped [2]int64 // the same denials again, as drops
	refused [2]int64 // requests refused by a rule for HTTP, DNS, ...
	audited [2]int64 // would be denied, but for Cilium's audit mode

	service  string
	policies []flows.Policy
	domains  []string
	unnamed  bool
	addrs    []netip.Addr // outside the cluster
	more     bool         // than maxAddrs
}

// bucket is the traffic of a span of time.
type bucket struct {
	start   time.Time
	width   time.Duration
	links   map[unique.Handle[key]]*count
	replied map[unique.Handle[pair]]bool
	partial bool // events were lost, or there were more than maxKeys links
}

func (b *bucket) end() time.Time { return b.start.Add(b.width) }

// Older traffic is kept in wider buckets: a day of minutes would need far more
// memory, and nobody asks for minute 1 of yesterday.
var levels = []struct{ width, age time.Duration }{
	{time.Minute, 20 * time.Minute},
	{5 * time.Minute, 80 * time.Minute},
	{30 * time.Minute, keep + 30*time.Minute},
}

// store aggregates flows in memory.
type store struct {
	cni     string
	mu      sync.Mutex
	buckets []*bucket // any order
	first   time.Time // of the first flow ever seen
	last    time.Time // of the newest
	compact time.Time
}

func (s *store) bucket(t time.Time, width time.Duration) *bucket {
	start := t.Truncate(width)
	for i := len(s.buckets) - 1; i >= 0; i-- {
		if b := s.buckets[i]; b.width == width && b.start.Equal(start) {
			return b
		}
	}
	b := &bucket{start: start, width: width, links: map[unique.Handle[key]]*count{}, replied: map[unique.Handle[pair]]bool{}}
	s.buckets = append(s.buckets, b)
	return b
}

// widthFor returns the width of buckets of an age, 0 if it is too old to keep.
func widthFor(age time.Duration) time.Duration {
	for _, l := range levels {
		if age < l.age {
			return l.width
		}
	}
	return 0
}

// roll moves what got older into wider buckets. The caller holds mu.
func (s *store) roll(now time.Time) {
	if now.Sub(s.compact) < time.Minute {
		return
	}
	s.compact = now
	old := s.buckets
	s.buckets = nil
	// The widest first, so that they are there to be merged into.
	slices.SortFunc(old, func(a, b *bucket) int { return int(b.width - a.width) })
	for _, b := range old {
		switch width := widthFor(now.Sub(b.end())); {
		case width > b.width:
			s.bucket(b.start, width).merge(b)
		case width > 0:
			s.buckets = append(s.buckets, b)
		}
	}
}

func (b *bucket) merge(o *bucket) {
	b.partial = b.partial || o.partial
	for k, c := range o.links {
		if have := b.count(k); have != nil {
			have.merge(c)
		}
	}
	for p := range o.replied {
		b.replied[p] = true
	}
}

func (b *bucket) count(k unique.Handle[key]) *count {
	c := b.links[k]
	if c == nil {
		if len(b.links) >= maxKeys {
			b.partial = true
			return nil
		}
		c = &count{}
		b.links[k] = c
	}
	return c
}

func (c *count) merge(o *count) {
	c.arrived += o.arrived
	c.left += o.left
	c.active = c.active || o.active
	for d := range 2 {
		c.allowed[d] += o.allowed[d]
		c.denied[d] += o.denied[d]
		c.dropped[d] += o.dropped[d]
		c.refused[d] += o.refused[d]
		c.audited[d] += o.audited[d]
	}
	if o.service != "" {
		c.service = o.service
	}
	for _, p := range o.policies {
		c.addPolicy(p)
	}
	c.addDomains(o.domains)
	c.unnamed = c.unnamed || o.unnamed
	for _, a := range o.addrs {
		c.addAddr(a)
	}
	c.more = c.more || o.more
}

func (c *count) addAddr(a netip.Addr) {
	if slices.Contains(c.addrs, a) {
		return
	}
	if len(c.addrs) >= maxAddrs {
		c.more = true
		return
	}
	c.addrs = append(c.addrs, a)
}

func (c *count) addPolicy(p flows.Policy) {
	if !slices.Contains(c.policies, p) {
		c.policies = append(c.policies, p)
	}
}

func (c *count) addDomains(names []string) {
	for _, n := range names {
		if n = strings.TrimSuffix(n, "."); slices.Contains(c.domains, n) {
			continue
		}
		if len(c.domains) >= maxDomains {
			c.unnamed = true
			return
		}
		c.domains = append(c.domains, n)
	}
}

// lost records that Hubble could not keep up.
func (s *store) lost(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bucket(now, levels[0].width).partial = true
}

// add counts one event.
func (s *store) add(f *flowpb.Flow, now time.Time) {
	t := f.GetTime().AsTime()
	if f.GetTime() == nil || t.After(now) {
		t = now // clocks differ
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll(now)
	width := widthFor(now.Sub(t))
	if width == 0 {
		return
	}
	b := s.bucket(t, width)
	if s.first.IsZero() || t.Before(s.first) {
		s.first = t
	}
	if t.After(s.last) {
		s.last = t
	}

	proto, sport, dport := ports(f.GetL4())
	reply := f.GetIsReply().GetValue() || f.GetTraceReason() == flowpb.TraceReason_REPLY
	src, dst := f.GetSource(), f.GetDestination()
	srcIP, dstIP := f.GetIP().GetSource(), f.GetIP().GetDestination()
	if reply {
		src, dst, srcIP, dstIP, dport = dst, src, dstIP, srcIP, sport
	}
	from, ok1 := endpoint(src, srcIP, 0)
	to, ok2 := endpoint(dst, dstIP, dport)
	if proto == "" || !ok1 || !ok2 || from.Type != flows.Workload && to.Type != flows.Workload {
		return // nothing a network policy for pods decides about
	}
	if reply {
		if f.GetEventType().GetType() == eventTrace {
			b.replied[unique.Make(pair{from, to})] = true
		}
		return
	}

	dir := 0
	if f.GetTrafficDirection() == flowpb.TrafficDirection_INGRESS {
		dir = 1
	}
	var update func(*count)
	switch f.GetEventType().GetType() {
	case eventTrace:
		fresh := f.GetTraceReason() == flowpb.TraceReason_NEW
		switch f.GetTraceObservationPoint() {
		case flowpb.TraceObservationPoint_TO_ENDPOINT:
			update = func(c *count) {
				c.active = true
				if fresh {
					c.arrived++
				}
			}
		case flowpb.TraceObservationPoint_TO_STACK, flowpb.TraceObservationPoint_TO_OVERLAY, flowpb.TraceObservationPoint_TO_NETWORK:
			update = func(c *count) {
				if fresh {
					c.left++
				} else {
					c.active = true
				}
			}
		default:
			return
		}
	case eventVerdict:
		switch f.GetVerdict() {
		case flowpb.Verdict_FORWARDED, flowpb.Verdict_REDIRECTED:
			update = func(c *count) { c.allowed[dir]++ }
		case flowpb.Verdict_AUDIT:
			update = func(c *count) { c.audited[dir]++ }
		case flowpb.Verdict_DROPPED:
			update = func(c *count) { c.denied[dir]++ }
		default:
			return
		}
	case eventDrop:
		switch f.GetDropReasonDesc() {
		case flowpb.DropReason_POLICY_DENIED, flowpb.DropReason_POLICY_DENY, flowpb.DropReason_AUTH_REQUIRED:
			update = func(c *count) { c.dropped[dir]++ }
		default:
			return // not a policy's doing
		}
	case eventL7:
		if f.GetVerdict() != flowpb.Verdict_DROPPED {
			return
		}
		update = func(c *count) { c.refused[dir]++ }
	default:
		return
	}

	c := b.count(unique.Make(key{from, to, proto, dport}))
	if c == nil {
		return
	}
	update(c)
	if svc := f.GetDestinationService(); svc.GetName() != "" {
		c.service = svc.GetNamespace() + "/" + svc.GetName()
	}
	for _, x := range []struct {
		e  flows.Endpoint
		ip string
	}{{from, srcIP}, {to, dstIP}} {
		if a, err := netip.ParseAddr(x.ip); err == nil && (x.e.Type == flows.Public || x.e.Type == flows.Private || s.cni == flows.GKE && x.e.Type == flows.KubeAPI) {
			c.addAddr(a)
		}
	}
	if to.Type == flows.Public {
		if names := f.GetDestinationNames(); len(names) > 0 {
			c.addDomains(names)
		} else if f.GetEventType().GetType() != eventTrace || f.GetTraceReason() == flowpb.TraceReason_NEW {
			c.unnamed = true
		}
	}
	for _, x := range []struct {
		dir, action string
		list        []*flowpb.Policy
	}{
		{"egress", "allow", f.GetEgressAllowedBy()}, {"ingress", "allow", f.GetIngressAllowedBy()},
		{"egress", "deny", f.GetEgressDeniedBy()}, {"ingress", "deny", f.GetIngressDeniedBy()},
	} {
		for _, p := range x.list {
			if p.GetName() != "" { // else Cilium's own rules
				c.addPolicy(flows.Policy{Kind: kind(p), Namespace: p.GetNamespace(), Name: p.GetName(), Direction: x.dir, Action: x.action})
			}
		}
	}
}

func kind(p *flowpb.Policy) string {
	if p.GetKind() != "" {
		return p.GetKind()
	}
	for _, l := range p.GetLabels() { // before Cilium had the field
		if k, ok := strings.CutPrefix(l, "k8s:io.cilium.k8s.policy.derived-from="); ok {
			return k
		}
	}
	return "CiliumNetworkPolicy"
}

func ports(l4 *flowpb.Layer4) (proto string, src, dst int64) {
	switch {
	case l4.GetTCP() != nil:
		return "TCP", int64(l4.GetTCP().GetSourcePort()), int64(l4.GetTCP().GetDestinationPort())
	case l4.GetUDP() != nil:
		return "UDP", int64(l4.GetUDP().GetSourcePort()), int64(l4.GetUDP().GetDestinationPort())
	case l4.GetSCTP() != nil:
		return "SCTP", int64(l4.GetSCTP().GetSourcePort()), int64(l4.GetSCTP().GetDestinationPort())
	case l4.GetICMPv4() != nil:
		return "ICMP", 0, 0
	case l4.GetICMPv6() != nil:
		return "ICMP6", 0, 0
	}
	return "", 0, 0
}

// endpoint names one end of a flow. port is the destination's, 0 for a source.
func endpoint(e *flowpb.Endpoint, ip string, port int64) (flows.Endpoint, bool) {
	if e.GetNamespace() != "" && (e.GetPodName() != "" || len(e.GetWorkloads()) > 0) {
		return flows.Endpoint{Type: flows.Workload, Namespace: e.GetNamespace(), Name: workload(e)}, true
	}
	has := func(name string) bool { return slices.Contains(e.GetLabels(), "reserved:"+name) }
	node := has("host") || has("remote-node")
	switch {
	case has("health"): // Cilium's own checks
		return flows.Endpoint{}, false
	// A control plane node is both: tell by the port what was meant.
	case has("kube-apiserver") && (!node || port == 443 || port == 6443 || port == 8443):
		return flows.Endpoint{Type: flows.KubeAPI}, true
	case node || has("ingress"):
		return flows.Endpoint{Type: flows.Host}, true
	case ip == "":
		return flows.Endpoint{}, false
	}
	return flows.Outside(ip), true
}

// workload names pods as package policy does.
func workload(e *flowpb.Endpoint) string {
	if len(e.GetWorkloads()) == 0 {
		return e.GetPodName()
	}
	w := e.GetWorkloads()[0]
	if w.GetKind() == "Deployment" || w.GetKind() == "CronJob" {
		return w.GetName()
	}
	return flows.WorkloadName(w.GetName() + "-*")
}

// read sums up the buckets of a window.
func (s *store) read(start, end time.Time) *flows.Traffic {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := &bucket{links: map[unique.Handle[key]]*count{}, replied: map[unique.Handle[pair]]bool{}}
	for _, b := range s.buckets {
		if b.end().After(start) && b.start.Before(end) {
			sum.merge(b)
		}
	}
	out := &flows.Traffic{CNI: s.cni, Links: make([]flows.Link, 0, len(sum.links)), Truncated: sum.partial, Since: s.first}
	if out.Since.Before(start) {
		out.Since = start
	}
	for h, c := range sum.links {
		k := h.Value()
		if l, ok := c.finish(k); ok {
			l.NoReply = l.Proto == "TCP" && l.Allowed > 0 && !sum.replied[unique.Make(pair{k.from, k.to})]
			out.Links = append(out.Links, l)
		}
	}
	flows.Sort(out.Links)
	return out
}

// finish combines the events. What left the source either arrived or was
// denied at the destination, which is why "left" counts least.
func (c *count) finish(k key) (flows.Link, bool) {
	l := flows.Link{From: k.from, To: k.to, Port: k.port, Proto: k.proto, Service: c.service, Unnamed: c.unnamed, Addrs: c.addrs, MoreAddrs: c.more}
	var denied [2]int64
	for d, name := range []string{"egress", "ingress"} {
		denied[d] = max(c.denied[d], c.dropped[d])
		if denied[d]+c.refused[d] > 0 {
			l.DeniedAt = append(l.DeniedAt, name)
		}
		l.Denied += denied[d] + c.refused[d]
	}
	switch {
	case c.arrived > 0:
		l.Allowed = c.arrived
	case denied[1] > 0:
		l.Allowed = c.allowed[1]
	case c.left > 0:
		l.Allowed = c.left
	case c.allowed[1] > 0:
		l.Allowed = c.allowed[1]
	default:
		l.Allowed = c.allowed[0]
	}
	if l.Allowed == 0 && c.active {
		l.Allowed = 1 // a connection from before the window
	}
	l.WouldDeny = min(max(c.audited[0], c.audited[1]), l.Allowed)
	set := map[flows.Policy]bool{}
	for _, p := range c.policies {
		set[p] = true
	}
	if l.Policies = flows.PolicyList(set); l.Policies == nil {
		l.Policies = []flows.Policy{}
	}
	if len(c.domains) > 0 {
		l.Domains = slices.Sorted(slices.Values(c.domains))
	}
	return l, l.Allowed+l.Denied > 0
}
