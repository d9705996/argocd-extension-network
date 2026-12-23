// Package flows turns Goldmane's flow logs into the links of a network map.
// Cilium's flows become links in package hubble.
//
// Calico reports a connection between two pods twice: once where it leaves
// (reporter Src, egress policies) and once where it arrives (reporter Dst,
// ingress policies). A connection that the destination's policy drops is an
// *allowed* flow in the source's report, so the two must be read together.
package flows

import (
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane/proto"
)

// The network plugins whose flows can be read.
const (
	Calico = "calico"
	Cilium = "cilium"
	GKE    = "gke-dataplane-v2"
)

// Traffic is what a cluster's network plugin saw in a window.
type Traffic struct {
	CNI   string
	Links []Link
	// Connections per rule. Only Calico reports rules.
	Hits map[Hit]int64
	// The oldest traffic there is, zero if none.
	Since time.Time
	// Set while there is no connection: when the last traffic was seen.
	Until time.Time
	// More traffic passed than Links tells.
	Truncated bool
}

// Endpoint types.
const (
	Workload   = "workload"
	Host       = "host"
	NetworkSet = "networkset"
	Public     = "public"  // an address outside the cluster, on the internet
	Private    = "private" // an address outside the cluster, in a private range
	KubeAPI    = "kubeapi" // the Kubernetes API server
)

type Endpoint struct {
	Type      string `json:"type"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
}

func (e Endpoint) key() string { return e.Type + "/" + e.Namespace + "/" + e.Name }

// Policy is a policy that took part in a decision.
type Policy struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Tier      string `json:"tier,omitempty"`
	Direction string `json:"direction"` // egress or ingress
	// allow or deny; audit: denies, but Cilium's audit mode lets it through.
	Action string `json:"action"`
	// No rule matched: the traffic was dropped because the policy selects the
	// endpoint and nothing allowed the connection.
	Implicit bool `json:"implicit,omitempty"`
}

// Link is the traffic from one endpoint to another on one port.
type Link struct {
	From    Endpoint `json:"from"`
	To      Endpoint `json:"to"`
	Service string   `json:"service,omitempty"` // "<namespace>/<name>"
	Port    int64    `json:"port"`
	Proto   string   `json:"proto"`

	Allowed int64 `json:"allowed"` // connections
	Denied  int64 `json:"denied"`
	// Connections allowed now that would be denied: by a staged policy once it
	// is enforced, or by an enforced policy that is newer than the connection
	// (Calico lets established connections live on). Staged tells which.
	WouldDeny int64 `json:"wouldDeny"`
	// Only Calico counts bytes.
	BytesSent int64 `json:"bytesSent"` // from -> to
	BytesRecv int64 `json:"bytesRecv"` // to -> from

	// Allowed, but nothing came back: a Service without ready pods, or
	// something else on the way drops it.
	NoReply bool `json:"noReply,omitempty"`
	// Names that internet addresses were looked up by, where Cilium knows
	// them. Unnamed: there was traffic to addresses without one as well.
	Domains []string `json:"domains,omitempty"`
	Unnamed bool     `json:"unnamed,omitempty"`
	// Addresses outside the cluster, where Cilium's flows have them, to tell
	// which rule matched. MoreAddrs: there were too many to keep.
	Addrs     []netip.Addr `json:"-"`
	MoreAddrs bool         `json:"-"`

	DeniedAt []string `json:"deniedAt,omitempty"` // egress, ingress
	Policies []Policy `json:"policies"`           // that decided
	Staged   []Policy `json:"staged,omitempty"`   // that would deny
	// Directions in which no network policy applies to the pod, so Kubernetes'
	// default (allow everything) let the traffic through.
	Open []string `json:"open,omitempty"`
}

// side is what one reporter saw.
type side struct {
	seen                       bool
	allowed, denied, wouldDeny int64
	sent, recv                 int64
}

type agg struct {
	link             Link
	src, dst         side
	policies, staged map[Policy]bool
	open             map[string]bool
}

// Build aggregates flows into links, ordered by traffic.
func Build(in []*pb.Flow) []Link {
	byKey := map[string]*agg{}
	for _, f := range in {
		k := f.GetKey()
		from := endpoint(k.GetSourceType(), k.GetSourceNamespace(), k.GetSourceName())
		to := endpoint(k.GetDestType(), k.GetDestNamespace(), k.GetDestName())
		// The API server runs on the node's network, so Calico sees a private
		// address; the Service it was called through tells what it is.
		if to.Type != Workload && k.GetDestServiceNamespace() == "default" && k.GetDestServiceName() == "kubernetes" {
			to = Endpoint{Type: KubeAPI}
		}
		key := from.key() + ">" + to.key() + ":" + k.GetProto() + "/" + strconv.FormatInt(k.GetDestPort(), 10)
		a := byKey[key]
		if a == nil {
			a = &agg{
				link:     Link{From: from, To: to, Port: k.GetDestPort(), Proto: strings.ToUpper(k.GetProto())},
				policies: map[Policy]bool{}, staged: map[Policy]bool{}, open: map[string]bool{},
			}
			byKey[key] = a
		}
		if svc := clean(k.GetDestServiceName()); svc != "" {
			a.link.Service = clean(k.GetDestServiceNamespace()) + "/" + svc
		}
		a.add(f)
	}
	out := make([]Link, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, a.finish())
	}
	Sort(out)
	return out
}

// Sort orders links by traffic.
func Sort(out []Link) {
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if x, y := a.Allowed+a.Denied, b.Allowed+b.Denied; x != y {
			return x > y
		}
		if x, y := a.From.key()+a.To.key(), b.From.key()+b.To.key(); x != y {
			return x < y
		}
		return a.Port < b.Port
	})
}

func (a *agg) add(f *pb.Flow) {
	k := f.GetKey()
	s, dir := &a.src, "egress"
	sent, recv := f.GetBytesOut(), f.GetBytesIn()
	if k.GetReporter() == pb.Reporter_Dst {
		s, dir = &a.dst, "ingress"
		sent, recv = recv, sent // seen from the other end
	}
	s.seen = true
	s.sent += sent
	s.recv += recv

	n := connections(f)
	enforced := k.GetPolicies().GetEnforcedPolicies()
	for _, h := range enforced {
		if h.GetKind() == pb.PolicyKind_Profile && h.GetAction() == pb.Action_Allow {
			a.open[dir] = true
		}
	}
	if d, ok := deciding(enforced, dir); ok {
		a.policies[d] = true
	}
	if k.GetAction() == pb.Action_Deny {
		s.denied += n
	} else {
		s.allowed += n
		if d, ok := deciding(k.GetPolicies().GetPendingPolicies(), dir); ok && d.Action == "deny" {
			s.wouldDeny += n
			a.staged[d] = true
		}
	}
}

// finish combines the two reports. What the source let out either arrived at
// the destination or was dropped there, so the destination's numbers replace
// the source's "allowed" when both reported.
func (a *agg) finish() Link {
	l := a.link
	l.Denied = a.src.denied + a.dst.denied
	l.Allowed = a.src.allowed
	if a.dst.seen {
		l.Allowed = a.dst.allowed
	}
	l.WouldDeny = min(max(a.src.wouldDeny, a.dst.wouldDeny), l.Allowed)
	l.BytesSent, l.BytesRecv = max(a.src.sent, a.dst.sent), max(a.src.recv, a.dst.recv)
	l.NoReply = l.Proto == "TCP" && l.Allowed > 0 && l.BytesRecv == 0
	if a.src.denied > 0 {
		l.DeniedAt = append(l.DeniedAt, "egress")
	}
	if a.dst.denied > 0 {
		l.DeniedAt = append(l.DeniedAt, "ingress")
	}
	l.Policies, l.Staged = PolicyList(a.policies), PolicyList(a.staged)
	if l.Policies == nil {
		l.Policies = []Policy{}
	}
	l.Open = keys(a.open)
	return l
}

// deciding returns the policy whose verdict ended the evaluation: the last hit
// that allowed or denied. Earlier tiers pass. Profiles (Calico's "no policy
// applies here") are not policies.
func deciding(hits []*pb.PolicyHit, dir string) (Policy, bool) {
	for i := len(hits) - 1; i >= 0; i-- {
		h := hits[i]
		act := ""
		switch h.GetAction() {
		case pb.Action_Allow:
			act = "allow"
		case pb.Action_Deny:
			act = "deny"
		default:
			continue
		}
		if h.GetKind() == pb.PolicyKind_Profile {
			return Policy{}, false
		}
		p := Policy{
			Kind: h.GetKind().String(), Namespace: clean(h.GetNamespace()), Name: clean(h.GetName()),
			Tier: clean(h.GetTier()), Direction: dir, Action: act,
		}
		if h.GetKind() == pb.PolicyKind_EndOfTier {
			p.Implicit = true
			if t := h.GetTrigger(); t != nil {
				p.Kind, p.Namespace, p.Name, p.Tier = t.GetKind().String(), clean(t.GetNamespace()), clean(t.GetName()), clean(t.GetTier())
			}
		}
		return p, true
	}
	return Policy{}, false
}

// Goldmane writes "-" for an empty field.
func clean(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func endpoint(t pb.EndpointType, namespace, name string) Endpoint {
	namespace, name = clean(namespace), clean(name)
	switch t {
	case pb.EndpointType_WorkloadEndpoint:
		return Endpoint{Type: Workload, Namespace: namespace, Name: WorkloadName(name)}
	case pb.EndpointType_HostEndpoint:
		return Endpoint{Type: Host, Name: name}
	case pb.EndpointType_NetworkSet:
		return Endpoint{Type: NetworkSet, Namespace: namespace, Name: name}
	}
	if name == "pub" {
		return Endpoint{Type: Public}
	}
	return Endpoint{Type: Private}
}

// The hash of a ReplicaSet name: Kubernetes' "safe" alphabet has no vowels and
// no 0, 1 or 3.
var templateHash = regexp.MustCompile(`-[bcdfghjklmnpqrstvwxz2456789]{6,10}$`)

// A CronJob names its Jobs after the time they were due, in minutes.
var cronTime = regexp.MustCompile(`-\d{8,10}$`)

// WorkloadName turns a pod name prefix ("web-5c767686d-*") into the name of
// the workload that created the pods ("web").
func WorkloadName(s string) string {
	base, generated := strings.CutSuffix(s, "-*")
	if !generated {
		return s // a pod without a controller
	}
	if cronTime.MatchString(base) {
		return cronTime.ReplaceAllString(base, "")
	}
	return templateHash.ReplaceAllString(base, "")
}

// PrivateNets are the ranges that don't belong to the internet.
var PrivateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// Outside is the endpoint for an address outside the cluster.
func Outside(ip string) Endpoint {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Endpoint{Type: Private}
	}
	for _, p := range PrivateNets {
		if p.Contains(a.Unmap()) {
			return Endpoint{Type: Private}
		}
	}
	return Endpoint{Type: Public}
}

// ForNamespace keeps the links that start or end in a namespace.
func ForNamespace(links []Link, ns string) []Link {
	out := []Link{}
	for _, l := range links {
		if ns != "" && (l.From.Namespace == ns || l.To.Namespace == ns) {
			out = append(out, l)
		}
	}
	return out
}

// PolicyList orders policies, those that deny first.
func PolicyList(set map[Policy]bool) []Policy {
	var out []Policy
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Action != b.Action {
			return a.Action > b.Action // deny first
		}
		return a.Direction+a.Tier+a.Namespace+a.Name+a.Kind < b.Direction+b.Tier+b.Namespace+b.Name+b.Kind
	})
	return out
}

func keys(set map[string]bool) []string {
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
