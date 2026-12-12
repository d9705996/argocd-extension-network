package flows

import (
	"reflect"
	"testing"

	pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane/proto"
)

func profile(ns string) *pb.PolicyHit {
	return &pb.PolicyHit{Kind: pb.PolicyKind_Profile, Name: "kns." + ns, Action: pb.Action_Allow}
}

func flow(rep pb.Reporter, action pb.Action, conns int64, enforced, pending []*pb.PolicyHit) *pb.Flow {
	f := &pb.Flow{
		Key: &pb.FlowKey{
			SourceName: "reports-648b7b9fb4-*", SourceNamespace: "legacy", SourceType: pb.EndpointType_WorkloadEndpoint,
			DestName: "redis-*", DestNamespace: "db", DestType: pb.EndpointType_WorkloadEndpoint,
			DestPort: 6379, DestServiceName: "redis", DestServiceNamespace: "db", Proto: "tcp",
			Reporter: rep, Action: action, Policies: &pb.PolicyTrace{EnforcedPolicies: enforced, PendingPolicies: pending},
		},
		NumConnectionsStarted: conns,
	}
	if rep == pb.Reporter_Src {
		f.BytesOut, f.BytesIn = 100, 10
	} else {
		f.BytesIn, f.BytesOut = 100, 10
	}
	return f
}

// As Calico v3.33 reports it: the source says Allow, the destination Deny.
func TestDeniedAtDestination(t *testing.T) {
	deny := []*pb.PolicyHit{{
		Kind: pb.PolicyKind_EndOfTier, Tier: "default", Action: pb.Action_Deny, RuleIndex: -1,
		Trigger: &pb.PolicyHit{Kind: pb.PolicyKind_NetworkPolicy, Namespace: "db", Name: "redis-from-api", Tier: "default"},
	}}
	src := []*pb.PolicyHit{profile("legacy")}
	links := Build([]*pb.Flow{
		flow(pb.Reporter_Src, pb.Action_Allow, 14, src, src),
		flow(pb.Reporter_Dst, pb.Action_Deny, 14, deny, deny),
	})
	if len(links) != 1 {
		t.Fatalf("got %d links, want 1", len(links))
	}
	l := links[0]
	if l.Allowed != 0 || l.Denied != 14 || l.WouldDeny != 0 {
		t.Errorf("allowed=%d denied=%d wouldDeny=%d, want 0, 14, 0", l.Allowed, l.Denied, l.WouldDeny)
	}
	if !reflect.DeepEqual(l.DeniedAt, []string{"ingress"}) || !reflect.DeepEqual(l.Open, []string{"egress"}) {
		t.Errorf("deniedAt=%v open=%v", l.DeniedAt, l.Open)
	}
	want := []Policy{{Kind: "NetworkPolicy", Namespace: "db", Name: "redis-from-api", Tier: "default", Direction: "ingress", Action: "deny", Implicit: true}}
	if !reflect.DeepEqual(l.Policies, want) {
		t.Errorf("policies=%+v", l.Policies)
	}
	if l.From.Name != "reports" || l.To.Name != "redis" || l.Service != "db/redis" || l.Proto != "TCP" {
		t.Errorf("link=%+v", l)
	}
}

func TestAllowedIsCountedOnce(t *testing.T) {
	open := []*pb.PolicyHit{profile("x")}
	l := Build([]*pb.Flow{
		flow(pb.Reporter_Src, pb.Action_Allow, 9, open, open),
		flow(pb.Reporter_Dst, pb.Action_Allow, 9, open, open),
	})[0]
	if l.Allowed != 9 || l.Denied != 0 || l.BytesSent != 100 || l.BytesRecv != 10 {
		t.Errorf("got %+v", l)
	}
	if !reflect.DeepEqual(l.Open, []string{"egress", "ingress"}) || len(l.Policies) != 0 {
		t.Errorf("open=%v policies=%v", l.Open, l.Policies)
	}
}

func TestDeniedAtSource(t *testing.T) {
	deny := []*pb.PolicyHit{{Kind: pb.PolicyKind_CalicoNetworkPolicy, Namespace: "legacy", Name: "no-db", Tier: "default", Action: pb.Action_Deny}}
	l := Build([]*pb.Flow{flow(pb.Reporter_Src, pb.Action_Deny, 3, deny, deny)})[0]
	if l.Allowed != 0 || l.Denied != 3 || !reflect.DeepEqual(l.DeniedAt, []string{"egress"}) || l.Policies[0].Implicit {
		t.Errorf("got %+v", l)
	}
}

func TestStagedPolicyWouldDeny(t *testing.T) {
	open := []*pb.PolicyHit{profile("x")}
	staged := []*pb.PolicyHit{{
		Kind: pb.PolicyKind_EndOfTier, Tier: "default", Action: pb.Action_Deny,
		Trigger: &pb.PolicyHit{Kind: pb.PolicyKind_StagedNetworkPolicy, Namespace: "db", Name: "strict", Tier: "default"},
	}}
	l := Build([]*pb.Flow{
		flow(pb.Reporter_Src, pb.Action_Allow, 5, open, open),
		flow(pb.Reporter_Dst, pb.Action_Allow, 5, open, staged),
	})[0]
	if l.Allowed != 5 || l.Denied != 0 || l.WouldDeny != 5 || len(l.Staged) != 1 || l.Staged[0].Name != "strict" {
		t.Errorf("got %+v", l)
	}
}

func TestPassedTierIsNotTheDecision(t *testing.T) {
	hits := []*pb.PolicyHit{
		{Kind: pb.PolicyKind_GlobalNetworkPolicy, Name: "platform", Tier: "platform", Action: pb.Action_Pass},
		{Kind: pb.PolicyKind_NetworkPolicy, Namespace: "db", Name: "app", Tier: "default", Action: pb.Action_Allow},
	}
	l := Build([]*pb.Flow{flow(pb.Reporter_Dst, pb.Action_Allow, 1, hits, hits)})[0]
	if len(l.Policies) != 1 || l.Policies[0].Name != "app" || len(l.Open) != 0 {
		t.Errorf("policies=%+v open=%v", l.Policies, l.Open)
	}
}

func TestLongLivedConnectionIsNotUnused(t *testing.T) {
	f := flow(pb.Reporter_Dst, pb.Action_Allow, 0, nil, nil)
	f.PacketsIn = 12
	if l := Build([]*pb.Flow{f})[0]; l.Allowed != 1 {
		t.Errorf("allowed=%d, want 1", l.Allowed)
	}
}

func TestKubernetesAPI(t *testing.T) {
	f := flow(pb.Reporter_Src, pb.Action_Allow, 1, nil, nil)
	f.Key.DestType, f.Key.DestName, f.Key.DestNamespace = pb.EndpointType_Network, "pvt", "-"
	if l := Build([]*pb.Flow{f})[0]; l.To != (Endpoint{Type: Private}) {
		t.Errorf("to=%+v, want private", l.To)
	}
	f.Key.DestServiceNamespace, f.Key.DestServiceName = "default", "kubernetes"
	if l := Build([]*pb.Flow{f})[0]; l.To != (Endpoint{Type: KubeAPI}) {
		t.Errorf("to=%+v, want kubeapi", l.To)
	}
}

func TestWorkloadName(t *testing.T) {
	for in, want := range map[string]string{
		"web-5c767686d-*":         "web",
		"reports-648b7b9fb4-*":    "reports",
		"redis-*":                 "redis",
		"node-exporter-*":         "node-exporter",
		"debug":                   "debug",
		"kube-prometheus-stack-*": "kube-prometheus-stack",
	} {
		if got := WorkloadName(in); got != want {
			t.Errorf("WorkloadName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestForNamespace(t *testing.T) {
	links := []Link{
		{From: Endpoint{Type: Workload, Namespace: "a"}, To: Endpoint{Type: Workload, Namespace: "b"}},
		{From: Endpoint{Type: Workload, Namespace: "b"}, To: Endpoint{Type: Public}},
		{From: Endpoint{Type: Private}, To: Endpoint{Type: Public}},
	}
	if got := ForNamespace(links, "a"); len(got) != 1 {
		t.Errorf("a: %d links", len(got))
	}
	if got := ForNamespace(links, ""); len(got) != 0 {
		t.Errorf("an empty namespace must match nothing, got %d links", len(got))
	}
}
