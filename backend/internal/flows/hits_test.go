package flows

import (
	"testing"

	pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane/proto"
)

func TestHits(t *testing.T) {
	staged := &pb.PolicyHit{Kind: pb.PolicyKind_StagedNetworkPolicy, Namespace: "api", Name: "s", Action: pb.Action_Allow, RuleIndex: 2}
	enforced := &pb.PolicyHit{Kind: pb.PolicyKind_NetworkPolicy, Namespace: "api", Name: "p", Action: pb.Action_Allow, RuleIndex: 1}
	end := func(trigger *pb.PolicyHit) *pb.PolicyHit {
		return &pb.PolicyHit{Kind: pb.PolicyKind_EndOfTier, Action: pb.Action_Deny, RuleIndex: -1, Trigger: trigger}
	}
	flow := func(n int64, enforcedHits, pendingHits []*pb.PolicyHit) *pb.Flow {
		return &pb.Flow{NumConnectionsStarted: n, PacketsIn: 1, Key: &pb.FlowKey{
			SourceNamespace: "web", DestNamespace: "api", Reporter: pb.Reporter_Dst,
			Policies: &pb.PolicyTrace{EnforcedPolicies: enforcedHits, PendingPolicies: pendingHits},
		}}
	}
	got := Hits([]*pb.Flow{
		// The same enforced policy is in both traces: count it once.
		flow(5, []*pb.PolicyHit{enforced}, []*pb.PolicyHit{staged}),
		flow(0, []*pb.PolicyHit{enforced}, []*pb.PolicyHit{enforced}), // a connection from before the window
		flow(3, []*pb.PolicyHit{enforced}, []*pb.PolicyHit{end(staged)}),
		flow(2, []*pb.PolicyHit{end(enforced)}, []*pb.PolicyHit{end(enforced)}),
	})
	want := map[Hit]int64{
		{"NetworkPolicy", "api", "p", "ingress", 1, "api"}:              9,
		{"NetworkPolicy", "api", "p", "ingress", Implicit, "api"}:       2,
		{"StagedNetworkPolicy", "api", "s", "ingress", 2, "api"}:        5,
		{"StagedNetworkPolicy", "api", "s", "ingress", Implicit, "api"}: 3,
	}
	if len(got) != len(want) {
		t.Errorf("%v", got)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%v: %d, want %d", k, got[k], n)
		}
	}
}
