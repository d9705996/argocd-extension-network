package flows

import pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane/proto"

// Implicit is the rule index of "no rule matched": the end of the tier.
const Implicit = -1

// Hit identifies a rule, and the namespace of the pods it was applied to.
type Hit struct {
	Kind, Namespace, Name string
	Direction             string
	Rule                  int
	Endpoint              string
}

// Hits counts the connections each rule matched. Enforced policies are
// counted from what happened, staged ones from what would have.
func Hits(in []*pb.Flow) map[Hit]int64 {
	out := map[Hit]int64{}
	for _, f := range in {
		k := f.GetKey()
		dir, ns := "egress", clean(k.GetSourceNamespace())
		if k.GetReporter() == pb.Reporter_Dst {
			dir, ns = "ingress", clean(k.GetDestNamespace())
		}
		n := connections(f)
		count := func(hits []*pb.PolicyHit, staged bool) {
			for _, h := range hits {
				rule := int(h.GetRuleIndex())
				if h.GetKind() == pb.PolicyKind_EndOfTier {
					if h.GetAction() != pb.Action_Deny || h.GetTrigger() == nil {
						continue
					}
					h, rule = h.GetTrigger(), Implicit
				}
				if h.GetKind() == pb.PolicyKind_Profile || isStaged(h.GetKind()) != staged {
					continue
				}
				out[Hit{h.GetKind().String(), clean(h.GetNamespace()), clean(h.GetName()), dir, rule, ns}] += n
			}
		}
		count(k.GetPolicies().GetEnforcedPolicies(), false)
		count(k.GetPolicies().GetPendingPolicies(), true)
	}
	return out
}

func isStaged(k pb.PolicyKind) bool {
	return k == pb.PolicyKind_StagedNetworkPolicy || k == pb.PolicyKind_StagedGlobalNetworkPolicy || k == pb.PolicyKind_StagedKubernetesNetworkPolicy
}

// connections of a flow. One that started before the window still has traffic
// in it: count it as one, so that an active link is never shown as unused.
func connections(f *pb.Flow) int64 {
	n := f.GetNumConnectionsStarted()
	if n == 0 && f.GetPacketsIn()+f.GetPacketsOut() > 0 {
		n = 1
	}
	return n
}
