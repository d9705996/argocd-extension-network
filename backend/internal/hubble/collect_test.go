package hubble

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	flowpb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble/proto/flow"
)

var now = time.Date(2026, 1, 2, 12, 0, 30, 0, time.UTC)

func pod(ns, name, kind string) *flowpb.Endpoint {
	return &flowpb.Endpoint{Namespace: ns, PodName: name + "-x", Workloads: []*flowpb.Workload{{Name: name, Kind: kind}}}
}

func reserved(labels ...string) *flowpb.Endpoint {
	e := &flowpb.Endpoint{}
	for _, l := range labels {
		e.Labels = append(e.Labels, "reserved:"+l)
	}
	return e
}

var (
	web   = pod("shop", "web", "Deployment")
	queue = pod("orders", "queue", "StatefulSet")
)

type event func(*flowpb.Flow)

func flow(from, to *flowpb.Endpoint, port uint32, with ...event) *flowpb.Flow {
	f := &flowpb.Flow{
		Time: timestamppb.New(now.Add(-10 * time.Second)), Source: from, Destination: to, Verdict: flowpb.Verdict_FORWARDED,
		IP: &flowpb.IP{Source: "10.0.0.1", Destination: "10.0.0.2"},
		L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 40000, DestinationPort: port}}},
	}
	for _, w := range with {
		w(f)
	}
	return f
}

func trace(at flowpb.TraceObservationPoint, reason flowpb.TraceReason) event {
	return func(f *flowpb.Flow) {
		f.EventType = &flowpb.CiliumEventType{Type: eventTrace}
		f.TraceObservationPoint, f.TraceReason, f.IsReply = at, reason, wrapperspb.Bool(false)
	}
}

func verdict(v flowpb.Verdict, dir flowpb.TrafficDirection) event {
	return func(f *flowpb.Flow) {
		f.EventType, f.Verdict, f.TrafficDirection = &flowpb.CiliumEventType{Type: eventVerdict}, v, dir
	}
}

func drop(reason flowpb.DropReason) event {
	return func(f *flowpb.Flow) {
		f.EventType, f.Verdict, f.TrafficDirection = &flowpb.CiliumEventType{Type: eventDrop}, flowpb.Verdict_DROPPED, flowpb.TrafficDirection_INGRESS
		f.DropReasonDesc = reason
	}
}

func reply(f *flowpb.Flow) {
	f.EventType = &flowpb.CiliumEventType{Type: eventTrace}
	f.Source, f.Destination, f.IsReply = f.Destination, f.Source, wrapperspb.Bool(true)
	tcp := f.L4.GetTCP()
	tcp.SourcePort, tcp.DestinationPort = tcp.DestinationPort, tcp.SourcePort
	f.IP.Source, f.IP.Destination = f.IP.Destination, f.IP.Source
}

func ip(dst string, names ...string) event {
	return func(f *flowpb.Flow) { f.IP.Destination, f.DestinationNames = dst, names }
}

const (
	arrive = flowpb.TraceObservationPoint_TO_ENDPOINT
	leave  = flowpb.TraceObservationPoint_TO_STACK
	out    = flowpb.TrafficDirection_EGRESS
	in     = flowpb.TrafficDirection_INGRESS
	fresh  = flowpb.TraceReason_NEW
	known  = flowpb.TraceReason_ESTABLISHED
)

func collect(fs ...*flowpb.Flow) *flows.Traffic {
	s := &store{}
	for _, f := range fs {
		s.add(f, now)
	}
	return s.read(now.Add(-5*time.Minute), now)
}

func TestOneConnectionIsCountedOnce(t *testing.T) {
	allowed := func(f *flowpb.Flow) {
		f.IngressAllowedBy = []*flowpb.Policy{{Name: "p", Namespace: "orders", Kind: "NetworkPolicy"}, {}}
	}
	tr := collect( // between two nodes, with policies at both ends
		flow(web, queue, 6379, verdict(flowpb.Verdict_FORWARDED, out)),
		flow(web, queue, 6379, trace(flowpb.TraceObservationPoint_TO_OVERLAY, fresh)),
		flow(web, queue, 6379, verdict(flowpb.Verdict_FORWARDED, in), allowed),
		flow(web, queue, 6379, trace(arrive, fresh)),
		flow(web, queue, 6379, trace(arrive, known)),
		flow(web, queue, 6379, reply),
	)
	if len(tr.Links) != 1 {
		t.Fatalf("%+v", tr.Links)
	}
	l := tr.Links[0]
	if l.Allowed != 1 || l.Denied != 0 || l.NoReply || l.From.Name != "web" || l.To != (flows.Endpoint{Type: flows.Workload, Namespace: "orders", Name: "queue"}) {
		t.Errorf("%+v", l)
	}
	if want := (flows.Policy{Kind: "NetworkPolicy", Namespace: "orders", Name: "p", Direction: "ingress", Action: "allow"}); len(l.Policies) != 1 || l.Policies[0] != want {
		t.Errorf("policies: %+v", l.Policies)
	}
}

func TestDenied(t *testing.T) {
	tr := collect( // let out by the source, and dropped on arrival: two events each
		flow(web, queue, 6379, verdict(flowpb.Verdict_FORWARDED, out)),
		flow(web, queue, 6379, verdict(flowpb.Verdict_FORWARDED, out)),
		flow(web, queue, 6379, verdict(flowpb.Verdict_FORWARDED, out)),
		flow(web, queue, 6379, verdict(flowpb.Verdict_DROPPED, in)),
		flow(web, queue, 6379, drop(flowpb.DropReason_POLICY_DENIED)),
		flow(web, queue, 6379, verdict(flowpb.Verdict_DROPPED, in)),
		flow(web, queue, 6379, drop(flowpb.DropReason_POLICY_DENIED)),
		flow(web, queue, 1234, drop(flowpb.DropReason_UNSUPPORTED_L3_PROTOCOL)),
	)
	if len(tr.Links) != 1 {
		t.Fatalf("%+v", tr.Links)
	}
	if l := tr.Links[0]; l.Allowed != 0 || l.Denied != 2 || !slices.Equal(l.DeniedAt, []string{"ingress"}) {
		t.Errorf("%+v", l)
	}
}

func TestLongLivedConnectionIsUsed(t *testing.T) {
	tr := collect(flow(web, queue, 6379, trace(arrive, known)), flow(web, queue, 6379, trace(arrive, known)))
	if len(tr.Links) != 1 || tr.Links[0].Allowed != 1 {
		t.Errorf("%+v", tr.Links)
	}
}

func TestOutside(t *testing.T) {
	tr := collect(
		flow(web, reserved("world"), 443, ip("93.184.215.14", "example.com."), trace(leave, fresh)),
		flow(web, reserved("world"), 80, ip("93.184.215.14"), trace(leave, fresh)),
		flow(web, reserved("world"), 5432, ip("192.168.1.9"), trace(leave, fresh)),
		flow(web, reserved("host", "kube-apiserver"), 6443, trace(leave, fresh)),
		flow(web, reserved("host", "kube-apiserver"), 10250, trace(leave, fresh)),
		flow(reserved("host", "kube-apiserver"), web, 8080, trace(arrive, fresh)),
		flow(reserved("host"), reserved("health"), 4240, trace(arrive, fresh)),
		flow(reserved("host"), reserved("remote-node"), 22, trace(leave, fresh)),
	)
	if a := tr.Links[slices.IndexFunc(tr.Links, func(l flows.Link) bool { return l.Port == 5432 })].Addrs; fmt.Sprint(a) != "[192.168.1.9]" {
		t.Errorf("addresses: %v", a)
	}
	got := map[string]string{}
	for _, l := range tr.Links {
		got[fmt.Sprintf("%s>%s:%d", l.From.Type, l.To.Type, l.Port)] = fmt.Sprint(l.Domains, l.Unnamed, l.NoReply)
	}
	want := map[string]string{
		"workload>public:443": "[example.com] false true", "workload>public:80": "[] true true", "workload>private:5432": "[] false true",
		"workload>kubeapi:6443": "[] false true", "workload>host:10250": "[] false true", "host>workload:8080": "[] false true",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestAudit(t *testing.T) {
	tr := collect(flow(web, queue, 6379, verdict(flowpb.Verdict_AUDIT, in)), flow(web, queue, 6379, trace(arrive, fresh)))
	if l := tr.Links[0]; l.Allowed != 1 || l.WouldDeny != 1 || l.Denied != 0 {
		t.Errorf("%+v", l)
	}
}

// A day of steady traffic: nothing lost or counted twice by merging buckets.
func TestBuckets(t *testing.T) {
	s := &store{}
	begin := now.Add(-26 * time.Hour)
	for at := begin; at.Before(now); at = at.Add(time.Minute) {
		f := flow(web, queue, 6379, trace(arrive, fresh))
		f.Time = timestamppb.New(at)
		s.add(f, at)
	}
	if len(s.buckets) > 100 {
		t.Errorf("%d buckets", len(s.buckets))
	}
	for window, want := range map[time.Duration]int64{5 * time.Minute: 5, time.Hour: 60, 6 * time.Hour: 360, 24 * time.Hour: 1440} {
		tr := s.read(now.Add(-window), now)
		// Windows start within a bucket, which is counted in full.
		if n := tr.Links[0].Allowed; n < want || n > want+31 {
			t.Errorf("%v: %d connections, want about %d", window, n, want)
		}
		if tr.Since.Before(now.Add(-window)) {
			t.Errorf("%v: since %v", window, tr.Since)
		}
	}
}

func TestTooManyLinks(t *testing.T) {
	s := &store{}
	for i := range maxKeys + 10 {
		s.add(flow(web, queue, uint32(i+1), trace(arrive, fresh)), now)
	}
	if tr := s.read(now.Add(-time.Hour), now); len(tr.Links) != maxKeys || !tr.Truncated {
		t.Errorf("%d links, truncated %v", len(tr.Links), tr.Truncated)
	}
}

func TestWorkloadNames(t *testing.T) {
	for _, c := range [][3]string{{"web", "Deployment", "web"}, {"web-5c767686d", "ReplicaSet", "web"}, {"backup-29384756", "Job", "backup"}, {"db", "StatefulSet", "db"}} {
		if got := workload(pod("ns", c[0], c[1])); got != c[2] {
			t.Errorf("%s %s: %s, want %s", c[1], c[0], got, c[2])
		}
	}
	if got := workload(&flowpb.Endpoint{PodName: "bare"}); got != "bare" {
		t.Error(got)
	}
}
