// Package policy compares what the cluster's network policies permit with the
// traffic Calico or Cilium saw: access nobody uses, rules nothing matches, staged
// policies that are ready, and policies that would fit the traffic.
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

// Labels Calico adds to every pod.
const (
	labelNamespace      = "projectcalico.org/namespace"
	labelOrchestrator   = "projectcalico.org/orchestrator"
	labelServiceAccount = "projectcalico.org/serviceaccount"
	labelName           = "projectcalico.org/name" // on namespaces
)

// Port is a port a workload listens on.
type Port struct {
	Number int
	Proto  string // TCP, UDP, SCTP
	Name   string
}

// Workload is a group of pods with the same owner. Its first running pod
// stands for all of them.
type Workload struct {
	Namespace, Name string
	Labels          map[string]string // as Calico sees them
	podLabels       []map[string]string
	saLabels        map[string]string
	ip              netip.Addr
	named           []Port            // container ports, for rules with named ports
	Ports           []Port            // known ports
	services        map[string][]Port // "<namespace>/<service>" -> ports it forwards to here
	idx             int
}

// Snapshot is the cluster's workloads and policies at one time.
type Snapshot struct {
	At         time.Time
	Workloads  []*Workload
	byName     map[string]*Workload
	namespaces map[string]map[string]string
	tiers      []tier
	Policies   []*Policy
	sets       []networkSet
	apiServer  []netip.AddrPort
	cilium     bool // evaluate policies as Cilium does
	gke        bool
	Notes      []string // what the analysis can't take into account
}

type tier struct {
	name        string
	order       float64
	defaultPass bool
}

type networkSet struct {
	namespace string
	labels    map[string]string
	public    bool // holds addresses outside the private ranges
}

type meta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	GenerateName      string            `json:"generateName"`
	Labels            map[string]string `json:"labels"`
	CreationTimestamp time.Time         `json:"creationTimestamp"`
}

type containerPort struct {
	Name          string `json:"name"`
	ContainerPort int    `json:"containerPort"`
	Protocol      string `json:"protocol"`
}

type pod struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		HostNetwork        bool   `json:"hostNetwork"`
		ServiceAccountName string `json:"serviceAccountName"`
		Containers         []struct {
			Ports []containerPort `json:"ports"`
		} `json:"containers"`
		// Sidecars are init containers that keep running.
		InitContainers []struct {
			RestartPolicy string          `json:"restartPolicy"`
			Ports         []containerPort `json:"ports"`
		} `json:"initContainers"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
		PodIP string `json:"podIP"`
	} `json:"status"`
}

type service struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Selector map[string]string `json:"selector"`
		Ports    []struct {
			Port       int             `json:"port"`
			TargetPort json.RawMessage `json:"targetPort"`
			Protocol   string          `json:"protocol"`
		} `json:"ports"`
	} `json:"spec"`
}

// ErrNoCalicoAPI: the cluster doesn't serve Calico's own policies.
var ErrNoCalicoAPI = errors.New("Calico's API server is not installed")

const (
	calicoAPI = "/apis/projectcalico.org/v3/"
	pageSize  = 500
)

// list reads every page of a collection.
func list[T any](ctx context.Context, g kube.Getter, path string) ([]T, error) {
	var out []T
	cont := ""
	for {
		var page struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []T `json:"items"`
		}
		p := fmt.Sprintf("%s?limit=%d", path, pageSize)
		if cont != "" {
			p += "&continue=" + url.QueryEscape(cont)
		}
		if err := g.Get(ctx, p, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if cont = page.Metadata.Continue; cont == "" {
			return out, nil
		}
	}
}

type object struct {
	Metadata meta            `json:"metadata"`
	Spec     json.RawMessage `json:"spec"`
	Specs    json.RawMessage `json:"specs"` // of Cilium's policies
}

// Load reads the cluster's workloads and the policies its network plugin
// enforces.
func Load(ctx context.Context, g kube.Getter, cni string) (*Snapshot, error) {
	s := &Snapshot{cilium: cni == flows.Cilium || cni == flows.GKE, At: time.Now(), byName: map[string]*Workload{}, namespaces: map[string]map[string]string{}}

	nss, err := list[object](ctx, g, "/api/v1/namespaces")
	if err != nil {
		return nil, err
	}
	for _, n := range nss {
		l := map[string]string{labelName: n.Metadata.Name}
		for k, v := range n.Metadata.Labels {
			l[k] = v
		}
		s.namespaces[n.Metadata.Name] = l
	}

	sas, err := list[object](ctx, g, "/api/v1/serviceaccounts")
	if err != nil {
		return nil, err
	}
	saLabels := map[string]map[string]string{}
	for _, a := range sas {
		saLabels[a.Metadata.Namespace+"/"+a.Metadata.Name] = a.Metadata.Labels
	}

	pods, err := list[pod](ctx, g, "/api/v1/pods")
	if err != nil {
		return nil, err
	}
	s.addPods(pods, saLabels)

	svcs, err := list[service](ctx, g, "/api/v1/services")
	if err != nil {
		return nil, err
	}
	s.addServices(svcs)

	load := s.loadPolicies
	switch cni {
	case flows.Cilium:
		load = s.loadCilium
	case flows.GKE:
		s.gke = true
		load = s.loadGKE
	}
	if err := load(ctx, g); err != nil {
		return nil, err
	}
	if cni != flows.GKE {
		s.loadAPIServer(ctx, g)
	}
	return s, nil
}

func (s *Snapshot) loadGKE(ctx context.Context, g kube.Getter) error {
	if err := s.parsePolicies(ctx, g, []collection{
		{"/apis/networking.k8s.io/v1/networkpolicies", "NetworkPolicy", parseKubernetes},
	}); err != nil {
		return err
	}
	s.excludePodCIDRs()
	s.Notes = append(s.Notes, "GKE Dataplane V2 analysis covers Kubernetes NetworkPolicy only. Other policy types and GKE-specific rules are not evaluated.")
	return s.noteClusterPolicies(ctx, g)
}

func (s *Snapshot) addPods(pods []pod, saLabels map[string]map[string]string) {
	// The newest pod stands for the workload during a rollout.
	sort.SliceStable(pods, func(i, j int) bool {
		return pods[i].Metadata.CreationTimestamp.After(pods[j].Metadata.CreationTimestamp)
	})
	for _, p := range pods {
		// Calico doesn't police pods on the host's network, and finished
		// pods send nothing.
		if p.Spec.HostNetwork || p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			continue
		}
		m := p.Metadata
		name := m.Name
		if m.GenerateName != "" {
			name = flows.WorkloadName(m.GenerateName + "*") // how flow logs name it
		}
		key := m.Namespace + "/" + name
		if w := s.byName[key]; w != nil {
			w.podLabels = append(w.podLabels, m.Labels)
			continue
		}
		sa := p.Spec.ServiceAccountName
		w := &Workload{
			Namespace: m.Namespace, Name: name, idx: len(s.Workloads),
			Labels:    map[string]string{labelNamespace: m.Namespace, labelOrchestrator: "k8s", labelServiceAccount: sa},
			podLabels: []map[string]string{m.Labels}, saLabels: saLabels[m.Namespace+"/"+sa], services: map[string][]Port{},
		}
		for k, v := range m.Labels {
			w.Labels[k] = v
		}
		w.ip, _ = netip.ParseAddr(p.Status.PodIP)
		add := func(ports []containerPort) {
			for _, c := range ports {
				port := Port{Number: c.ContainerPort, Proto: protoOr(c.Protocol), Name: c.Name}
				w.named = append(w.named, port)
				w.addPort(port)
			}
		}
		for _, c := range p.Spec.Containers {
			add(c.Ports)
		}
		for _, c := range p.Spec.InitContainers {
			if c.RestartPolicy == "Always" {
				add(c.Ports)
			}
		}
		s.Workloads = append(s.Workloads, w)
		s.byName[key] = w
	}
}

func (w *Workload) addPort(p Port) {
	for i, have := range w.Ports {
		if have.Number == p.Number && have.Proto == p.Proto {
			if have.Name == "" {
				w.Ports[i].Name = p.Name
			}
			return
		}
	}
	w.Ports = append(w.Ports, p)
}

func (s *Snapshot) addServices(svcs []service) {
	for _, svc := range svcs {
		if len(svc.Spec.Selector) == 0 {
			continue
		}
		for _, w := range s.Workloads {
			if w.Namespace != svc.Metadata.Namespace || !subset(svc.Spec.Selector, w.podLabels[0]) {
				continue
			}
			key := svc.Metadata.Namespace + "/" + svc.Metadata.Name
			for _, sp := range svc.Spec.Ports {
				proto := protoOr(sp.Protocol)
				var num int
				var name string
				if json.Unmarshal(sp.TargetPort, &num) != nil {
					_ = json.Unmarshal(sp.TargetPort, &name)
				}
				if name != "" {
					for _, n := range w.named {
						if n.Name == name && n.Proto == proto {
							num = n.Number
						}
					}
				} else if num == 0 {
					num = sp.Port
				}
				if num == 0 {
					continue // a named port the pods don't have
				}
				p := Port{Number: num, Proto: proto, Name: name}
				w.addPort(p)
				w.services[key] = append(w.services[key], p)
			}
		}
	}
}

func subset(want, have map[string]string) bool {
	for k, v := range want {
		if got, ok := have[k]; !ok || got != v {
			return false
		}
	}
	return true
}

func protoOr(p string) string {
	if p == "" {
		return "TCP"
	}
	return strings.ToUpper(p)
}

func (s *Snapshot) loadPolicies(ctx context.Context, g kube.Getter) error {
	tiers, err := list[object](ctx, g, calicoAPI+"tiers")
	if errors.Is(err, kube.ErrNotFound) {
		return ErrNoCalicoAPI
	}
	if err != nil {
		return err
	}
	for _, t := range tiers {
		var spec struct {
			Order         *float64 `json:"order"`
			DefaultAction string   `json:"defaultAction"`
		}
		if err := json.Unmarshal(t.Spec, &spec); err != nil {
			return err
		}
		s.tiers = append(s.tiers, tier{t.Metadata.Name, orderOr(spec.Order), spec.DefaultAction == "Pass"})
	}
	sort.SliceStable(s.tiers, func(i, j int) bool {
		a, b := s.tiers[i], s.tiers[j]
		return a.order < b.order || a.order == b.order && a.name < b.name
	})

	for _, c := range []struct {
		path, kind string
		namespaced bool
	}{
		{calicoAPI + "networksets", "", true},
		{calicoAPI + "globalnetworksets", "", false},
	} {
		sets, err := list[object](ctx, g, c.path)
		if err != nil {
			return err
		}
		for _, o := range sets {
			var spec struct {
				Nets []string `json:"nets"`
			}
			if err := json.Unmarshal(o.Spec, &spec); err != nil {
				return err
			}
			set := networkSet{namespace: o.Metadata.Namespace, labels: map[string]string{}}
			for k, v := range o.Metadata.Labels {
				set.labels[k] = v
			}
			if set.namespace != "" {
				set.labels[labelNamespace] = set.namespace
			}
			for _, n := range spec.Nets {
				set.public = set.public || publicNet(n)
			}
			s.sets = append(s.sets, set)
		}
	}

	// Kinds are named as in flow logs.
	err = s.parsePolicies(ctx, g, []collection{
		{"/apis/networking.k8s.io/v1/networkpolicies", "NetworkPolicy", parseKubernetes},
		{calicoAPI + "networkpolicies", "CalicoNetworkPolicy", parseCalico},
		{calicoAPI + "globalnetworkpolicies", "GlobalNetworkPolicy", parseCalico},
		{calicoAPI + "stagednetworkpolicies", "StagedNetworkPolicy", parseCalico},
		{calicoAPI + "stagedglobalnetworkpolicies", "StagedGlobalNetworkPolicy", parseCalico},
		{calicoAPI + "stagedkubernetesnetworkpolicies", "StagedKubernetesNetworkPolicy", parseKubernetes},
	})
	if err != nil {
		return err
	}
	return s.noteClusterPolicies(ctx, g)
}

type collection struct {
	path, kind string
	parse      func(object, string) ([]*Policy, error)
}

func (s *Snapshot) parsePolicies(ctx context.Context, g kube.Getter, from []collection) error {
	for _, c := range from {
		items, err := list[object](ctx, g, c.path)
		if err != nil {
			return err
		}
		for _, o := range items {
			p, err := c.parse(o, c.kind)
			if err != nil {
				// One policy the analysis can't read must not hide the rest.
				s.Notes = append(s.Notes, fmt.Sprintf("%s %s could not be analysed: %v", c.kind, join(o.Metadata.Namespace, o.Metadata.Name), err))
				continue
			}
			s.Policies = append(s.Policies, p...)
		}
	}
	sort.SliceStable(s.Policies, func(i, j int) bool {
		a, b := s.Policies[i], s.Policies[j]
		if a.order != b.order {
			return a.order < b.order
		}
		return a.Namespace+"/"+a.Name+a.Kind < b.Namespace+"/"+b.Name+b.Kind
	})
	for _, p := range s.Policies {
		for _, r := range p.Rules {
			if r.unsure != "" && !p.Staged {
				s.Notes = append(s.Notes, fmt.Sprintf("%s %s uses %s, which is not analysed: access may be narrower than shown", p.Kind, join(p.Namespace, p.Name), r.unsure))
				break
			}
		}
	}

	return nil
}

func (s *Snapshot) noteClusterPolicies(ctx context.Context, g kube.Getter) error {
	cnp, err := list[object](ctx, g, "/apis/policy.networking.k8s.io/v1alpha2/clusternetworkpolicies")
	if err != nil && !errors.Is(err, kube.ErrNotFound) {
		return err
	}
	if len(cnp) > 0 {
		s.Notes = append(s.Notes, fmt.Sprintf("%d ClusterNetworkPolicies are not analysed: the access shown may be wrong where they apply", len(cnp)))
	}
	return nil
}

// loadAPIServer finds the API server's addresses, for suggested egress
// policies. Without them the suggestion says what is missing.
func (s *Snapshot) loadAPIServer(ctx context.Context, g kube.Getter) {
	var slice struct {
		Endpoints []struct {
			Addresses []string `json:"addresses"`
		} `json:"endpoints"`
		Ports []struct {
			Port uint16 `json:"port"`
		} `json:"ports"`
	}
	if g.Get(ctx, "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes", &slice) != nil {
		return
	}
	for _, e := range slice.Endpoints {
		for _, a := range e.Addresses {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			for _, p := range slice.Ports {
				s.apiServer = append(s.apiServer, netip.AddrPortFrom(ip, p.Port))
			}
		}
	}
}

func join(ns, name string) string {
	if ns == "" {
		return name
	}
	return ns + "/" + name
}
