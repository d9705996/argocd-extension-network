package clusters

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

// api fakes the Kubernetes API: part of a path -> answer.
type api map[string]string

func (a api) Get(_ context.Context, path string, out any) error {
	for part, answer := range a {
		if strings.Contains(path, part) {
			return json.Unmarshal([]byte(answer), out)
		}
	}
	return kube.ErrNotFound
}

type source struct {
	cni    string
	err    error
	closed int
}

func (s *source) Traffic(context.Context, time.Time, time.Time) (*flows.Traffic, error) {
	return &flows.Traffic{CNI: s.cni}, s.err
}

func (s *source) Close() error {
	s.closed++
	return nil
}

const (
	goldmanePod = `{"items":[{"metadata":{"namespace":"calico-system"}}]}`
	relayPod    = `{"items":[{"metadata":{"namespace":"cilium"}}]}`
)

func network(k api) (n *Network, calico, cilium *source, relayIn *string) {
	calico, cilium, relayIn = &source{cni: flows.Calico}, &source{cni: flows.Cilium}, new(string)
	return &Network{
		Kube: k, Namespace: "calico-system",
		Goldmane: func() (Source, error) { return calico, nil },
		Hubble:   func(ns string) (Source, error) { *relayIn = ns; return cilium, nil },
	}, calico, cilium, relayIn
}

func TestNetworkPluginIsDetected(t *testing.T) {
	for _, c := range []struct {
		name string
		api  api
		cni  string
		err  error
	}{
		{"Calico", api{"goldmane": goldmanePod}, flows.Calico, nil},
		{"Cilium", api{"hubble-relay": relayPod}, flows.Cilium, nil},
		{"both", api{"goldmane": goldmanePod, "hubble-relay": relayPod}, flows.Calico, nil},
		{"Cilium without Relay", api{"/apis/cilium.io": `{"name":"cilium.io"}`}, "", hubble.ErrNotRunning},
		{"Calico without Goldmane", api{"/apis/projectcalico.org": `{"name":"projectcalico.org"}`}, "", goldmane.ErrNotRunning},
		{"neither", api{}, "", ErrNoNetwork},
	} {
		n, _, _, relayIn := network(c.api)
		tr, err := n.Traffic(context.Background(), time.Time{}, time.Time{})
		if !errors.Is(err, c.err) || (err == nil && tr.CNI != c.cni) {
			t.Errorf("%s: %+v, %v", c.name, tr, err)
		}
		if c.cni == flows.Cilium && *relayIn != "cilium" {
			t.Errorf("%s: Relay sought in %q", c.name, *relayIn)
		}
	}
}

// A cluster can be moved from one plugin to the other.
func TestNetworkPluginIsReplaced(t *testing.T) {
	k := api{"goldmane": goldmanePod}
	n, calico, cilium, _ := network(k)
	ask := func() (*flows.Traffic, error) { return n.Traffic(context.Background(), time.Time{}, time.Time{}) }
	if _, err := ask(); err != nil {
		t.Fatal(err)
	}
	delete(k, "goldmane")
	k["hubble-relay"] = relayPod
	calico.err = goldmane.ErrNotRunning
	if _, err := ask(); !errors.Is(err, goldmane.ErrNotRunning) || calico.closed != 1 {
		t.Errorf("%v, closed %d times", err, calico.closed)
	}
	if tr, err := ask(); err != nil || tr.CNI != flows.Cilium {
		t.Errorf("%+v, %v", tr, err)
	}
	_ = n.Close()
	if _, err := ask(); err == nil || cilium.closed != 1 {
		t.Errorf("still answers after Close: %v, closed %d times", err, cilium.closed)
	}
}
