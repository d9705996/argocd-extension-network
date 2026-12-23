package clusters

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

// ErrNoNetwork: the cluster has neither Calico nor Cilium.
var ErrNoNetwork = errors.New("neither Calico nor Cilium was found")

// Source tells what a cluster's network plugin saw.
type Source interface {
	Traffic(ctx context.Context, start, end time.Time) (*flows.Traffic, error)
}

// Goldmane makes a Source of Calico's flow logs.
type Goldmane struct{ Lister }

func (g Goldmane) Traffic(ctx context.Context, start, end time.Time) (*flows.Traffic, error) {
	raw, truncated, err := g.List(ctx, start, end)
	if err != nil {
		return nil, err
	}
	t := &flows.Traffic{CNI: flows.Calico, Links: flows.Build(raw), Hits: flows.Hits(raw), Truncated: truncated}
	for _, f := range raw {
		if at := time.Unix(f.GetStartTime(), 0); t.Since.IsZero() || at.Before(t.Since) {
			t.Since = at
		}
	}
	return t, nil
}

func (g Goldmane) Close() error {
	if c, ok := g.Lister.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

// Network finds out which network plugin a cluster has when it is first asked,
// and reads its flows.
type Network struct {
	Kube      kube.Getter
	Namespace string // of Goldmane
	Goldmane  func() (Source, error)
	// Hubble follows Hubble Relay, which runs in namespace.
	Hubble func(namespace string) (Source, error)

	mu     sync.Mutex
	source Source
	closed bool
}

func (n *Network) Traffic(ctx context.Context, start, end time.Time) (*flows.Traffic, error) {
	src, err := n.find(ctx)
	if err != nil {
		return nil, err
	}
	t, err := src.Traffic(ctx, start, end)
	if errors.Is(err, goldmane.ErrNotRunning) || errors.Is(err, hubble.ErrNotRunning) {
		n.forget(src) // maybe the other one replaced it
	}
	return t, err
}

func (n *Network) Close() error {
	n.mu.Lock()
	n.closed = true
	src := n.source
	n.mu.Unlock()
	n.forget(src)
	return nil
}

func (n *Network) forget(src Source) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if src == nil || n.source != src {
		return
	}
	n.source = nil
	if c, ok := src.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

func (n *Network) find(ctx context.Context) (Source, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.source != nil {
		return n.source, nil
	}
	if n.closed {
		return nil, errors.New("the cluster's credentials changed")
	}
	// Goldmane first: where Cilium runs next to Calico, Calico has the policies.
	_, found, err := n.pods(ctx, "/api/v1/namespaces/"+url.PathEscape(n.Namespace)+"/pods", goldmane.Label)
	if err != nil {
		return nil, err
	}
	if found {
		return n.use(n.Goldmane())
	}
	namespace, found, err := n.pods(ctx, "/api/v1/pods", hubble.Label)
	if err != nil {
		return nil, err
	}
	if found {
		return n.use(n.Hubble(namespace))
	}
	for _, x := range []struct {
		group string
		err   error
	}{{"cilium.io", hubble.ErrNotRunning}, {"projectcalico.org", goldmane.ErrNotRunning}, {"crd.projectcalico.org", goldmane.ErrNotRunning}} {
		var group struct {
			Name string `json:"name"`
		}
		if err := n.Kube.Get(ctx, "/apis/"+x.group, &group); err == nil && group.Name == x.group {
			return nil, x.err
		}
	}
	return nil, ErrNoNetwork
}

func (n *Network) use(src Source, err error) (Source, error) {
	if err != nil {
		return nil, err
	}
	n.source = src
	return src, nil
}

func (n *Network) pods(ctx context.Context, path, label string) (namespace string, found bool, err error) {
	var pods struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := n.Kube.Get(ctx, path+"?limit=1&labelSelector="+url.QueryEscape(label), &pods); err != nil && !errors.Is(err, kube.ErrNotFound) {
		return "", false, err
	}
	if len(pods.Items) == 0 {
		return "", false, nil
	}
	return pods.Items[0].Metadata.Namespace, true, nil
}

// Warm asks the cluster until it answers. Hubble keeps no history, so its
// traffic has to be collected from the start, not from the first visitor on.
func (n *Network) Warm(ctx context.Context) {
	for {
		now := time.Now()
		if _, err := n.Traffic(ctx, now.Add(-5*time.Minute), now); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// Connect reaches Goldmane or Hubble Relay through the cluster's API server.
func Connect(cfg goldmane.Config, log *slog.Logger) func(string, kube.RemoteConfig) (kube.Getter, Source, error) {
	return func(server string, rc kube.RemoteConfig) (kube.Getter, Source, error) {
		k, err := kube.NewRemote(server, rc)
		if err != nil {
			return nil, nil, err
		}
		return k, &Network{
			Kube: k, Namespace: cfg.Namespace,
			Goldmane: func() (Source, error) {
				own := cfg
				own.Dial = goldmane.ForwardTo(k, cfg.Namespace)
				return newGoldmane(own, k)
			},
			Hubble: func(namespace string) (Source, error) {
				if namespace == hubble.GKENamespace {
					return newGKEHubble(k, "", hubble.ForwardTo(k, namespace), log.With("server", server))
				}
				return newHubble("", hubble.ForwardTo(k, namespace), log.With("server", server))
			},
		}, nil
	}
}

// Local reads the flows of the cluster the backend runs in, without a detour.
// hubbleAddr overrides where Hubble Relay is.
func Local(k kube.Getter, cfg goldmane.Config, hubbleAddr string, log *slog.Logger) *Network {
	return &Network{
		Kube: k, Namespace: cfg.Namespace,
		Goldmane: func() (Source, error) { return newGoldmane(cfg, k) },
		Hubble: func(namespace string) (Source, error) {
			if namespace == hubble.GKENamespace {
				return newGKEHubble(k, hubbleAddr, nil, log)
			}
			addr := hubbleAddr
			if addr == "" {
				addr = "hubble-relay." + namespace + ".svc.cluster.local:80"
			}
			return newHubble(addr, nil, log)
		},
	}
}

func newGKEHubble(k kube.Getter, addr string, dial func(context.Context) (net.Conn, error), log *slog.Logger) (Source, error) {
	c, err := hubble.CollectGKE(k, addr, dial, log)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func newGoldmane(cfg goldmane.Config, k kube.Getter) (Source, error) {
	c, err := goldmane.New(cfg, k)
	if err != nil {
		return nil, err
	}
	return Goldmane{c}, nil
}

func newHubble(addr string, dial func(context.Context) (net.Conn, error), log *slog.Logger) (Source, error) {
	c, err := hubble.Collect(addr, dial, log)
	if err != nil {
		return nil, err
	}
	return c, nil
}
