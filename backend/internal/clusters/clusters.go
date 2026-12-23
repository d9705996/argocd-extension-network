// Package clusters resolves an Argo CD destination to the cluster it names: the
// one the backend runs in, or another one through the credentials Argo CD
// stores in its cluster secrets or in non-secret ConfigMaps.
//
// Those credentials usually have wide rights. The backend only lists secrets
// labelled argocd.argoproj.io/secret-type=cluster, and uses them to read (see
// deploy/remote-clusters.yaml). ConfigMap mode avoids access to these secrets.
// Remote support is off unless enabled with REMOTE_CLUSTERS=true.
package clusters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane/proto"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

var (
	// ErrRemoteDisabled: the destination is another cluster and those are off.
	ErrRemoteDisabled = errors.New("only Argo CD's own cluster is shown, because remote clusters are not enabled in the extension's backend")
	// ErrUnknownCluster: no Argo CD cluster secret matches the destination.
	ErrUnknownCluster = errors.New("the cluster is not registered in Argo CD")
	// ErrCredentials: the remote cluster configuration can't be used.
	ErrCredentials = errors.New("the cluster's credentials can't be used by the extension")
)

const (
	secretLabel    = "argocd.argoproj.io/secret-type=cluster"
	configMapLabel = "keda.argocd-extension.io/cluster=true"
	ttl            = 30 * time.Second
)

// Lister reads raw flows (goldmane.Client, or a fake in tests).
type Lister interface {
	List(ctx context.Context, start, end time.Time) (flows []*pb.Flow, truncated bool, err error)
}

// Cluster is a cluster the backend can read. The pointer changes when its
// credentials do.
type Cluster struct {
	ID    string // "" for the backend's own, else the name of the cluster secret
	Name  string // as Argo CD names it
	Kube  kube.Getter
	Flows Source
}

// Registry resolves destinations. Safe for concurrent use.
type Registry struct {
	Local *Cluster
	// How destinations refer to the local cluster.
	LocalURLs, LocalNames map[string]bool

	Remote             bool
	Namespace          string // Argo CD's, where its cluster secrets are
	ConfigMapNamespace string // non-secret cluster metadata; empty uses cluster Secrets
	// Connect builds a remote cluster's clients.
	Connect func(server string, cfg kube.RemoteConfig) (kube.Getter, Source, error)

	mu      sync.Mutex
	fetched time.Time
	secrets []secret
	remotes map[string]remote // by secret name
}

type secret struct {
	id, server, name string
	config           []byte
}

type remote struct {
	version string
	cluster *Cluster
	err     error
}

// Resolve returns the cluster of a destination, which Argo CD gives by server
// URL or by name.
func (r *Registry) Resolve(ctx context.Context, server, name string) (*Cluster, error) {
	if server != "" && r.LocalURLs[server] || server == "" && r.LocalNames[name] {
		return r.Local, nil
	}
	if !r.Remote {
		return nil, ErrRemoteDisabled
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.refresh(ctx); err != nil {
		return nil, err
	}
	for _, s := range r.secrets {
		if server != "" && s.server == server || server == "" && s.name == name {
			if r.LocalURLs[s.server] {
				return r.Local, nil // the own cluster, under a name given to it in Argo CD
			}
			return r.connect(s)
		}
	}
	return nil, ErrUnknownCluster
}

func (r *Registry) refresh(ctx context.Context) error {
	if time.Since(r.fetched) < ttl {
		return nil
	}
	items := []secret{}
	if r.ConfigMapNamespace != "" {
		var list struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Data map[string]string `json:"data"`
			} `json:"items"`
		}
		path := "/api/v1/namespaces/" + url.PathEscape(r.ConfigMapNamespace) + "/configmaps?labelSelector=" + url.QueryEscape(configMapLabel)
		if err := r.Local.Kube.Get(ctx, path, &list); err != nil {
			return fmt.Errorf("list cluster ConfigMaps: %w", err)
		}
		for _, it := range list.Items {
			items = append(items, secret{id: it.Metadata.Name, server: it.Data["server"], name: it.Data["name"], config: []byte(it.Data["config"])})
		}
	} else {
		var list struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Data map[string][]byte `json:"data"` // encoding/json decodes the base64
			} `json:"items"`
		}
		path := "/api/v1/namespaces/" + url.PathEscape(r.Namespace) + "/secrets?labelSelector=" + url.QueryEscape(secretLabel)
		if err := r.Local.Kube.Get(ctx, path, &list); err != nil {
			return fmt.Errorf("list Argo CD's cluster secrets: %w", err)
		}
		for _, it := range list.Items {
			items = append(items, secret{id: it.Metadata.Name, server: string(it.Data["server"]), name: string(it.Data["name"]), config: it.Data["config"]})
		}
	}
	r.secrets, r.fetched = items, time.Now()
	current := map[string]bool{}
	for _, s := range items {
		current[s.id] = true
	}
	for id, c := range r.remotes {
		if !current[id] {
			c.close()
			delete(r.remotes, id)
		}
	}
	return nil
}

// connect returns the cluster of a secret, built again when its credentials
// change. Not when the secret does: Argo CD annotates it to request a refresh.
func (r *Registry) connect(s secret) (*Cluster, error) {
	version := s.server + "\n" + s.name + "\n" + string(s.config)
	if c, ok := r.remotes[s.id]; ok {
		if c.version == version {
			return c.cluster, c.err
		}
		c.close()
	}
	c := remote{version: version}
	var cfg kube.RemoteConfig
	err := json.Unmarshal(s.config, &cfg)
	if err == nil {
		c.cluster = &Cluster{ID: s.id, Name: s.name}
		c.cluster.Kube, c.cluster.Flows, err = r.Connect(s.server, cfg)
	}
	if err != nil {
		c.cluster, c.err = nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if r.remotes == nil {
		r.remotes = map[string]remote{}
	}
	r.remotes[s.id] = c
	return c.cluster, c.err
}

func (c remote) close() {
	if c.cluster != nil {
		if f, ok := c.cluster.Flows.(interface{ Close() error }); ok {
			_ = f.Close()
		}
	}
}
