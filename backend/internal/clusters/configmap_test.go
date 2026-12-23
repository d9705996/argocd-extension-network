package clusters

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

type configMapAPI struct {
	doc   string
	paths []string
	err   error
}

func (a *configMapAPI) Get(ctx context.Context, path string, out any) error {
	a.paths = append(a.paths, path)
	if a.err != nil {
		return a.err
	}
	return api{"configmaps": a.doc}.Get(ctx, path, out)
}

func TestConfigMapRemoteClusters(t *testing.T) {
	k := &configMapAPI{}
	config := func(name string) string {
		return fmt.Sprintf(`{"items":[{"metadata":{"name":"cluster-edge"},"data":{"name":"edge","server":"https://edge.example","config":"{\"execProviderConfig\":{\"command\":\"argocd-k8s-auth\",\"args\":[\"gcp\"]},\"tlsClientConfig\":{\"serverName\":\"%s\"}}"}}]}`, name)
	}
	k.doc = config("first")
	first := &source{}
	second := &source{}
	connections := 0
	r := &Registry{
		Local: &Cluster{Kube: k}, Remote: true, Namespace: "argocd", ConfigMapNamespace: "keda-extension-clusters",
		Connect: func(server string, cfg kube.RemoteConfig) (kube.Getter, Source, error) {
			connections++
			if server != "https://edge.example" {
				t.Fatalf("unexpected server %q", server)
			}
			if cfg.ExecProviderConfig == nil || cfg.ExecProviderConfig.Command != "argocd-k8s-auth" {
				t.Fatalf("missing credential plugin: %+v", cfg)
			}
			if connections == 1 && cfg.TLSClientConfig.ServerName == "first" {
				return k, first, nil
			}
			if connections == 2 && cfg.TLSClientConfig.ServerName == "second" {
				return k, second, nil
			}
			return nil, nil, errors.New("unexpected connection configuration")
		},
	}
	for _, target := range []struct{ server, name string }{{"", "edge"}, {"https://edge.example", ""}} {
		c, err := r.Resolve(t.Context(), target.server, target.name)
		if err != nil || c.Name != "edge" || c.Flows != first {
			t.Fatalf("resolve: %+v, %v", c, err)
		}
	}
	if connections != 1 || len(k.paths) != 1 || !strings.Contains(k.paths[0], "/namespaces/keda-extension-clusters/configmaps?") || !strings.Contains(k.paths[0], "keda.argocd-extension.io") {
		t.Fatalf("unexpected client or API calls: %d, %v", connections, k.paths)
	}
	k.doc = config("second")
	r.fetched = time.Time{}
	c, err := r.Resolve(t.Context(), "", "edge")
	if err != nil || c.Flows != second || first.closed != 1 {
		t.Fatalf("configuration update: %+v, %v; closed=%d", c, err, first.closed)
	}
	k.doc = `{"items":[]}`
	r.fetched = time.Time{}
	if _, err := r.Resolve(t.Context(), "", "edge"); !errors.Is(err, ErrUnknownCluster) || second.closed != 1 {
		t.Fatalf("removed cluster: %v; closed=%d", err, second.closed)
	}
	k.err = errors.New("permission denied")
	r.fetched = time.Time{}
	if _, err := r.Resolve(t.Context(), "", "edge"); err == nil || !strings.Contains(err.Error(), "list cluster ConfigMaps") {
		t.Fatalf("missing source error: %v", err)
	}
}
