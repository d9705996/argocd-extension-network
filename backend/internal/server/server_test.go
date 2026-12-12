package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/clusters"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane"
	pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane/proto"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

type fakeKube map[string]string

func (f fakeKube) Get(_ context.Context, path string, out any) error {
	path, _, _ = strings.Cut(path, "?")
	body, ok := f[path]
	if !ok {
		if !strings.Contains(path, "argoproj.io") { // an empty collection
			return json.Unmarshal([]byte(`{"items":[]}`), out)
		}
		return kube.ErrNotFound
	}
	return json.Unmarshal([]byte(body), out)
}

type fakeFlows struct {
	calls atomic.Int64
	err   error
}

func (f *fakeFlows) List(context.Context, time.Time, time.Time) ([]*pb.Flow, bool, error) {
	f.calls.Add(1)
	time.Sleep(10 * time.Millisecond)
	mk := func(from, to string) *pb.Flow {
		return &pb.Flow{NumConnectionsStarted: 1, Key: &pb.FlowKey{
			SourceType: pb.EndpointType_WorkloadEndpoint, SourceNamespace: from, SourceName: from,
			DestType: pb.EndpointType_WorkloadEndpoint, DestNamespace: to, DestName: to,
			Reporter: pb.Reporter_Dst, Action: pb.Action_Allow,
		}}
	}
	return []*pb.Flow{mk("web", "api"), mk("api", "db"), mk("secret-a", "secret-b")}, false, f.err
}

func newServer(f *fakeFlows) *Server {
	app := func(dest string) string { return `{"metadata":{"name":"x"},"spec":{"destination":` + dest + `}}` }
	p := "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/"
	k := fakeKube{
		p + "web":    app(`{"server":"https://kubernetes.default.svc","namespace":"web"}`),
		p + "named":  app(`{"name":"in-cluster","namespace":"api"}`),
		p + "remote": app(`{"server":"https://10.0.0.1","namespace":"web"}`),
		p + "no-ns":  app(`{"server":"https://kubernetes.default.svc"}`),
	}
	return &Server{
		Kube: k,
		Clusters: &clusters.Registry{
			Local:     &clusters.Cluster{Name: InClusterName, Kube: k, Flows: clusters.Goldmane{Lister: f}},
			LocalURLs: ParseList(InClusterURL), LocalNames: ParseList(InClusterName), Namespace: "argocd",
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func get(h http.Handler, app, query string) (*httptest.ResponseRecorder, Response) {
	return getPath(h, app, "/api/v1/map"+query)
}

func getPath(h http.Handler, app, path string) (*httptest.ResponseRecorder, Response) {
	r := httptest.NewRequest("GET", path, nil)
	if app != "" {
		r.Header.Set(headerApp, app)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var resp Response
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	return w, resp
}

func TestAppSeesOnlyItsNamespace(t *testing.T) {
	s := newServer(&fakeFlows{})
	w, resp := get(s.App(), "argocd:web", "")
	if w.Code != 200 || resp.Scope != "namespace" || len(resp.Links) != 1 {
		t.Fatalf("code=%d scope=%q links=%d", w.Code, resp.Scope, len(resp.Links))
	}
	if strings.Contains(w.Body.String(), "secret-") || strings.Contains(w.Body.String(), `"db"`) {
		t.Errorf("other namespaces' traffic leaked: %s", w.Body)
	}
	if _, resp = get(s.App(), "argocd:named", ""); len(resp.Links) != 2 {
		t.Errorf("api: %d links, want 2", len(resp.Links))
	}
}

func TestClusterSeesEverything(t *testing.T) {
	w, resp := get(newServer(&fakeFlows{}).Cluster(), "argocd:web", "?window=5m")
	if w.Code != 200 || resp.Scope != "cluster" || len(resp.Links) != 3 {
		t.Fatalf("code=%d scope=%q links=%d", w.Code, resp.Scope, len(resp.Links))
	}
}

func TestErrors(t *testing.T) {
	s := newServer(&fakeFlows{})
	for _, c := range []struct {
		app, query string
		want       int
	}{
		{"", "", 400},
		{"web", "", 400},
		{"argocd:nope", "", 404},
		{"argocd:remote", "", 501},
		{"argocd:no-ns", "", 422},
		{"argocd:web", "?window=9y", 400},
	} {
		if w, _ := get(s.App(), c.app, c.query); w.Code != c.want {
			t.Errorf("app=%q %s: %d, want %d", c.app, c.query, w.Code, c.want)
		}
	}
	f := &fakeFlows{err: errors.New("dial tcp 10.1.2.3: refused")}
	w, _ := get(newServer(f).App(), "argocd:web", "")
	if w.Code != 502 || strings.Contains(w.Body.String(), "10.1.2.3") {
		t.Errorf("code=%d body=%s", w.Code, w.Body)
	}
}

func TestOneQueryForManyRequests(t *testing.T) {
	f := &fakeFlows{}
	h := newServer(f).App()
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); get(h, "argocd:web", "") }()
	}
	wg.Wait()
	if n := f.calls.Load(); n != 1 {
		t.Errorf("%d Goldmane queries, want 1", n)
	}
}

func withPods(f *fakeFlows) *Server {
	s := newServer(f)
	pod := func(ns string) string {
		return `{"metadata":{"name":"` + ns + `","namespace":"` + ns + `"},"spec":{"containers":[{"ports":[{"containerPort":80}]}]},"status":{"phase":"Running"}}`
	}
	s.Kube.(fakeKube)["/api/v1/pods"] = `{"items":[` + pod("web") + "," + pod("api") + "," + pod("secret-a") + "," + pod("secret-b") + `]}`
	return s
}

func TestAccessScope(t *testing.T) {
	s := withPods(&fakeFlows{})
	w, _ := getPath(s.App(), "argocd:web", "/api/v1/access")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"workload":"web"`) || strings.Contains(w.Body.String(), "secret-") {
		t.Errorf("app: %d %s", w.Code, w.Body)
	}
	w, _ = getPath(s.Cluster(), "argocd:web", "/api/v1/access")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "secret-a") || !strings.Contains(w.Body.String(), `"pairs"`) {
		t.Errorf("cluster: %d %s", w.Code, w.Body)
	}
	// The narrowed answer must not have changed the shared one.
	if w, _ = getPath(s.App(), "argocd:web", "/api/v1/access"); strings.Contains(w.Body.String(), "secret-") {
		t.Errorf("app after cluster: %s", w.Body)
	}
}

func TestSuggestScope(t *testing.T) {
	s := withPods(&fakeFlows{})
	for _, c := range []struct {
		h    http.Handler
		ns   string
		want int
	}{{s.App(), "web", 200}, {s.App(), "secret-a", 403}, {s.App(), "", 403}, {s.Cluster(), "secret-a", 200}} {
		if w, _ := getPath(c.h, "argocd:web", "/api/v1/suggest?workload=x&namespace="+c.ns); w.Code != c.want {
			t.Errorf("namespace %q: %d, want %d", c.ns, w.Code, c.want)
		}
	}
}

// remoteFlows answers like a cluster with a namespace "web" of its own.
type remoteFlows struct{ err error }

func (f remoteFlows) List(context.Context, time.Time, time.Time) ([]*pb.Flow, bool, error) {
	return []*pb.Flow{{NumConnectionsStarted: 1, Key: &pb.FlowKey{
		SourceType: pb.EndpointType_WorkloadEndpoint, SourceNamespace: "web", SourceName: "edge-only",
		DestType: pb.EndpointType_WorkloadEndpoint, DestNamespace: "web", DestName: "web", Reporter: pb.Reporter_Dst, Action: pb.Action_Allow,
	}}}, false, f.err
}

const clusterSecrets = "/api/v1/namespaces/argocd/secrets"

func withRemote(t *testing.T, f remoteFlows) *Server {
	t.Helper()
	s := withPods(&fakeFlows{})
	b64 := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	s.Kube.(fakeKube)[clusterSecrets] = `{"items":[{"metadata":{"name":"cluster-edge"},"data":{
		"name":"` + b64("edge") + `","server":"` + b64("https://10.0.0.1") + `","config":"` + b64(`{"bearerToken":"t"}`) + `"}}]}`
	s.Clusters.Remote = true
	s.Clusters.Connect = func(server string, cfg kube.RemoteConfig) (kube.Getter, clusters.Source, error) {
		if server != "https://10.0.0.1" || cfg.BearerToken != "t" {
			t.Errorf("connect to %s with %+v", server, cfg)
		}
		return fakeKube{}, clusters.Goldmane{Lister: f}, nil
	}
	return s
}

func TestRemoteClusterIsSeparate(t *testing.T) {
	s := withRemote(t, remoteFlows{})
	for range 2 { // the second time from the caches
		w, resp := get(s.App(), "argocd:remote", "")
		if w.Code != 200 || resp.Cluster != "edge" || len(resp.Links) != 1 || resp.Links[0].From.Name != "edge-only" {
			t.Errorf("edge: %d %s", w.Code, w.Body)
		}
		w, resp = get(s.App(), "argocd:web", "")
		if resp.Cluster != InClusterName || strings.Contains(w.Body.String(), "edge-only") {
			t.Errorf("in-cluster: %s", w.Body)
		}
		if w, _ = get(s.Cluster(), "argocd:remote", ""); w.Code != 200 || strings.Contains(w.Body.String(), "secret-a") {
			t.Errorf("the edge cluster's map has the local cluster's traffic: %s", w.Body)
		}
	}
}

func TestRemoteWithoutGoldmane(t *testing.T) {
	w, _ := get(withRemote(t, remoteFlows{err: fmt.Errorf("x: %w", goldmane.ErrNotRunning)}).App(), "argocd:remote", "")
	if w.Code != 502 || !strings.Contains(w.Body.String(), "not running on the cluster edge") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestUnregisteredCluster(t *testing.T) {
	s := withRemote(t, remoteFlows{})
	s.Kube.(fakeKube)[clusterSecrets] = `{"items":[]}`
	if w, _ := get(s.App(), "argocd:remote", ""); w.Code != 422 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
