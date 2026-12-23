// Package server exposes the HTTP API that Argo CD's proxy extensions forward
// requests to.
//
// Trust model: Argo CD authenticates the user, checks that they may `get` the
// application and `invoke` the extension, and that the application's project
// permits its destination, before forwarding. The backend must therefore only
// be reachable from argocd-server (see the NetworkPolicy in deploy/).
//
// There are two extensions, on two ports, so that Argo CD's RBAC separates
// them and no header a user sends can turn one into the other:
//
//   - calico (App): the traffic of one application's destination namespace;
//   - calico-cluster (Cluster): the traffic of the whole cluster.
//
// Which cluster follows from the application's destination, never from the
// request, so it is always one the project permits.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/argocd"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/clusters"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/policy"
)

const (
	headerApp     = "Argocd-Application-Name"
	InClusterURL  = "https://kubernetes.default.svc"
	InClusterName = "in-cluster"
	// Answers of a cluster nobody looks at any more are dropped after this.
	idle = 10 * time.Minute

	cacheTTL    = 15 * time.Second // Goldmane's own aggregation interval
	snapshotTTL = 30 * time.Second // workloads and policies
	maxLinks    = 5000             // per response
)

// Goldmane keeps 24 hours of flows, and so does package hubble.
var windows = map[string]time.Duration{
	"5m": 5 * time.Minute, "15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
}

type Server struct {
	Kube     kube.Getter // Applications are read here
	Clusters *clusters.Registry
	Log      *slog.Logger

	mu     sync.Mutex
	states map[string]*state // by cluster ID
}

// state is what is known about one cluster. Nothing is shared between them.
type state struct {
	*clusters.Cluster
	log  *slog.Logger
	used time.Time // guarded by Server.mu

	mu    sync.Mutex
	cache map[string]*entry // by window

	// Held while the cluster's policies are read or analysed, so that this
	// happens once however many ask.
	policyMu sync.Mutex
	snapshot *policy.Snapshot
	cni      string // of snapshot
	analyses map[string]*analysis
}

// state returns a cluster's state, a new one if its credentials changed.
func (s *Server) state(c *clusters.Cluster) *state {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, st := range s.states {
		if time.Since(st.used) > idle {
			delete(s.states, id)
		}
	}
	st := s.states[c.ID]
	if st == nil || st.Cluster != c {
		st = &state{Cluster: c, log: s.Log.With("cluster", c.Name)}
		if s.states == nil {
			s.states = map[string]*state{}
		}
		s.states[c.ID] = st
	}
	st.used = time.Now()
	return st
}

type analysis struct {
	flows    *entry
	snapshot *policy.Snapshot
	result   *policy.Analysis
}

// entry is the cluster's map for one window. Waiters share one query.
type entry struct {
	ready     chan struct{}
	cni       string
	start     time.Time
	end       time.Time
	since     time.Time  // the oldest flow's start
	until     *time.Time // see Response
	links     []flows.Link
	hits      map[flows.Hit]int64
	truncated bool
	err       error
}

type Response struct {
	// Scope is "cluster", or "namespace" when only the links that start or
	// end in Namespace are included.
	Scope     string    `json:"scope"`
	Cluster   string    `json:"cluster"`
	CNI       string    `json:"cni"` // calico or cilium
	Namespace string    `json:"namespace,omitempty"`
	Window    string    `json:"window"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	// The oldest traffic there is. Flows are kept in memory, by Goldmane or (for
	// Cilium) by the backend, so after a restart there is less than asked for.
	Since time.Time `json:"since"`
	// Set while Hubble Relay is out of reach: when the last traffic was seen.
	Until *time.Time   `json:"until,omitempty"`
	Links []flows.Link `json:"links"`
	// More flows or links exist than the response holds.
	Truncated bool `json:"truncated"`
}

// AccessResponse compares the policies with the traffic of a window.
type AccessResponse struct {
	Scope     string    `json:"scope"`
	Cluster   string    `json:"cluster"`
	CNI       string    `json:"cni"` // calico or cilium
	Namespace string    `json:"namespace,omitempty"`
	Window    string    `json:"window"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Since     time.Time `json:"since"`     // see Response
	Truncated bool      `json:"truncated"` // more flows exist: "unused" may be wrong
	*policy.Analysis
}

// App serves one application's traffic.
func (s *Server) App() http.Handler {
	return s.mux(func(w http.ResponseWriter, r *http.Request) (*state, string, bool) {
		app, st, ok := s.app(w, r)
		if !ok {
			return nil, "", false
		}
		// Only the destination namespace: Argo CD has checked it against the
		// project. The namespaces in status.resources are not checked there.
		ns := app.Spec.Destination.Namespace
		if ns == "" {
			fail(w, http.StatusUnprocessableEntity, "the application has no destination namespace")
		}
		return st, ns, ns != ""
	})
}

// Cluster serves the traffic of the whole cluster the application is deployed to.
func (s *Server) Cluster() http.Handler {
	return s.mux(func(w http.ResponseWriter, r *http.Request) (*state, string, bool) {
		_, st, ok := s.app(w, r)
		return st, "", ok
	})
}

// mux routes requests. scope authorizes one, and returns the cluster and the
// only namespace its answer may cover, or "" for the whole cluster.
func (s *Server) mux(scope func(http.ResponseWriter, *http.Request) (*state, string, bool)) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	for path, h := range map[string]func(*state, http.ResponseWriter, *http.Request, string){
		"map": (*state).serveMap, "access": (*state).serveAccess, "suggest": (*state).serveSuggest,
	} {
		m.HandleFunc("GET /api/v1/"+path, func(w http.ResponseWriter, r *http.Request) {
			if st, ns, ok := scope(w, r); ok {
				h(st, w, r, ns)
			}
		})
	}
	return m
}

func scopeName(ns string) string {
	if ns == "" {
		return "cluster"
	}
	return "namespace"
}

// app reads the application named in the header, and finds its cluster.
func (s *Server) app(w http.ResponseWriter, r *http.Request) (*argocd.Application, *state, bool) {
	ns, name, err := argocd.ParseAppHeader(r.Header.Get(headerApp))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return nil, nil, false
	}
	app, err := argocd.Get(r.Context(), s.Kube, ns, name)
	if errors.Is(err, kube.ErrNotFound) {
		fail(w, http.StatusNotFound, "application not found")
		return nil, nil, false
	}
	if err != nil {
		s.Log.Error("get application", "app", ns+"/"+name, "err", err)
		fail(w, http.StatusBadGateway, "could not read application")
		return nil, nil, false
	}
	d := app.Spec.Destination
	c, err := s.Clusters.Resolve(r.Context(), d.Server, d.Name)
	if err == nil {
		return app, s.state(c), true
	}
	switch {
	case errors.Is(err, clusters.ErrRemoteDisabled):
		fail(w, http.StatusNotImplemented, err.Error())
	case errors.Is(err, clusters.ErrUnknownCluster):
		fail(w, http.StatusUnprocessableEntity, err.Error())
	default:
		s.Log.Error("find cluster", "app", ns+"/"+name, "err", err)
		msg := "could not read Argo CD's clusters"
		if errors.Is(err, clusters.ErrCredentials) {
			msg = clusters.ErrCredentials.Error()
		}
		fail(w, http.StatusBadGateway, msg+" (see the backend's log)")
	}
	return nil, nil, false
}

// flows reads the traffic of the window the request asks for.
func (s *state) flows(w http.ResponseWriter, r *http.Request) (*entry, string, bool) {
	window := r.URL.Query().Get("window")
	if window == "" {
		window = "1h"
	}
	d, ok := windows[window]
	if !ok {
		fail(w, http.StatusBadRequest, "unknown window")
		return nil, "", false
	}
	e, err := s.load(r.Context(), window, d)
	if err != nil {
		s.log.Error("list flows", "window", window, "err", err)
		msg := "could not read the cluster's flows (see the backend's log)"
		switch {
		case errors.Is(err, goldmane.ErrNotRunning):
			msg = "Goldmane is not running on the cluster " + s.Name + ". The extension needs Calico installed by the Tigera operator, with Goldmane and Whisker enabled"
		case errors.Is(err, hubble.ErrNotRunning):
			msg = "Hubble Relay is not running on the cluster " + s.Name + ". With Cilium, the extension needs hubble.relay.enabled=true in its Helm values"
		case errors.Is(err, clusters.ErrNoNetwork):
			msg = "Neither Calico nor Cilium was found on the cluster " + s.Name
		}
		fail(w, http.StatusBadGateway, msg)
		return nil, "", false
	}
	return e, window, true
}

// read returns the cluster's workloads and policies, at most snapshotTTL old.
// The caller holds policyMu.
func (s *state) read(cni string) (*policy.Snapshot, error) {
	if s.snapshot != nil && s.cni == cni && time.Since(s.snapshot.At) < snapshotTTL {
		return s.snapshot, nil
	}
	// Not the request's context: the result is for everyone.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snap, err := policy.Load(ctx, s.Kube, cni)
	if err == nil {
		s.snapshot, s.cni = snap, cni
	}
	return snap, err
}

// policies is read for a request. The caller holds policyMu.
func (s *state) policies(w http.ResponseWriter, cni string) (*policy.Snapshot, bool) {
	snap, err := s.read(cni)
	if err != nil {
		s.log.Error("read policies", "err", err)
		msg := "could not read the cluster's network policies (see the backend's log)"
		if errors.Is(err, policy.ErrNoCalicoAPI) {
			msg = err.Error() + " on the cluster " + s.Name
		}
		fail(w, http.StatusBadGateway, msg)
		return nil, false
	}
	return snap, true
}

func (s *state) serveAccess(w http.ResponseWriter, r *http.Request, ns string) {
	e, window, ok := s.flows(w, r)
	if !ok {
		return
	}
	result, ok := s.analyze(w, e, window)
	if !ok {
		return
	}
	if ns != "" {
		result = result.ForNamespace(ns)
	}
	writeJSON(w, http.StatusOK, AccessResponse{
		Scope: scopeName(ns), Cluster: s.Name, CNI: e.cni, Namespace: ns, Window: window, Start: e.start, End: e.end, Since: e.since, Truncated: e.truncated, Analysis: result,
	})
}

func (s *state) analyze(w http.ResponseWriter, e *entry, window string) (*policy.Analysis, bool) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	snap, ok := s.policies(w, e.cni)
	if !ok {
		return nil, false
	}
	a := s.analyses[window]
	if a == nil || a.flows != e || a.snapshot != snap {
		a = &analysis{e, snap, snap.Analyze(e.links, e.hits)}
		if s.analyses == nil {
			s.analyses = map[string]*analysis{}
		}
		s.analyses[window] = a
	}
	return a.result, true
}

// serveSuggest writes policies for one workload, ?namespace= &workload=.
func (s *state) serveSuggest(w http.ResponseWriter, r *http.Request, ns string) {
	q := r.URL.Query()
	if ns != "" && q.Get("namespace") != ns {
		fail(w, http.StatusForbidden, "only the application's destination namespace is permitted")
		return
	}
	e, window, ok := s.flows(w, r)
	if !ok {
		return
	}
	if e.cni == flows.GKE {
		fail(w, http.StatusNotImplemented, "policy suggestions are not supported on GKE Dataplane V2")
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if snap, ok := s.policies(w, e.cni); ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"window": window, "truncated": e.truncated, "suggestions": snap.Suggest(q.Get("namespace"), q.Get("workload"), window, e.links),
		})
	}
}

func (s *state) serveMap(w http.ResponseWriter, r *http.Request, ns string) {
	e, window, ok := s.flows(w, r)
	if !ok {
		return
	}
	resp := Response{Scope: scopeName(ns), Cluster: s.Name, CNI: e.cni, Namespace: ns, Window: window, Start: e.start, End: e.end, Since: e.since, Until: e.until, Links: e.links, Truncated: e.truncated}
	if ns != "" {
		resp.Links = flows.ForNamespace(resp.Links, ns)
	}
	if len(resp.Links) > maxLinks {
		resp.Links, resp.Truncated = resp.Links[:maxLinks], true
	}
	writeJSON(w, http.StatusOK, resp)
}

// load returns the cluster's links for a window, at most cacheTTL old. However
// many users and applications ask, there is one query per window.
func (s *state) load(ctx context.Context, window string, d time.Duration) (*entry, error) {
	s.mu.Lock()
	e := s.cache[window]
	if e == nil || (e.done() && (e.err != nil || time.Since(e.end) > cacheTTL)) {
		now := time.Now()
		e = &entry{ready: make(chan struct{}), start: now.Add(-d), end: now}
		if s.cache == nil {
			s.cache = map[string]*entry{}
		}
		s.cache[window] = e
		go s.fill(e)
	}
	s.mu.Unlock()
	select {
	case <-e.ready:
		return e, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *state) fill(e *entry) {
	defer close(e.ready)
	// Not the request's context: others may be waiting for the result.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t, err := s.Flows.Traffic(ctx, e.start, e.end)
	if err != nil {
		e.err = err
		return
	}
	e.cni, e.links, e.hits, e.since, e.truncated = t.CNI, t.Links, t.Hits, t.Since, t.Truncated
	if !t.Until.IsZero() {
		e.until = &t.Until
	}
	if e.since.IsZero() || e.since.After(e.end) {
		e.since = e.end
	}
	if (e.cni == flows.Cilium || e.cni == flows.GKE) && len(e.links) > 0 {
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
		snap, err := s.read(e.cni)
		if err != nil { // the map is still worth showing
			s.log.Warn("read policies to explain denials", "err", err)
			return
		}
		snap.Explain(e.links)
	}
}

func (e *entry) done() bool {
	select {
	case <-e.ready:
		return true
	default:
		return false
	}
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ParseList turns a comma separated list into a set.
func ParseList(v string) map[string]bool {
	set := map[string]bool{}
	for _, u := range strings.Split(v, ",") {
		if u = strings.TrimSpace(u); u != "" {
			set[u] = true
		}
	}
	return set
}
