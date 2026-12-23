package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/clusters"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/server"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("exit", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	kc, err := kube.New()
	if err != nil {
		return err
	}
	cfg := goldmane.Config{
		Addr:       env("GOLDMANE_ADDR", "goldmane.calico-system.svc.cluster.local:7443"),
		ServerName: env("GOLDMANE_SERVER_NAME", "goldmane.calico-system.svc"),
		Namespace:  env("CALICO_NAMESPACE", "calico-system"),
		Secret:     env("GOLDMANE_CLIENT_SECRET", "whisker-backend-key-pair"),
		CAConfig:   env("GOLDMANE_CA_CONFIGMAP", "goldmane-ca-bundle"),
	}
	local := clusters.Local(kc, cfg, os.Getenv("HUBBLE_ADDR"), log)
	if v := os.Getenv("ALLOWED_EXEC_COMMANDS"); v != "" {
		kube.AllowedExecCommands = server.ParseList(v)
	}
	registry := &clusters.Registry{
		Local:              &clusters.Cluster{Name: server.InClusterName, Kube: kc, Flows: local},
		LocalURLs:          server.ParseList(env("ALLOWED_CLUSTER_URLS", server.InClusterURL)),
		LocalNames:         server.ParseList(env("ALLOWED_CLUSTER_NAMES", server.InClusterName)),
		Remote:             os.Getenv("REMOTE_CLUSTERS") == "true",
		Namespace:          env("ARGOCD_NAMESPACE", "argocd"),
		ConfigMapNamespace: os.Getenv("CLUSTER_CONFIGMAP_NAMESPACE"),
		Connect:            clusters.Connect(cfg, log),
	}
	s := &server.Server{Kube: kc, Clusters: registry, Log: log}
	log.Info("config", "remoteClusters", registry.Remote, "goldmane", cfg.Addr, "clientSecret", cfg.Namespace+"/"+cfg.Secret)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go local.Warm(ctx)
	errs := make(chan error, 2)
	var servers []*http.Server
	for _, l := range []struct {
		scope, addr string
		handler     http.Handler
	}{
		{"app", env("LISTEN_ADDR", ":8080"), s.App()},
		{"cluster", env("CLUSTER_LISTEN_ADDR", ":8081"), s.Cluster()},
	} {
		srv := &http.Server{
			Addr: l.addr, Handler: logRequests(log, l.scope, l.handler),
			ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 45 * time.Second,
		}
		servers = append(servers, srv)
		log.Info("listening", "scope", l.scope, "addr", l.addr)
		go func() { errs <- srv.ListenAndServe() }()
	}
	select {
	case err = <-errs:
	case <-ctx.Done():
		err = nil
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdown)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func logRequests(log *slog.Logger, scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if r.URL.Path != "/healthz" {
			log.Info("request", "scope", scope, "method", r.Method, "path", r.URL.Path, "query", r.URL.RawQuery,
				"app", r.Header.Get("Argocd-Application-Name"), "user", r.Header.Get("Argocd-Username"),
				"duration", time.Since(start).String())
		}
	})
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
