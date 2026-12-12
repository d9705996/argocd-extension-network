package kube

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHelperProcess is the credential plugin: the test binary runs itself.
// It prints an ExecCredential whose token counts the runs (via a file).
func TestHelperProcess(t *testing.T) {
	if os.Getenv("CAL_HELPER") != "1" {
		return
	}
	if !strings.Contains(os.Getenv("KUBERNETES_EXEC_INFO"), `"kind":"ExecCredential"`) {
		fmt.Fprint(os.Stderr, "no KUBERNETES_EXEC_INFO")
		os.Exit(1)
	}
	counter := os.Getenv("CAL_COUNTER")
	b, _ := os.ReadFile(counter)
	n := len(b) + 1
	_ = os.WriteFile(counter, append(b, 'x'), 0o600)
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"tok-%d","expirationTimestamp":%q}}`, n, exp)
	os.Exit(0)
}

func helperPlugin(t *testing.T) ExecConfig {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	AllowedExecCommands[filepath.Base(self)] = true
	t.Cleanup(func() { delete(AllowedExecCommands, filepath.Base(self)) })
	return ExecConfig{
		Command: self,
		Args:    []string{"-test.run=TestHelperProcess"},
		Env:     map[string]string{"CAL_HELPER": "1", "CAL_COUNTER": filepath.Join(t.TempDir(), "count")},
	}
}

func TestExecCredentialPlugin(t *testing.T) {
	var revoked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer tok-") || (revoked.Load() && auth == "Bearer tok-1") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"token": %q}`, strings.TrimPrefix(auth, "Bearer "))
	}))
	defer srv.Close()

	c, err := NewRemote(srv.URL, RemoteConfig{ExecProviderConfig: ptr(helperPlugin(t))})
	if err != nil {
		t.Fatal(err)
	}
	get := func() string {
		var out struct{ Token string }
		if err := c.Get(context.Background(), "/api", &out); err != nil {
			t.Fatal(err)
		}
		return out.Token
	}
	if a, b := get(), get(); a != "tok-1" || b != "tok-1" {
		t.Fatalf("token should be fetched once and cached: %s, %s", a, b)
	}
	// The server revokes the token early: one 401, then a fresh token.
	revoked.Store(true)
	if got := get(); got != "tok-2" {
		t.Fatalf("after 401 want a new token, got %s", got)
	}
	// Close to expiry: renewed before use.
	c.exec.mu.Lock()
	c.exec.expiry = time.Now().Add(30 * time.Second)
	c.exec.mu.Unlock()
	if got := get(); got != "tok-3" {
		t.Fatalf("near expiry want a new token, got %s", got)
	}
}

func TestExecPluginErrors(t *testing.T) {
	cfg := helperPlugin(t)
	cfg.Command = filepath.Join(filepath.Dir(cfg.Command), "argocd-k8s-auth") // allowed name, not installed
	c, err := NewRemote("http://127.0.0.1:1", RemoteConfig{ExecProviderConfig: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Get(context.Background(), "/api", &struct{}{})
	if !errors.Is(err, ErrUnsupportedAuth) || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing plugin: want ErrUnsupportedAuth / not found, got %v", err)
	}

	if _, err := NewRemote("http://x", RemoteConfig{AWSAuthConfig: &AWSAuthConfig{}}); !errors.Is(err, ErrUnsupportedAuth) {
		t.Fatalf("awsAuthConfig without clusterName: got %v", err)
	}
	e := awsExec(AWSAuthConfig{ClusterName: "prod", RoleARN: "arn:aws:iam::1:role/r"})
	if e.Command != "argocd-k8s-auth" || strings.Join(e.Args, " ") != "aws --cluster-name prod --role-arn arn:aws:iam::1:role/r" {
		t.Fatalf("aws exec: %+v", e)
	}
}

func ptr[T any](v T) *T { return &v }
