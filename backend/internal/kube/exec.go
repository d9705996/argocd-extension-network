package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ExecConfig is Argo CD's execProviderConfig: a credential plugin that prints
// an ExecCredential (client.authentication.k8s.io), e.g. argocd-k8s-auth,
// kubelogin or gke-gcloud-auth-plugin.
type ExecConfig struct {
	Command     string            `json:"command"`
	Args        []string          `json:"args"`
	Env         map[string]string `json:"env"`
	APIVersion  string            `json:"apiVersion"`
	InstallHint string            `json:"installHint"`
}

// AWSAuthConfig is Argo CD's awsAuthConfig (EKS). Argo CD turns it into
// `argocd-k8s-auth aws ...`; so does the backend.
type AWSAuthConfig struct {
	ClusterName string `json:"clusterName"`
	RoleARN     string `json:"roleARN"`
	Profile     string `json:"profile"`
}

// AllowedExecCommands are the credential plugins the backend may run, by
// file name. The command comes from an Argo CD cluster secret: whoever can
// write those can already run commands in Argo CD, but the list keeps the
// backend from running anything else. Set from ALLOWED_EXEC_COMMANDS.
var AllowedExecCommands = map[string]bool{
	"argocd-k8s-auth":        true,
	"kubelogin":              true,
	"gke-gcloud-auth-plugin": true,
	"aws-iam-authenticator":  true,
	"aws":                    true,
}

const (
	execTimeout   = 30 * time.Second
	refreshBefore = time.Minute // renew a token this long before it expires
	noExpiryTTL   = 5 * time.Minute
)

// execTokens runs a credential plugin and caches its token until it expires.
type execTokens struct {
	cfg ExecConfig

	mu     sync.Mutex
	token  string
	expiry time.Time
	now    func() time.Time
}

func awsExec(a AWSAuthConfig) ExecConfig {
	args := []string{"aws", "--cluster-name", a.ClusterName}
	if a.RoleARN != "" {
		args = append(args, "--role-arn", a.RoleARN)
	}
	if a.Profile != "" {
		args = append(args, "--profile", a.Profile)
	}
	return ExecConfig{Command: "argocd-k8s-auth", Args: args, APIVersion: "client.authentication.k8s.io/v1beta1"}
}

func newExecTokens(cfg ExecConfig) (*execTokens, error) {
	if cfg.Command == "" {
		return nil, fmt.Errorf("%w: execProviderConfig has no command", ErrUnsupportedAuth)
	}
	if !AllowedExecCommands[filepath.Base(cfg.Command)] {
		return nil, fmt.Errorf("%w: credential plugin %q is not in ALLOWED_EXEC_COMMANDS", ErrUnsupportedAuth, filepath.Base(cfg.Command))
	}
	if cfg.APIVersion == "" {
		cfg.APIVersion = "client.authentication.k8s.io/v1beta1"
	}
	return &execTokens{cfg: cfg, now: time.Now}, nil
}

// Token returns a valid token, running the plugin when needed.
func (t *execTokens) Token(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && t.now().Before(t.expiry.Add(-refreshBefore)) {
		return t.token, nil
	}
	tok, exp, err := t.run(ctx)
	if err != nil {
		return "", err
	}
	if exp.IsZero() {
		exp = t.now().Add(noExpiryTTL + refreshBefore)
	}
	t.token, t.expiry = tok, exp
	return tok, nil
}

// Invalidate drops the cached token (after a 401).
func (t *execTokens) Invalidate() {
	t.mu.Lock()
	t.token = ""
	t.mu.Unlock()
}

func (t *execTokens) run(ctx context.Context) (string, time.Time, error) {
	path, err := exec.LookPath(t.cfg.Command)
	if err != nil {
		hint := t.cfg.InstallHint
		if hint == "" {
			hint = "add it to the backend image (see README, remote clusters)"
		}
		return "", time.Time{}, fmt.Errorf("%w: credential plugin %q not found: %s", ErrUnsupportedAuth, t.cfg.Command, hint)
	}
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, t.cfg.Args...)
	// The plugin needs the pod's environment (cloud workload identity:
	// AWS_ROLE_ARN, AWS_WEB_IDENTITY_TOKEN_FILE, GOOGLE_*, AZURE_*, ...).
	env := os.Environ()
	for k, v := range t.cfg.Env {
		env = append(env, k+"="+v)
	}
	info, _ := json.Marshal(map[string]any{"apiVersion": t.cfg.APIVersion, "kind": "ExecCredential", "spec": map[string]any{"interactive": false}})
	cmd.Env = append(env, "KUBERNETES_EXEC_INFO="+string(info))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return "", time.Time{}, fmt.Errorf("credential plugin %s: %v: %s", filepath.Base(path), err, msg)
	}
	var cred struct {
		Status struct {
			Token               string `json:"token"`
			ExpirationTimestamp string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &cred); err != nil {
		return "", time.Time{}, fmt.Errorf("credential plugin %s: invalid ExecCredential: %w", filepath.Base(path), err)
	}
	if cred.Status.Token == "" {
		return "", time.Time{}, errors.New("credential plugin returned no token (client certificates from plugins are not supported)")
	}
	var exp time.Time
	if cred.Status.ExpirationTimestamp != "" {
		if exp, err = time.Parse(time.RFC3339, cred.Status.ExpirationTimestamp); err != nil {
			return "", time.Time{}, fmt.Errorf("credential plugin: bad expirationTimestamp: %w", err)
		}
	}
	return cred.Status.Token, exp, nil
}
