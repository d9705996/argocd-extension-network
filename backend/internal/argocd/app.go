// Package argocd reads the Application an extension request is made for.
package argocd

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

type Application struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Destination struct {
			Server    string `json:"server"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"destination"`
	} `json:"spec"`
}

// ParseAppHeader parses the Argocd-Application-Name header ("<namespace>:<name>").
func ParseAppHeader(v string) (namespace, name string, err error) {
	ns, n, ok := strings.Cut(v, ":")
	if !ok || ns == "" || n == "" {
		return "", "", fmt.Errorf("invalid Argocd-Application-Name header %q, want <namespace>:<name>", v)
	}
	return ns, n, nil
}

func Get(ctx context.Context, g kube.Getter, namespace, name string) (*Application, error) {
	var app Application
	path := "/apis/argoproj.io/v1alpha1/namespaces/" + url.PathEscape(namespace) + "/applications/" + url.PathEscape(name)
	if err := g.Get(ctx, path, &app); err != nil {
		return nil, err
	}
	return &app, nil
}

// Key is "<namespace>/<name>".
func (a *Application) Key() string { return a.Metadata.Namespace + "/" + a.Metadata.Name }
