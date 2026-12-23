package hubble

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"google.golang.org/grpc/credentials"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

const (
	GKENamespace  = "gke-managed-dpv2-observability"
	gkeAddr       = "hubble-relay." + GKENamespace + ".svc.cluster.local:443"
	gkeServerName = "relay." + GKENamespace + ".svc.cluster.local"
	gkeSecretPath = "/api/v1/namespaces/" + GKENamespace + "/secrets/hubble-relay-client-certs"
)

// CollectGKE uses the same client identity as GKE's managed Hubble CLI.
func CollectGKE(k kube.Getter, addr string, dial func(context.Context) (net.Conn, error), log *slog.Logger) (*Collector, error) {
	if addr == "" {
		addr = gkeAddr
	}
	base := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: gkeServerName}
	creds := gkeCredentials{TransportCredentials: credentials.NewTLS(base), kube: k}
	return startCollector(addr, dial, creds, flows.GKE, log)
}

type gkeCredentials struct {
	credentials.TransportCredentials
	kube kube.Getter
}

func (c gkeCredentials) Clone() credentials.TransportCredentials {
	return gkeCredentials{TransportCredentials: c.TransportCredentials.Clone(), kube: c.kube}
}

func (c gkeCredentials) ClientHandshake(ctx context.Context, authority string, conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	// The managed Secret rotates. Read it on each new connection and let gRPC
	// verify the relay's chain and DNS identity using the current CA.
	var secret struct {
		Data map[string][]byte `json:"data"`
	}
	if err := c.kube.Get(ctx, gkeSecretPath, &secret); err != nil {
		return nil, nil, fmt.Errorf("read GKE Hubble Relay client credentials: %w", err)
	}
	cert, err := tls.X509KeyPair(secret.Data["tls.crt"], secret.Data["tls.key"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid GKE Hubble Relay client key pair: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(secret.Data["ca.crt"]) {
		return nil, nil, errors.New("GKE Hubble Relay CA bundle contains no certificates")
	}
	return credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		ServerName:   gkeServerName,
		RootCAs:      roots,
		Certificates: []tls.Certificate{cert},
	}).ClientHandshake(ctx, authority, conn)
}
