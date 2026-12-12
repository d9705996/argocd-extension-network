// Package goldmane reads aggregated flow logs from Calico's Goldmane API.
package goldmane

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/goldmane/proto"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

const (
	pageSize   = 1000
	maxFlows   = 100_000         // per query: bounds memory on very busy clusters
	maxMessage = 64 << 20        // bytes, one page
	credsTTL   = 5 * time.Minute // certificates rotate
	port       = 7443
)

type Config struct {
	Addr       string // host:port
	ServerName string // name in Goldmane's certificate
	// Where the Tigera operator keeps the client key pair and the CA bundle.
	Namespace string
	Secret    string
	CAConfig  string
	// Dial replaces the connection to Addr: through another cluster's API
	// server, where Addr doesn't resolve. See ForwardTo.
	Dial func(context.Context) (net.Conn, error)
}

// ErrNotRunning: the cluster has no Goldmane, or no certificate for it.
var ErrNotRunning = errors.New("Goldmane is not running")

// Forwarder is a cluster whose pods can be reached through its API server.
type Forwarder interface {
	kube.Getter
	DialPod(ctx context.Context, namespace, pod string, port int) (net.Conn, error)
}

// ForwardTo returns a Dial that forwards to a ready Goldmane pod. A new pod is
// looked up for every connection, so a restart of Goldmane only costs one.
func ForwardTo(k Forwarder, namespace string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var pods struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Status struct {
					Conditions []struct {
						Type   string `json:"type"`
						Status string `json:"status"`
					} `json:"conditions"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := k.Get(ctx, "/api/v1/namespaces/"+url.PathEscape(namespace)+"/pods?labelSelector="+url.QueryEscape("k8s-app=goldmane"), &pods); err != nil {
			return nil, err
		}
		for _, p := range pods.Items {
			for _, c := range p.Status.Conditions {
				if c.Type == "Ready" && c.Status == "True" {
					return k.DialPod(ctx, namespace, p.Metadata.Name, port)
				}
			}
		}
		return nil, ErrNotRunning
	}
}

// Client queries Goldmane over mutual TLS. Goldmane accepts any client with a
// certificate signed by the Tigera operator; the client reads one the operator
// already issued (see deploy/backend.yaml for the RBAC: that one Secret only).
type Client struct {
	cfg  Config
	kube kube.Getter
	conn *grpc.ClientConn

	mu    sync.Mutex
	at    time.Time
	cert  *tls.Certificate
	roots *x509.CertPool

	// Why the last connection failed. gRPC only passes on the text.
	failMu  sync.Mutex
	failure error
}

func (c *Client) failed(err error) error {
	c.failMu.Lock()
	c.failure = err
	c.failMu.Unlock()
	return err
}

func New(cfg Config, k kube.Getter) (*Client, error) {
	c := &Client{cfg: cfg, kube: k}
	tc := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.ServerName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, _, err := c.credentials(context.Background())
			return cert, c.failed(err)
		},
		// The CA can rotate while the process runs, so the chain and the
		// server name are verified below against the current bundle.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, roots, err := c.credentials(context.Background())
			if err != nil {
				return c.failed(err)
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("goldmane sent no certificate")
			}
			opts := x509.VerifyOptions{Roots: roots, DNSName: cfg.ServerName, Intermediates: x509.NewCertPool()}
			for _, ic := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(ic)
			}
			_, err = cs.PeerCertificates[0].Verify(opts)
			return err
		},
	}
	addr := cfg.Addr
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tc)),
		// Don't make people wait minutes after Goldmane is back.
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 10 * time.Second}, MinConnectTimeout: 15 * time.Second}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 5 * time.Minute}),
	}
	if cfg.Dial != nil {
		addr = "passthrough:///goldmane"
		opts = append(opts, grpc.WithNoProxy(), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			conn, err := cfg.Dial(ctx)
			return conn, c.failed(err)
		}))
	}
	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return c, nil
}

// Close ends the connection.
func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) credentials(ctx context.Context) (*tls.Certificate, *x509.CertPool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.at) < credsTTL {
		return c.cert, c.roots, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	base := "/api/v1/namespaces/" + url.PathEscape(c.cfg.Namespace)
	var secret struct {
		Data map[string][]byte `json:"data"` // encoding/json decodes the base64
	}
	if err := c.kube.Get(ctx, base+"/secrets/"+url.PathEscape(c.cfg.Secret), &secret); err != nil {
		if errors.Is(err, kube.ErrNotFound) {
			err = ErrNotRunning // the operator creates it with Whisker
		}
		return nil, nil, fmt.Errorf("read client certificate %s/%s: %w", c.cfg.Namespace, c.cfg.Secret, err)
	}
	cert, err := tls.X509KeyPair(secret.Data["tls.crt"], secret.Data["tls.key"])
	if err != nil {
		return nil, nil, fmt.Errorf("client certificate %s/%s: %w", c.cfg.Namespace, c.cfg.Secret, err)
	}
	var cm struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := c.kube.Get(ctx, base+"/configmaps/"+url.PathEscape(c.cfg.CAConfig), &cm); err != nil {
		return nil, nil, fmt.Errorf("read CA bundle %s/%s: %w", c.cfg.Namespace, c.cfg.CAConfig, err)
	}
	roots, found := x509.NewCertPool(), false
	for _, raw := range cm.Data {
		var pem string
		if json.Unmarshal(raw, &pem) == nil && roots.AppendCertsFromPEM([]byte(pem)) {
			found = true
		}
	}
	if !found {
		return nil, nil, fmt.Errorf("CA bundle %s/%s has no certificates", c.cfg.Namespace, c.cfg.CAConfig)
	}
	c.cert, c.roots, c.at = &cert, roots, time.Now()
	return c.cert, c.roots, nil
}

// List returns the flows between start and end. truncated is true when there
// are more than maxFlows.
func (c *Client) List(ctx context.Context, start, end time.Time) (flows []*pb.Flow, truncated bool, err error) {
	api := pb.NewFlowsClient(c.conn)
	// Absolute times: relative ones would shift between pages.
	for page := int64(0); ; page++ {
		req := &pb.FlowListRequest{StartTimeGte: start.Unix(), StartTimeLt: end.Unix(), Page: page, PageSize: pageSize}
		res, err := api.List(ctx, req)
		if status.Code(err) == codes.Unavailable {
			// The connection was cut while idle, or Goldmane restarted.
			res, err = api.List(ctx, req)
		}
		if err != nil {
			c.failMu.Lock()
			failure := c.failure
			c.failMu.Unlock()
			if failure != nil && status.Code(err) == codes.Unavailable {
				err = failure
			}
			return nil, false, err
		}
		for _, f := range res.GetFlows() {
			if f.GetFlow().GetKey() != nil {
				flows = append(flows, f.GetFlow())
			}
		}
		if len(res.GetFlows()) < pageSize || page+1 >= res.GetMeta().GetTotalPages() {
			return flows, false, nil
		}
		if len(flows) >= maxFlows {
			return flows, true, nil
		}
	}
}
