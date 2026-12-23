package hubble

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	pb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble/proto/observer"
)

type relaySecret map[string][]byte

func (s relaySecret) Get(_ context.Context, path string, out any) error {
	if path != gkeSecretPath {
		return io.ErrUnexpectedEOF
	}
	data, err := json.Marshal(map[string]relaySecret{"data": s})
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

type relayServer struct{ pb.UnimplementedObserverServer }

func (relayServer) GetFlows(req *pb.GetFlowsRequest, stream grpc.ServerStreamingServer[pb.GetFlowsResponse]) error {
	if req.GetFollow() {
		<-stream.Context().Done()
		return stream.Context().Err()
	}
	f := flow(web, reserved("kube-apiserver"), 443, trace(leave, fresh), ip("192.0.2.10"))
	f.Time = timestamppb.New(time.Now().Add(-time.Minute))
	return stream.Send(&pb.GetFlowsResponse{ResponseTypes: &pb.GetFlowsResponse_Flow{Flow: f}})
}

func TestGKERelayMutualTLS(t *testing.T) {
	for _, name := range []string{gkeServerName, "wrong-relay.example"} {
		t.Run(name, func(t *testing.T) {
			identity, certPEM, keyPEM := relayIdentity(t, name)
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(certPEM)
			srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
				MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
			})))
			pb.RegisterObserverServer(srv, relayServer{})
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(srv.Stop)
			go func() { _ = srv.Serve(listener) }()
			t.Cleanup(func() { _ = listener.Close() })
			c, err := CollectGKE(relaySecret{"ca.crt": certPEM, "tls.crt": certPEM, "tls.key": keyPEM}, listener.Addr().String(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			now := time.Now()
			got, err := c.Traffic(ctx, now.Add(-time.Hour), now)
			if name != gkeServerName {
				if err == nil || !strings.Contains(err.Error(), "certificate is valid for") {
					t.Fatalf("expected relay DNS verification failure, got %v", err)
				}
			} else if err != nil || got.CNI != flows.GKE || len(got.Links) != 1 {
				t.Fatalf("expected GKE flow stream, got %+v, %v", got, err)
			} else if l := got.Links[0]; l.To.Type != flows.KubeAPI || len(l.Addrs) != 1 || l.Addrs[0] != netip.MustParseAddr("192.0.2.10") {
				t.Fatalf("expected the classified API flow to retain its endpoint address, got %+v", l)
			}
		})
	}
}

func relayIdentity(t *testing.T, name string) (tls.Certificate, []byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	identity, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return identity, certPEM, keyPEM
}
