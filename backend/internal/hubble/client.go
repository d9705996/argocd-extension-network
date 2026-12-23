// Package hubble reads Cilium's flows from Hubble Relay.
//
// Unlike Calico's Goldmane, Hubble aggregates and keeps nothing: each node has a
// buffer of its last few thousand events, seconds to minutes on a busy one. So
// a Collector follows the stream and adds it up itself, for up to 24 hours.
package hubble

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/flows"
	flowpb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble/proto/flow"
	observerpb "github.com/kazmkorkmaz/argocd-extension-network/backend/internal/hubble/proto/observer"
	"github.com/kazmkorkmaz/argocd-extension-network/backend/internal/kube"
)

const (
	// Label of Hubble Relay's pods.
	Label = "k8s-app=hubble-relay"
	port  = 4245

	seedTimeout = 20 * time.Second
	maxRetry    = 30 * time.Second
)

// ErrNotRunning: the cluster has Cilium, but no Hubble Relay to ask.
var ErrNotRunning = errors.New("Hubble Relay is not running")

// ForwardTo returns a dialer that forwards to a ready Hubble Relay pod through
// the cluster's API server.
func ForwardTo(k kube.Forwarder, namespace string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := kube.DialReady(ctx, k, namespace, Label, port)
		if errors.Is(err, kube.ErrNotFound) {
			return nil, ErrNotRunning
		}
		return conn, err
	}
}

// Collector follows one cluster's flows until it is closed.
type Collector struct {
	store  store
	cni    string
	conn   *grpc.ClientConn
	log    *slog.Logger
	cancel context.CancelFunc

	seeded chan struct{} // closed once Hubble's buffers have been read
	mu     sync.Mutex
	err    error // why there is no connection now
}

// Collect starts to follow Hubble Relay at addr, or through dial.
func Collect(addr string, dial func(context.Context) (net.Conn, error), log *slog.Logger) (*Collector, error) {
	return startCollector(addr, dial, insecure.NewCredentials(), flows.Cilium, log)
}

func startCollector(addr string, dial func(context.Context) (net.Conn, error), creds credentials.TransportCredentials, cni string, log *slog.Logger) (*Collector, error) {
	c := &Collector{log: log, cni: cni, seeded: make(chan struct{})}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 5 * time.Minute, Timeout: 20 * time.Second}),
	}
	if dial != nil {
		addr = "passthrough:///hubble-relay"
		opts = append(opts, grpc.WithNoProxy(), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			conn, err := dial(ctx)
			if err != nil {
				c.fail(err) // gRPC only passes on the text
			}
			return conn, err
		}))
	}
	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return nil, err
	}
	c.conn = conn
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.run(ctx)
	return c, nil
}

// Close stops collecting.
func (c *Collector) Close() error {
	c.cancel()
	return c.conn.Close()
}

func (c *Collector) fail(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
}

func (c *Collector) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Traffic returns what was collected for a window. Once there is something, a
// connection that broke is no error: it is tried again in the background.
func (c *Collector) Traffic(ctx context.Context, start, end time.Time) (*flows.Traffic, error) {
	wait := time.NewTimer(seedTimeout)
	defer wait.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-c.seeded:
			t := c.store.read(start, end)
			t.CNI = c.cni
			if c.failure() != nil {
				c.store.mu.Lock()
				t.Until = c.store.last
				c.store.mu.Unlock()
			}
			return t, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait.C:
			if err := c.failure(); err != nil {
				return nil, err
			}
			return nil, errors.New("Hubble Relay did not answer in time")
		case <-tick.C:
			if err := c.failure(); err != nil {
				return nil, err
			}
		}
	}
}

func (c *Collector) run(ctx context.Context) {
	retry := time.Second
	for ctx.Err() == nil {
		began := time.Now()
		err := c.follow(ctx)
		if ctx.Err() != nil {
			return
		}
		if status.Code(err) == codes.Unavailable && c.failure() != nil {
			err = c.failure()
		}
		c.fail(err)
		if time.Since(began) > time.Minute {
			retry = time.Second // it had worked
		}
		c.log.Warn("Hubble Relay disconnected", "err", err, "retryIn", retry.String())
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
		retry = min(2*retry, maxRetry)
	}
}

// follow reads Hubble's buffers, then everything new, until the stream breaks.
func (c *Collector) follow(ctx context.Context) error {
	c.store.mu.Lock()
	since := c.store.last
	c.store.mu.Unlock()
	if since.IsZero() {
		since = time.Now().Add(-keep)
	}
	// A query that ends tells when the buffers are read; following never does.
	if err := c.read(ctx, since, false); err != nil {
		return err
	}
	c.fail(nil)
	select {
	case <-c.seeded:
	default:
		close(c.seeded)
		c.log.Info("following Hubble Relay")
	}
	c.store.mu.Lock()
	if c.store.last.After(since) {
		since = c.store.last
	}
	c.store.mu.Unlock()
	if err := c.read(ctx, since, true); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func (c *Collector) read(ctx context.Context, since time.Time, follow bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := observerpb.NewObserverClient(c.conn).GetFlows(ctx, &observerpb.GetFlowsRequest{
		Since: timestamppb.New(since), Follow: follow, Whitelist: wanted,
	})
	if err != nil {
		return err
	}
	for {
		res, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if f := res.GetFlow(); f != nil && f.GetTime().AsTime().After(since) {
			c.store.add(f, time.Now())
		}
		// Reading a full buffer always loses its oldest events; only what is
		// lost while following is missing from the numbers.
		if follow && res.GetLostEvents().GetNumEventsLost() > 0 {
			c.store.lost(time.Now())
		}
	}
}

// wanted leaves out events that add nothing, before they are sent: packets seen
// on their way between two points, and requests that were answered.
var wanted = []*flowpb.FlowFilter{
	{EventType: []*flowpb.EventTypeFilter{
		{Type: eventVerdict}, {Type: eventDrop},
		{Type: eventTrace, MatchSubType: true, SubType: 0},  // to the endpoint
		{Type: eventTrace, MatchSubType: true, SubType: 3},  // to the node's network stack
		{Type: eventTrace, MatchSubType: true, SubType: 4},  // to the overlay
		{Type: eventTrace, MatchSubType: true, SubType: 11}, // to the network
	}},
	{EventType: []*flowpb.EventTypeFilter{{Type: eventL7}}, Verdict: []flowpb.Verdict{flowpb.Verdict_DROPPED}},
}
