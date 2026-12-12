package kube

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Port forwarding over a WebSocket: every message starts with a channel byte,
// 0 for data and 1 for errors, and each channel's first message is the port.
// This is the kubelet's "v4" protocol; it needs no SPDY, and so no client-go.
const (
	forwardProtocol = "v4.channel.k8s.io"
	channelData     = 0
	channelError    = 1
)

// DialPod connects to a TCP port of a pod through the API server, as `kubectl
// port-forward` does. The credentials need get and create on pods/portforward.
func (c *Client) DialPod(ctx context.Context, namespace, pod string, port int) (net.Conn, error) {
	path := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(pod) + "/portforward?ports=" + strconv.Itoa(port)
	conn, resp, err := c.dialWebSocket(ctx, path)
	if err != nil && resp != nil && resp.StatusCode == http.StatusUnauthorized && c.exec != nil {
		c.exec.Invalidate() // revoked early: once more with a new token
		conn, resp, err = c.dialWebSocket(ctx, path)
	}
	if err != nil {
		if resp == nil {
			return nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if resp.StatusCode == http.StatusNotFound {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("port-forward to %s/%s: %s: %s", namespace, pod, resp.Status, strings.TrimSpace(string(body)))
	}
	return &podConn{ws: conn}, nil
}

func (c *Client) dialWebSocket(ctx context.Context, path string) (*websocket.Conn, *http.Response, error) {
	req, err := c.newRequest(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	u := *req.URL
	u.Scheme = strings.Replace(u.Scheme, "http", "ws", 1)
	d := websocket.Dialer{
		TLSClientConfig: c.transport.TLSClientConfig, Proxy: c.transport.Proxy,
		HandshakeTimeout: 15 * time.Second, Subprotocols: []string{forwardProtocol},
	}
	header := http.Header{}
	if a := req.Header.Get("Authorization"); a != "" {
		header.Set("Authorization", a)
	}
	return d.DialContext(ctx, u.String(), header)
}

// podConn is the data channel as a net.Conn.
type podConn struct {
	ws      *websocket.Conn
	pending []byte  // read from the socket, not yet by the caller
	greeted [2]bool // the port number arrived on the channel
	writeMu sync.Mutex
}

func (p *podConn) Read(b []byte) (int, error) {
	for len(p.pending) == 0 {
		_, msg, err := p.ws.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, websocket.CloseNormalClosure) {
				return 0, io.EOF
			}
			return 0, err
		}
		if len(msg) == 0 {
			continue
		}
		ch, data := msg[0], msg[1:]
		if ch > channelError {
			return 0, fmt.Errorf("port-forward: unexpected channel %d", ch)
		}
		if !p.greeted[ch] {
			if len(data) != 2 || binary.LittleEndian.Uint16(data) == 0 {
				return 0, errors.New("port-forward: unexpected greeting")
			}
			p.greeted[ch] = true
			continue
		}
		if ch == channelError {
			if len(data) == 0 {
				continue
			}
			return 0, fmt.Errorf("port-forward: %s", data)
		}
		p.pending = data
	}
	n := copy(b, p.pending)
	p.pending = p.pending[n:]
	return n, nil
}

func (p *podConn) Write(b []byte) (int, error) {
	const chunk = 32 << 10 // the API server's proxy limits message sizes
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	for sent := 0; sent < len(b); sent += chunk {
		part := b[sent:min(sent+chunk, len(b))]
		if err := p.ws.WriteMessage(websocket.BinaryMessage, append([]byte{channelData}, part...)); err != nil {
			return sent, err
		}
	}
	return len(b), nil
}

func (p *podConn) Close() error                       { return p.ws.Close() }
func (p *podConn) LocalAddr() net.Addr                { return p.ws.LocalAddr() }
func (p *podConn) RemoteAddr() net.Addr               { return p.ws.RemoteAddr() }
func (p *podConn) SetReadDeadline(t time.Time) error  { return p.ws.SetReadDeadline(t) }
func (p *podConn) SetWriteDeadline(t time.Time) error { return p.ws.SetWriteDeadline(t) }
func (p *podConn) SetDeadline(t time.Time) error {
	return errors.Join(p.SetReadDeadline(t), p.SetWriteDeadline(t))
}

// Forwarder is a cluster whose pods can be reached through its API server.
type Forwarder interface {
	Getter
	DialPod(ctx context.Context, namespace, pod string, port int) (net.Conn, error)
}

// DialReady forwards to a ready pod with a label, or returns ErrNotFound. A new
// pod is looked up for every connection, so its restart only costs one.
func DialReady(ctx context.Context, k Forwarder, namespace, label string, port int) (net.Conn, error) {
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
	if err := k.Get(ctx, "/api/v1/namespaces/"+url.PathEscape(namespace)+"/pods?labelSelector="+url.QueryEscape(label), &pods); err != nil {
		return nil, err
	}
	for _, p := range pods.Items {
		for _, c := range p.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				return k.DialPod(ctx, namespace, p.Metadata.Name, port)
			}
		}
	}
	return nil, ErrNotFound
}
