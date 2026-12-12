package kube

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

// kubelet echoes the data channel of a port-forward back.
func kubelet(t *testing.T, fail string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "/api/v1/namespaces/ns/pods/p/portforward?ports=7443" || r.Header.Get("Authorization") != "Bearer t" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ws, err := (&websocket.Upgrader{Subprotocols: []string{forwardProtocol}}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer ws.Close()
		for ch := range byte(2) {
			_ = ws.WriteMessage(websocket.BinaryMessage, []byte{ch, 0x13, 0x1d}) // 7443, little endian
		}
		if fail != "" {
			_ = ws.WriteMessage(websocket.BinaryMessage, append([]byte{channelError}, fail...))
			return
		}
		for {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			_ = ws.WriteMessage(websocket.BinaryMessage, msg)
		}
	}))
}

func TestDialPod(t *testing.T) {
	srv := kubelet(t, "")
	defer srv.Close()
	c, err := NewRemote(srv.URL, RemoteConfig{BearerToken: "t"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.DialPod(context.Background(), "ns", "p", 7443)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sent := bytes.Repeat([]byte("0123456789"), 10_000) // several messages
	go func() { _, _ = conn.Write(sent) }()
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, sent) {
		t.Fatalf("%v, equal: %v", err, bytes.Equal(got, sent))
	}

	c, _ = NewRemote(srv.URL, RemoteConfig{BearerToken: "wrong"})
	if _, err := c.DialPod(context.Background(), "ns", "p", 7443); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("want the API server's answer, got %v", err)
	}
}

func TestDialPodError(t *testing.T) {
	srv := kubelet(t, "connection refused")
	defer srv.Close()
	c, _ := NewRemote(srv.URL, RemoteConfig{BearerToken: "t"})
	conn, err := c.DialPod(context.Background(), "ns", "p", 7443)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("%v", err)
	}
}
