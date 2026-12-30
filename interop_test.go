//go:build !windows

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Optional cross-language fixture. Only runs when explicitly requested, using a
// local TLS relay and an isolated fake Herdr. It does not touch user sessions.
func TestInteropServer(t *testing.T) {
	dir := os.Getenv("HERDLINK_INTEROP_DIR")
	if dir == "" {
		t.Skip("opt-in cross-language fixture")
	}
	if e := secureDir(dir); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(dir, "done")); e == nil {
		t.Fatal("use fresh fixture directory")
	}
	r := newRelay(testToken)
	var srv *httptest.Server
	var base string
	if os.Getenv("HERDLINK_INTEROP_WS") == "1" {
		srv = httptest.NewServer(r)
		base = "ws" + strings.TrimPrefix(srv.URL, "http")
	} else {
		srv = httptest.NewTLSServer(r)
		base = "wss" + strings.TrimPrefix(srv.URL, "https")
		cert := srv.Certificate()
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		saved := websocket.DefaultDialer.TLSClientConfig
		websocket.DefaultDialer.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		defer func() { websocket.DefaultDialer.TLSClientConfig = saved }()
	}
	defer func() { r.close(); srv.Close() }()
	h, e := newHost(config{RelayURL: base, RelayToken: testToken, HostName: "interop"}, stateFor(t))
	if e != nil {
		t.Fatal(e)
	}
	h.api, _ = fakeAPI(t)
	if os.Getenv("HERDLINK_INTEROP_FEDERATION") == "1" {
		createFakeFederation(t, h)
		if e = h.state.setMachineShare(true, ""); e != nil {
			t.Fatal(e)
		}
	}
	h.testTrace = func(stage string) { t.Log(stage) }
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() { defer close(finished); _ = h.run(ctx) }()
	defer func() { cancel(); <-finished }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		ok := r.hosts[idFor(h.key.Public)] != nil
		r.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	ok := r.hosts[idFor(h.key.Public)] != nil
	r.mu.Unlock()
	if !ok {
		t.Fatal("fixture host failed to connect")
	}
	if cert := srv.Certificate(); cert != nil {
		if e = os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); e != nil {
			t.Fatal(e)
		}
	}
	pair, e := h.pair()
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(filepath.Join(dir, "pair.json"))
	if e = writePrivate(filepath.Join(dir, "pair.json"), pair); e != nil {
		t.Fatal(e)
	}
	deadline = time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if _, e = os.Stat(filepath.Join(dir, "done")); e == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("interop fixture timed out")
}
