package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/gorilla/websocket"
)

const testToken = "test-token-for-integration-only-0123456789"

func stateFor(t *testing.T) diskState {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return diskState{d}
}
func keyFor(t *testing.T) noise.DHKey {
	t.Helper()
	k, e := noise.DH25519.GenerateKeypair(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func TestPairAtomicAndRevocation(t *testing.T) {
	st := stateFor(t)
	token, e := st.issuePair()
	if e != nil {
		t.Fatal(e)
	}
	a, b := keyFor(t), keyFor(t)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for _, k := range []noise.DHKey{a, b} {
		wg.Add(1)
		go func(k noise.DHKey) {
			defer wg.Done()
			if st.authorize(k.Public, token, "phone") == nil {
				wins.Add(1)
			}
		}(k)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected one pair, got %d", wins.Load())
	}
	for _, k := range []noise.DHKey{a, b} {
		if st.known(k.Public) {
			if e = st.authorize(k.Public, "", "phone"); e != nil {
				t.Fatal(e)
			}
			if e = st.revoke(b64(k.Public)); e != nil {
				t.Fatal(e)
			}
			if st.known(k.Public) || st.authorize(k.Public, token, "phone") == nil {
				t.Fatal("revoked device retained access")
			}
		}
	}
	// Expired token cannot pair.
	tok, _ := st.issuePair()
	_ = st.locked(func() error {
		x, _ := st.trust()
		x.PairExpiry = time.Now().Add(-time.Second)
		return writePrivate(filepath.Join(st.path, "trust.json"), x)
	})
	if st.authorize(a.Public, tok, "phone") == nil {
		t.Fatal("expired pairing token accepted")
	}
}

func fakeAPI(t *testing.T) (herdrAPI, *atomic.Int32) {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	var mutations atomic.Int32
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				var req struct {
					ID, Method string
					Params     map[string]any
				}
				if json.NewDecoder(c).Decode(&req) != nil {
					return
				}
				var result any
				switch req.Method {
				case "session.snapshot":
					result = map[string]any{"type": "session_snapshot", "snapshot": map[string]any{"panes": []map[string]string{{"pane_id": "w1:p1", "terminal_id": "term_abc"}}, "agents": []map[string]string{{"pane_id": "w1:p1", "terminal_id": "term_abc"}}}}
				case "events.subscribe":
					result = map[string]string{"type": "subscription_started"}
				case "pane.read":
					result = map[string]any{"type": "pane_read", "read": map[string]string{"text": "fixture history"}}
				case "agent.prompt":
					mutations.Add(1)
					result = map[string]string{"type": "agent_prompted"}
				default:
					mutations.Add(1)
					result = map[string]string{"type": "unexpected"}
				}
				_ = json.NewEncoder(c).Encode(map[string]any{"id": req.ID, "result": result})
				if req.Method == "events.subscribe" {
					_, _ = bufio.NewReader(c).ReadByte()
				}
			}()
		}
	}()
	path := filepath.Join(t.TempDir(), "fake-herdr")
	script := `#!/bin/sh
printf '%s\n' '{"type":"terminal.frame","seq":1,"width":80,"height":24,"full":true,"bytes":"G1szMm1IZWxsbw=="}'
if [ "$3" = observe ]; then exec sleep 60; fi
while IFS= read -r line; do
 case "$line" in
  *terminal.release*) exit 0 ;;
  *terminal.input*) printf '%s\n' '{"type":"terminal.frame","seq":2,"bytes":"aW5wdXQgb2s="}' ;;
 esac
done
`
	if e = os.WriteFile(path, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	return herdrAPI{bin: path, socket: "/mock.sock", dial: func(ctx context.Context) (net.Conn, error) {
		d := net.Dialer{}
		return d.DialContext(ctx, "tcp", l.Addr().String())
	}}, &mutations
}
func startFixture(t *testing.T) (*host, *relay, string) {
	t.Helper()
	r := newRelay(testToken)
	srv := httptest.NewServer(r)
	t.Cleanup(func() { r.close(); srv.Close() })
	base := "ws" + strings.TrimPrefix(srv.URL, "http")
	h, e := newHost(config{RelayURL: base, RelayToken: testToken, HostName: "fixture"}, stateFor(t))
	if e != nil {
		t.Fatal(e)
	}
	h.api, _ = fakeAPI(t)
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() { defer close(finished); _ = h.run(ctx) }()
	t.Cleanup(func() { cancel(); <-finished })
	wait := time.Now().Add(3 * time.Second)
	for time.Now().Before(wait) {
		r.mu.Lock()
		ok := r.hosts[idFor(h.key.Public)] != nil
		r.mu.Unlock()
		if ok {
			return h, r, base
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("host failed to connect")
	return nil, nil, ""
}
func connectPeer(t *testing.T, h *host, base string, key noise.DHKey, pin []byte) (*secureConn, error) {
	t.Helper()
	c, e := dialWS(base, "/v1/client", testToken, url.Values{"host_id": []string{idFor(h.key.Public)}})
	if e != nil {
		return nil, e
	}
	t.Cleanup(func() { c.Close() })
	if e = awaitReady(c); e != nil {
		return nil, e
	}
	secure, err := noiseHandshake(c, key, true, pin)
	if err != nil {
		c.Close()
	}
	return secure, err
}
func readMap(t *testing.T, s *secureConn) map[string]any {
	t.Helper()
	s.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var v map[string]any
	if e := s.Read(&v); e != nil {
		t.Fatal(e)
	}
	return v
}
func authenticate(t *testing.T, s *secureConn, token string) {
	t.Helper()
	if e := s.Write(authRequest{Type: "auth", PairToken: token, DeviceName: "integration"}); e != nil {
		t.Fatal(e)
	}
	if v := readMap(t, s); v["type"] != "auth.ok" {
		t.Fatalf("auth failed: %v", v)
	}
}
func request(t *testing.T, s *secureConn, id, method string, params any) map[string]any {
	t.Helper()
	if e := s.Write(map[string]any{"type": "request", "id": id, "method": method, "params": params}); e != nil {
		t.Fatal(e)
	}
	for {
		v := readMap(t, s)
		if v["type"] == "response" && v["id"] == id {
			return v
		}
	}
}
func awaitType(t *testing.T, s *secureConn, kind string) map[string]any {
	t.Helper()
	for {
		v := readMap(t, s)
		if v["type"] == kind {
			return v
		}
	}
}
func TestSecureRelayAndHerdrRPC(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake terminal; actual native Windows terminal tested by TestRealDesktopHerdr")
	}
	h, r, base := startFixture(t)
	phone := keyFor(t)
	// Admission token cannot be omitted or guessed.
	if c, e := dialWS(base, "/v1/client", strings.Repeat("x", 64), url.Values{"host_id": []string{idFor(h.key.Public)}}); e == nil {
		c.Close()
		t.Fatal("admitted bad token")
	}
	// Pin mismatch fails before phone sends the final handshake.
	if s, e := connectPeer(t, h, base, phone, keyFor(t).Public); e == nil {
		s.Close()
		t.Fatal("incorrect host key accepted")
	}
	// Pre-auth requests must never reach local API.
	s, e := connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	_ = s.Write(map[string]string{"type": "request", "id": "1", "method": "snapshot"})
	s.c.SetReadDeadline(time.Now().Add(time.Second))
	var ignored map[string]any
	if e = s.Read(&ignored); e == nil {
		t.Fatal("unauthenticated rpc processed")
	}
	s.Close()
	// Valid encryption but unknown device/no pairing secret rejected.
	s, e = connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	_ = s.Write(authRequest{Type: "auth"})
	if v := readMap(t, s); v["type"] != "error" {
		t.Fatalf("unauthorized: %v", v)
	}
	s.Close()
	pair, e := h.pair()
	if e != nil {
		t.Fatal(e)
	}
	s, e = connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, pair.PairToken)
	v := request(t, s, "s", "snapshot", map[string]string{})
	if v["error"] != nil || v["result"].(map[string]any)["type"] != "session_snapshot" {
		t.Fatalf("snapshot: %v", v)
	}
	if v = request(t, s, "bad", "server.stop", map[string]string{}); v["error"] == nil {
		t.Fatal("arbitrary Herdr method forwarded")
	}
	if v = request(t, s, "stale", "terminal.open", map[string]any{"pane_id": "w1:p1", "terminal_id": "term_stale"}); v["error"] == nil {
		t.Fatal("stale ID accepted")
	}
	v = request(t, s, "o", "terminal.open", map[string]any{"pane_id": "w1:p1", "terminal_id": "term_abc", "mode": "observe", "cols": 80, "rows": 24})
	id, ok := v["result"].(map[string]any)["stream_id"].(string)
	if !ok {
		t.Fatal(v)
	}
	frame := awaitType(t, s, "terminal.output")
	if frame["data"] != "G1szMm1IZWxsbw==" || frame["stream_id"] != id {
		t.Fatal(frame)
	}
	if v = request(t, s, "i", "terminal.input", map[string]string{"stream_id": id, "data": "YQ=="}); v["error"] == nil {
		t.Fatal("observer accepted input")
	}
	_ = request(t, s, "c", "terminal.close", map[string]string{"stream_id": id})
	if v = request(t, s, "missing-id", "terminal.open", map[string]any{"pane_id": "w1:p1", "mode": "control"}); v["error"] == nil {
		t.Fatal("control accepted missing terminal_id")
	}
	v = request(t, s, "o2", "terminal.open", map[string]any{"pane_id": "w1:p1", "terminal_id": "term_abc", "mode": "control", "cols": 80, "rows": 24})
	id = v["result"].(map[string]any)["stream_id"].(string)
	_ = awaitType(t, s, "terminal.output")
	if v = request(t, s, "i2", "terminal.input", map[string]string{"stream_id": id, "data": "YQ=="}); v["error"] != nil {
		t.Fatal(v)
	}
	// Terminal output can arrive before input response; peer may process both independently.
	if v = request(t, s, "read", "pane.read", map[string]any{"pane_id": "w1:p1", "lines": 20}); v["error"] != nil {
		t.Fatal(v)
	}
	if v = request(t, s, "p", "agent.prompt", map[string]any{"target": "w1:p1", "terminal_id": "term_abc", "text": "fixture task"}); v["error"] == nil {
		t.Fatal("unsafe prompt method permitted", v)
	}
	s.Close()
	// Reconnect with known device without retained pairing token.
	s, e = connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, "")
	if e = h.state.revoke(b64(phone.Public)); e != nil {
		t.Fatal(e)
	}
	s.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		var got map[string]any
		if e = s.Read(&got); e != nil {
			break
		}
	}
	// Relay has only in-memory route metadata and releases disconnected entries.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		host := r.hosts[idFor(h.key.Public)]
		n := 0
		if host != nil {
			n = len(host.pairs)
		}
		r.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("relay pair cleanup failed")
}
func TestCipherTampering(t *testing.T) {
	h, _, base := startFixture(t)
	phone := keyFor(t)
	pair, _ := h.pair()
	s, e := connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, pair.PairToken)
	b, e := s.send.Encrypt(nil, nil, []byte(`{"type":"request","id":"x","method":"snapshot","params":{}}`))
	if e != nil {
		t.Fatal(e)
	}
	b[0] ^= 1
	if e = writeWS(s.c, websocket.BinaryMessage, b); e != nil {
		t.Fatal(e)
	}
	s.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		var v map[string]any
		if e = s.Read(&v); e != nil {
			return
		}
		if v["id"] == "x" {
			t.Fatal("tampered frame accepted")
		}
	}
}
func TestRelayURLAndDimensions(t *testing.T) {
	for _, s := range []string{"http://example.org", "ftp://example.org", "wss://example.org/a", "wss://user@example.org", "wss://example.org?q=a", "ws://127.0.0.1:0", "ws://localhost:65536", "ws://localhost?", "ws://localhost/#", "ws://localhost/%2f"} {
		if _, e := validateRelayURL(s); e == nil {
			t.Fatal(fmt.Sprintf("unsafe URL %s", s))
		}
	}
	for _, s := range []string{"wss://example.org:443", "ws://203.0.113.8:8789", "ws://[2001:db8::1]:8789", "ws://localhost/"} {
		if _, e := validateRelayURL(s); e != nil {
			t.Fatalf("valid URL %s: %v", s, e)
		}
	}
	if validSize(10000, 24) {
		t.Fatal("unbounded viewport")
	}
}
func TestReconnectAndFrameLimits(t *testing.T) {
	h, r, base := startFixture(t)
	phone := keyFor(t)
	pair, _ := h.pair()
	s, e := connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, pair.PairToken)
	if e = s.Write(map[string]string{"type": "request", "id": "over", "method": strings.Repeat("a", maxPlain)}); e != errTooLarge {
		t.Fatalf("oversize send: %v", e)
	}
	if v := request(t, s, "after", "snapshot", map[string]any{}); v["error"] != nil {
		t.Fatalf("nonce advanced on oversize: %v", v)
	}
	// Simulate loss of relay control socket: all data sockets must close; host redials.
	r.mu.Lock()
	old := r.hosts[idFor(h.key.Public)]
	old.control.Close()
	r.mu.Unlock()
	s.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		var v map[string]any
		if e = s.Read(&v); e != nil {
			break
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	ok := false
	for time.Now().Before(deadline) {
		r.mu.Lock()
		cur := r.hosts[idFor(h.key.Public)]
		r.mu.Unlock()
		if cur != nil && cur != old {
			ok = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ok {
		t.Fatal("host didn't reattach")
	}
	s, e = connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, "")
	if e = writeWS(s.c, websocket.TextMessage, []byte("malformed")); e != nil {
		t.Fatal(e)
	}
	s.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		var v map[string]any
		if e = s.Read(&v); e != nil {
			return
		}
	}
}

func TestAdmissionRateBound(t *testing.T) {
	r := newRelay(testToken)
	now := r.last
	for i := 0; i < 64; i++ {
		if !r.allowUpgrade(now) {
			t.Fatal("burst denied prematurely")
		}
	}
	if r.allowUpgrade(now) {
		t.Fatal("unbounded rate")
	}
	if !r.allowUpgrade(now.Add(time.Second)) {
		t.Fatal("bucket did not refill")
	}
}
func TestPluginManagedFailClosed(t *testing.T) {
	api, _ := fakeAPI(t)
	if api.pluginEnabled(context.Background()) {
		t.Fatal("missing plugin was accepted")
	}
	h, e := newHost(config{RelayURL: "wss://invalid.invalid", PluginManaged: true}, stateFor(t))
	if e != nil {
		t.Fatal(e)
	}
	h.api = api
	if e = h.serveControl(context.Background()); e == nil || e.Error() != "plugin disabled or Herdr unavailable" {
		t.Fatalf("plugin guard failed: %v", e)
	}
}
