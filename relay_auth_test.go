package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestRelayHMACVector(t *testing.T) {
	key := []byte(strings.Repeat("0123456789abcdef", 4))
	r := route{path: "/v1/client", hostID: strings.Repeat("11", 16)}
	cn, sn := strings.Repeat("22", 32), strings.Repeat("33", 32)
	server := hex.EncodeToString(relayMAC(key, "server", r, cn, sn))
	client := hex.EncodeToString(relayMAC(key, "client", r, cn, sn))
	if server != "db2e3927bd50873ce856d716ae1ef5188270cb68f861480d76285f0fe8fed7d0" || client != "bb14dd1209dc486995d0f24fca020adab982d8a128dce3fe7ed75c122e9352ab" {
		t.Fatalf("reference proof mismatch: %s %s", server, client)
	}
	if proofValid(strings.ToUpper(server), relayMAC(key, "server", r, cn, sn)) {
		t.Fatal("noncanonical uppercase proof accepted")
	}
	for _, changed := range []route{{path: "/v1/host", hostID: r.hostID}, {path: r.path, hostID: strings.Repeat("12", 16)}, {path: "/v1/data", hostID: r.hostID, connectionID: strings.Repeat("44", 16)}} {
		if proofValid(server, relayMAC(key, "server", changed, cn, sn)) {
			t.Fatal("route not bound to transcript")
		}
	}
	if proofValid(server, relayMAC(key, "client", r, cn, sn)) || proofValid(server, relayMAC(key, "server", r, sn, cn)) {
		t.Fatal("role or nonce not bound")
	}
}
func rawDial(t *testing.T, base, path, query string, headers http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	d := *websocket.DefaultDialer
	d.HandshakeTimeout = 3 * time.Second
	c, res, e := d.Dial(base+path+"?"+query, headers)
	if c != nil {
		t.Cleanup(func() { c.Close() })
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
	}
	return c, res, e
}
func challenge(t *testing.T, c *websocket.Conn, cn string) map[string]string {
	t.Helper()
	if e := writeText(c, map[string]string{"type": "relay.hello", "client_nonce": cn}); e != nil {
		t.Fatal(e)
	}
	kind, b, e := c.ReadMessage()
	if e != nil || kind != websocket.TextMessage {
		t.Fatalf("challenge missing: %v", e)
	}
	var m map[string]string
	if json.Unmarshal(b, &m) != nil || m["type"] != "relay.challenge" || !authHex.MatchString(m["server_nonce"]) || !authHex.MatchString(m["proof"]) {
		t.Fatal("malformed challenge")
	}
	return m
}
func expectReject(t *testing.T, c *websocket.Conn) {
	t.Helper()
	_, _, e := c.ReadMessage()
	if e == nil {
		t.Fatal("unexpected websocket message; admission should have closed")
	}
	// Oversize frames can get 1009; generic policy reject uses 1008.
	if ce, ok := e.(*websocket.CloseError); ok && ce.Code != websocket.ClosePolicyViolation && ce.Code != websocket.CloseMessageTooBig && ce.Code != websocket.CloseAbnormalClosure {
		t.Fatalf("unexpected close: %v", e)
	}
}
func waitNoAuth(t *testing.T, r *relay) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		r.mu.Lock()
		n := len(r.pending)
		r.mu.Unlock()
		if n == 0 && len(r.authSlots) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("pending auth slot leaked")
}
func TestAdmissionReplayWrongRoleAndRoute(t *testing.T) {
	r := newRelay(testToken)
	srv := httptest.NewServer(r)
	defer func() { r.close(); srv.Close() }()
	base := "ws" + strings.TrimPrefix(srv.URL, "http")
	ro := route{path: "/v1/host", hostID: strings.Repeat("a1", 16)}
	query := "host_id=" + ro.hostID
	cn := strings.Repeat("21", 32)
	// Stall after challenge and verify that no route was published before proof.
	c, _, e := rawDial(t, base, ro.path, query, nil)
	if e != nil {
		t.Fatal(e)
	}
	m := challenge(t, c, cn)
	r.mu.Lock()
	n := len(r.hosts)
	r.mu.Unlock()
	if n != 0 {
		t.Fatal("pre-auth host route exposed")
	}
	if !proofValid(m["proof"], relayMAC([]byte(testToken), "server", ro, cn, m["server_nonce"])) {
		t.Fatal("server proof not verifiable")
	}
	// A server proof cannot be reflected back as a client proof.
	_ = writeText(c, map[string]string{"type": "relay.proof", "proof": m["proof"]})
	expectReject(t, c)
	c.Close()
	waitNoAuth(t, r)
	// First complete a real challenge so its valid client proof can be replayed.
	c, _, e = rawDial(t, base, ro.path, query, nil)
	if e != nil {
		t.Fatal(e)
	}
	m = challenge(t, c, cn)
	sn := m["server_nonce"]
	oldProof := hex.EncodeToString(relayMAC([]byte(testToken), "client", ro, cn, sn))
	_ = writeText(c, map[string]string{"type": "relay.proof", "proof": oldProof})
	ack, e := authRead(c, "type")
	if e != nil || ack["type"] != "relay.auth.ok" {
		t.Fatal("valid proof rejected")
	}
	c.Close()
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		r.mu.Lock()
		n = len(r.hosts)
		r.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, _, e = rawDial(t, base, ro.path, query, nil)
	if e != nil {
		t.Fatal(e)
	}
	m = challenge(t, c, cn)
	if m["server_nonce"] == sn {
		t.Fatal("nonce reused")
	}
	_ = writeText(c, map[string]string{"type": "relay.proof", "proof": oldProof})
	expectReject(t, c)
	c.Close()
	waitNoAuth(t, r)
	for _, change := range []route{{path: "/v1/client", hostID: ro.hostID}, {path: "/v1/host", hostID: strings.Repeat("a2", 16)}, {path: "/v1/data", hostID: ro.hostID, connectionID: strings.Repeat("44", 16)}} {
		c, _, e = rawDial(t, base, ro.path, query, nil)
		if e != nil {
			t.Fatal(e)
		}
		m = challenge(t, c, cn)
		bad := hex.EncodeToString(relayMAC([]byte(testToken), "client", change, cn, m["server_nonce"]))
		_ = writeText(c, map[string]string{"type": "relay.proof", "proof": bad})
		expectReject(t, c)
		c.Close()
		waitNoAuth(t, r)
	}
	r.mu.Lock()
	n = len(r.hosts)
	r.mu.Unlock()
	if n != 0 {
		t.Fatal("replay or route mismatch admitted")
	}
}
func TestAdmissionRejectsAmbiguousQueryAndMalformedFrames(t *testing.T) {
	r := newRelay(testToken)
	srv := httptest.NewServer(r)
	defer func() { r.close(); srv.Close() }()
	base := "ws" + strings.TrimPrefix(srv.URL, "http")
	id := strings.Repeat("a1", 16)
	for _, q := range []struct{ path, query string }{{"/v1/host", "host_id=" + id + "&host_id=" + id}, {"/v1/client", "host_id=" + id + "&connection_id="}, {"/v1/data", "host_id=" + id}, {"/v1/data", "host_id=" + id + "&connection_id=abc"}, {"/v1/data", "host_id=" + id + "&connection_id=" + id + "&connection_id=" + id}, {"/v1/client", "host_id=" + id + "&extra=1"}, {"/v1/%63lient", "host_id=" + id}} {
		c, res, e := rawDial(t, base, q.path, q.query, nil)
		if c != nil || e == nil || res == nil || res.StatusCode != 400 {
			t.Fatalf("accepted ambiguous route %s %s: %v", q.path, q.query, e)
		}
		res.Body.Close()
	}
	// An obsolete bearer client must not receive a challenge (no fallback).
	c, res, e := rawDial(t, base, "/v1/host", "host_id="+id, http.Header{"Authorization": []string{"Bearer " + testToken}})
	if c != nil || e == nil || res == nil || res.StatusCode != 400 {
		t.Fatal("legacy bearer header accepted")
	}
	res.Body.Close()
	nonce := strings.Repeat("ab", 32)
	for _, frame := range []struct {
		kind int
		text string
	}{
		{websocket.TextMessage, `{"type":"relay.hello","client_nonce":"` + nonce + `","client_nonce":"` + nonce + `"}`},
		{websocket.TextMessage, `{"type":"relay.hello","client_nonce":"` + nonce + `","extra":"x"}`},
		{websocket.TextMessage, `{"type":"relay.hello","client_nonce":"` + nonce + `"} {}`},
		{websocket.TextMessage, `{"type":"relay.hello","client_nonce":123}`},
		{websocket.TextMessage, `{"type":"relay.hello","client_nonce":"` + strings.ToUpper(nonce) + `"}`},
		{websocket.TextMessage, `{"type":"relay.hello","client_nonce":"` + strings.Repeat("f", 2048) + `"}`},
		{websocket.BinaryMessage, `{"type":"relay.hello","client_nonce":"` + nonce + `"}`},
	} {
		c, _, e = rawDial(t, base, "/v1/host", "host_id="+id, nil)
		if e != nil {
			t.Fatal(e)
		}
		_ = c.WriteMessage(frame.kind, []byte(frame.text))
		expectReject(t, c)
		c.Close()
		waitNoAuth(t, r)
	}
}
func TestAdmissionBoundAndActiveTraffic(t *testing.T) {
	h, r, base := startFixture(t)
	phone := keyFor(t)
	pair, e := h.pair()
	if e != nil {
		t.Fatal(e)
	}
	s, e := connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, pair.PairToken)
	// Fill every pre-auth slot with slow unauthenticated sockets; authenticated
	// traffic already flowing must stay live and no fake host ID is registered.
	id := strings.Repeat("a1", 16)
	var stalled []*websocket.Conn
	for i := 0; i < maxPendingAuth; i++ {
		c, _, e := rawDial(t, base, "/v1/host", "host_id="+id, nil)
		if e != nil {
			t.Fatal(e)
		}
		stalled = append(stalled, c)
	}
	if c, res, e := rawDial(t, base, "/v1/client", "host_id="+id, nil); c != nil || e == nil || res == nil || res.StatusCode != 429 {
		t.Fatalf("pending handshake was not bounded: %v", e)
	} else {
		res.Body.Close()
	}
	r.mu.Lock()
	_, present := r.hosts[id]
	r.mu.Unlock()
	if present {
		t.Fatal("slow handshake reserved unauthenticated host")
	}
	if v := request(t, s, "still-live", "snapshot", map[string]any{}); v["error"] != nil {
		t.Fatal("active traffic blocked", v)
	}
	// Shutdown must promptly release pending slots, not wait for max auth TTL.
	r.close()
	waitNoAuth(t, r)
	for _, c := range stalled {
		c.Close()
	}
}
func TestDialMutualAdmissionWSSAndNoRedirect(t *testing.T) {
	r := newRelay(testToken)
	srv := httptest.NewTLSServer(r)
	defer func() { r.close(); srv.Close() }()
	base := "wss" + strings.TrimPrefix(srv.URL, "https")
	id := strings.Repeat("ba", 16)
	values := url.Values{"host_id": []string{id}}
	// A local test certificate is explicitly trusted only in this test. Default
	// TLS validation rejects it when not installed. No WSS→WS fallback.
	if c, e := dialWS(base, "/v1/host", testToken, values); e == nil {
		c.Close()
		t.Fatal("untrusted TLS cert accepted")
	}
	saved := websocket.DefaultDialer.TLSClientConfig
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	websocket.DefaultDialer.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	defer func() { websocket.DefaultDialer.TLSClientConfig = saved }()
	c, e := dialWS(base, "/v1/host", testToken, values)
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	if c, e = dialWS(base, "/v1/client", strings.Repeat("z", 64), values); e == nil {
		c.Close()
		t.Fatal("incorrect token accepted with TLS")
	}
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { followed.Add(1) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { http.Redirect(w, q, target.URL, http.StatusFound) }))
	defer redirect.Close()
	if c, e = dialWS("ws"+strings.TrimPrefix(redirect.URL, "http"), "/v1/client", testToken, values); e == nil {
		c.Close()
		t.Fatal("redirect accepted")
	}
	if followed.Load() != 0 {
		t.Fatal("redirect followed")
	}
}
func TestClientRefusesForgedRelayProofWithoutDisclosure(t *testing.T) {
	id := strings.Repeat("24", 16)
	values := url.Values{"host_id": []string{id}}
	seen := make(chan bool, 1)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "" || strings.Contains(q.URL.String(), testToken) {
			seen <- false
			http.Error(w, "credential leak", 400)
			return
		}
		c, e := (&websocket.Upgrader{}).Upgrade(w, q, nil)
		if e != nil {
			seen <- false
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		hello, e := authRead(c, "type", "client_nonce")
		if e != nil || hello["type"] != "relay.hello" || !authHex.MatchString(hello["client_nonce"]) {
			seen <- false
			return
		}
		_ = writeText(c, map[string]string{"type": "relay.challenge", "server_nonce": strings.Repeat("01", 32), "proof": strings.Repeat("00", 32)})
		// Client must abort rather than providing any proof/material to a forged relay.
		_, _, e = c.ReadMessage()
		seen <- e != nil
	}))
	defer fake.Close()
	if c, e := dialWS("ws"+strings.TrimPrefix(fake.URL, "http"), "/v1/client", testToken, values); e == nil {
		c.Close()
		t.Fatal("fake relay accepted")
	}
	select {
	case ok := <-seen:
		if !ok {
			t.Fatal("client leaked bearer or responded to forged proof")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("test relay timed out")
	}
}
