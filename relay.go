package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const maxHosts = 64
const maxPendingAuth = 32
const maxConnections = 16

type relay struct {
	mu        sync.Mutex
	token     []byte
	authSlots chan struct{}
	pending   map[*websocket.Conn]struct{}
	closed    bool
	hosts     map[string]*relayHost
	up        websocket.Upgrader
	rateMu    sync.Mutex
	credits   float64
	last      time.Time
}
type relayHost struct {
	control *websocket.Conn
	wmu     sync.Mutex
	pairs   map[string]*relayPair
}
type relayPair struct {
	data        *websocket.Conn
	ready, done chan struct{}
	once        sync.Once
	client      *websocket.Conn
}

func (p *relayPair) close() { p.once.Do(func() { close(p.done); p.client.Close() }) }

func newRelay(token string) *relay {
	return &relay{credits: 64, last: time.Now(), token: []byte(token), authSlots: make(chan struct{}, maxPendingAuth), pending: make(map[*websocket.Conn]struct{}), hosts: make(map[string]*relayHost), up: websocket.Upgrader{HandshakeTimeout: ioTimeout, CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" }}}
}
func (r *relay) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	if q.URL.Path == "/health" && q.Method == http.MethodGet && q.URL.RawQuery == "" {
		w.Write([]byte("ok\n"))
		return
	}
	if q.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(q) {
		http.Error(w, "websocket required", http.StatusUpgradeRequired)
		return
	}
	if q.URL.RawPath != "" || len(q.Header.Values("Authorization")) != 0 || q.URL.ForceQuery {
		http.Error(w, "invalid admission", 400)
		return
	}
	ro, e := parseRoute(q.URL.Path, q.URL.RawQuery)
	if e != nil {
		http.Error(w, "invalid admission", 400)
		return
	}
	// Cap unauthenticated upgrades and handshakes before any WS allocation or
	// expensive I/O. No routing identity is reserved or looked up at this stage.
	if !r.allowUpgrade(time.Now()) {
		http.Error(w, "too many connections", 429)
		return
	}
	select {
	case r.authSlots <- struct{}{}:
	default:
		http.Error(w, "too many pending connections", 429)
		return
	}
	c, e := r.up.Upgrade(w, q, nil)
	if e != nil {
		<-r.authSlots
		return
	}
	defer c.Close()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		<-r.authSlots
		return
	}
	r.pending[c] = struct{}{}
	r.mu.Unlock()
	e = relayAuthServer(c, r.token, ro)
	r.mu.Lock()
	delete(r.pending, c)
	closed := r.closed
	r.mu.Unlock()
	<-r.authSlots
	if e != nil {
		closePolicy(c, websocket.ClosePolicyViolation, "relay authentication failed")
		return
	}
	if closed {
		return
	}
	// relay.auth.ok has already been sent, but no route was exposed before
	// success. Registry and pairing are bounded independently of auth slots.
	switch ro.path {
	case "/v1/host":
		r.host(c, ro.hostID)
	case "/v1/client":
		r.client(c, ro.hostID)
	case "/v1/data":
		r.data(c, ro.hostID, ro.connectionID)
	}
}
func (r *relay) host(c *websocket.Conn, id string) {
	r.mu.Lock()
	if r.closed || r.hosts[id] != nil || len(r.hosts) >= maxHosts {
		r.mu.Unlock()
		closePolicy(c, websocket.CloseTryAgainLater, "host unavailable")
		return
	}
	h := &relayHost{control: c, pairs: make(map[string]*relayPair)}
	r.hosts[id] = h
	r.mu.Unlock()
	done := make(chan struct{})
	keepAlive(c, done)
	defer func() {
		close(done)
		c.Close()
		r.mu.Lock()
		delete(r.hosts, id)
		for _, p := range h.pairs {
			p.close()
			if p.data != nil {
				p.data.Close()
			}
		}
		r.mu.Unlock()
	}()
	// Control is server-to-host only (WebSocket ping/pong handled by the library).
	for {
		if _, _, e := c.ReadMessage(); e != nil {
			return
		}
		return
	}
}
func (r *relay) client(c *websocket.Conn, id string) {
	r.mu.Lock()
	h := r.hosts[id]
	if r.closed || h == nil || len(h.pairs) >= maxConnections {
		r.mu.Unlock()
		closePolicy(c, websocket.CloseTryAgainLater, "host unavailable")
		return
	}
	cid, e := randomHex(16)
	if e != nil {
		r.mu.Unlock()
		return
	}
	p := &relayPair{client: c, ready: make(chan struct{}), done: make(chan struct{})}
	h.pairs[cid] = p
	r.mu.Unlock()
	defer func() {
		p.close()
		r.mu.Lock()
		delete(h.pairs, cid)
		if p.data != nil {
			p.data.Close()
		}
		r.mu.Unlock()
	}()
	h.wmu.Lock()
	e = writeText(h.control, map[string]string{"type": "connect", "connection_id": cid})
	h.wmu.Unlock()
	if e != nil {
		h.control.Close()
		return
	}
	timer := time.NewTimer(handshakeTimeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return
	case <-timer.C:
		return
	case <-p.ready:
	}
	r.mu.Lock()
	d := p.data
	r.mu.Unlock()
	if d == nil {
		return
	}
	if writeText(c, map[string]string{"type": "ready"}) != nil || writeText(d, map[string]string{"type": "ready"}) != nil {
		return
	}
	done := p.done
	keepAlive(c, done)
	keepAlive(d, done)
	pipe := func(src, dst *websocket.Conn) {
		defer p.close()
		defer d.Close()
		for {
			kind, b, e := src.ReadMessage()
			if e != nil || kind != websocket.BinaryMessage || len(b) == 0 {
				return
			}
			if writeWS(dst, kind, b) != nil {
				return
			}
		}
	}
	go pipe(c, d)
	pipe(d, c)
}
func (r *relay) data(d *websocket.Conn, id, cid string) {
	r.mu.Lock()
	h := r.hosts[id]
	var p *relayPair
	if h != nil {
		p = h.pairs[cid]
	}
	if r.closed || p == nil || p.data != nil {
		r.mu.Unlock()
		closePolicy(d, websocket.CloseTryAgainLater, "connection unavailable")
		return
	}
	p.data = d
	close(p.ready)
	r.mu.Unlock()
	<-p.done
	d.Close()
}
func (r *relay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for c := range r.pending {
		c.Close()
	}
	for _, h := range r.hosts {
		h.control.Close()
		for _, p := range h.pairs {
			p.close()
			if p.data != nil {
				p.data.Close()
			}
		}
	}
}
func runRelay(ctx context.Context, listen, token string) error {
	if !validToken(token) {
		return errors.New("relay token must be 32-256 printable ASCII characters")
	}
	r := newRelay(token)
	srv := &http.Server{Addr: listen, Handler: r, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	go func() { <-ctx.Done(); r.close(); srv.Close() }()
	e := srv.ListenAndServe()
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
func parseConnect(b []byte) (string, error) {
	var m struct {
		Type         string `json:"type"`
		ConnectionID string `json:"connection_id"`
	}
	e := json.Unmarshal(b, &m)
	if e != nil || m.Type != "connect" || !hostPattern.MatchString(m.ConnectionID) {
		return "", errors.New("invalid connect request")
	}
	return m.ConnectionID, nil
}

// Global, in-memory token bucket; per-IP abuse controls belong at the TLS edge,
// since a reverse proxy hides the peer address. No addresses are retained.
func (r *relay) allowUpgrade(now time.Time) bool {
	r.rateMu.Lock()
	defer r.rateMu.Unlock()
	r.credits += now.Sub(r.last).Seconds() * 10
	if r.credits > 64 {
		r.credits = 64
	}
	r.last = now
	if r.credits < 1 {
		return false
	}
	r.credits--
	return true
}

func closePolicy(c *websocket.Conn, code int, message string) {
	_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, message), time.Now().Add(time.Second))
}
