package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const maxHosts = 64
const maxConnections = 16

type relay struct {
	mu        sync.Mutex
	tokenHash [32]byte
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
	return &relay{credits: 64, last: time.Now(), tokenHash: sha256.Sum256([]byte(token)), hosts: make(map[string]*relayHost), up: websocket.Upgrader{HandshakeTimeout: ioTimeout, CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" }}}
}
func (r *relay) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	if q.URL.Path == "/health" {
		w.Write([]byte("ok\n"))
		return
	}
	if q.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(q) {
		http.Error(w, "websocket required", http.StatusUpgradeRequired)
		return
	}
	bearer := q.Header.Get("Authorization")
	if !strings.HasPrefix(bearer, "Bearer ") {
		http.Error(w, "unauthorized", 401)
		return
	}
	digest := sha256.Sum256([]byte(strings.TrimPrefix(bearer, "Bearer ")))
	if subtle.ConstantTimeCompare(digest[:], r.tokenHash[:]) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	if !r.allowUpgrade(time.Now()) {
		http.Error(w, "too many connections", 429)
		return
	}
	id := q.URL.Query().Get("host_id")
	if !hostPattern.MatchString(id) {
		http.Error(w, "invalid host", 400)
		return
	}
	switch q.URL.Path {
	case "/v1/host":
		r.host(w, q, id)
	case "/v1/client":
		r.client(w, q, id)
	case "/v1/data":
		r.data(w, q, id)
	default:
		http.NotFound(w, q)
	}
}
func (r *relay) upgrade(w http.ResponseWriter, q *http.Request) *websocket.Conn {
	c, e := r.up.Upgrade(w, q, nil)
	if e != nil {
		return nil
	}
	c.SetReadLimit(maxFrame)
	return c
}
func (r *relay) host(w http.ResponseWriter, q *http.Request, id string) {
	r.mu.Lock()
	if r.hosts[id] != nil || len(r.hosts) >= maxHosts {
		r.mu.Unlock()
		http.Error(w, "host unavailable", 409)
		return
	}
	c := r.upgrade(w, q)
	if c == nil {
		r.mu.Unlock()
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
func (r *relay) client(w http.ResponseWriter, q *http.Request, id string) {
	r.mu.Lock()
	h := r.hosts[id]
	if h == nil || len(h.pairs) >= maxConnections {
		r.mu.Unlock()
		http.Error(w, "host unavailable", 503)
		return
	}
	cid, e := randomHex(16)
	if e != nil {
		r.mu.Unlock()
		http.Error(w, "unavailable", 503)
		return
	}
	c := r.upgrade(w, q)
	if c == nil {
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
func (r *relay) data(w http.ResponseWriter, q *http.Request, id string) {
	cid := q.URL.Query().Get("connection_id")
	r.mu.Lock()
	h := r.hosts[id]
	var p *relayPair
	if h != nil {
		p = h.pairs[cid]
	}
	if p == nil || p.data != nil {
		r.mu.Unlock()
		http.Error(w, "unknown connection", 404)
		return
	}
	d := r.upgrade(w, q)
	if d == nil {
		r.mu.Unlock()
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
