package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/flynn/noise"
	"github.com/gorilla/websocket"
	"io"
	"net/url"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

type host struct {
	cfg       config
	state     diskState
	key       noise.DHKey
	api       herdrAPI
	testTrace func(string)
}

func newHost(c config, d diskState) (*host, error) {
	k, e := d.key()
	if e != nil {
		return nil, e
	}
	return &host{cfg: c, state: d, key: k, api: herdrAPI{socket: c.Socket, bin: c.HerdrBin}}, nil
}
func (h *host) dial(path, cid string) (*websocket.Conn, error) {
	p := url.Values{"host_id": []string{idFor(h.key.Public)}}
	if cid != "" {
		p.Set("connection_id", cid)
	}
	return dialWS(h.cfg.RelayURL, path, h.cfg.RelayToken, p)
}
func (h *host) run(ctx context.Context) error {
	h.markRelay(false)
	delay := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := h.serveControl(ctx)
		if ctx.Err() != nil {
			return nil
		}
		// Never emit URL, token, peer frames or terminal content to logs.
		_ = err
		if time.Since(start) > time.Minute {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
	return nil
}
func (h *host) serveControl(ctx context.Context) error {
	if h.cfg.PluginManaged && !h.api.pluginEnabled(ctx) {
		return errors.New("plugin disabled or Herdr unavailable")
	}
	c, e := h.dial("/v1/host", "")
	if e != nil {
		return e
	}
	defer c.Close()
	h.markRelay(true)
	defer h.markRelay(false)
	local, cancel := context.WithCancel(ctx)
	defer cancel()
	keepAlive(c, local.Done())
	go func() { <-local.Done(); c.Close() }()
	if h.cfg.PluginManaged {
		go func() {
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-local.Done():
					return
				case <-t.C:
					if !h.api.pluginEnabled(local) {
						cancel()
						return
					}
				}
			}
		}()
	}
	sem := make(chan struct{}, maxConnections)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for {
		kind, b, e := c.ReadMessage()
		if e != nil {
			return e
		}
		if kind != websocket.TextMessage {
			return errors.New("bad relay control")
		}
		cid, e := parseConnect(b)
		if e != nil {
			return e
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func(cid string) { defer wg.Done(); defer func() { <-sem }(); h.servePeer(local, cid) }(cid)
		default:
		}
	}
}
func (h *host) trace(stage string) {
	if h.testTrace != nil {
		h.testTrace(stage)
	}
}
func (h *host) servePeer(ctx context.Context, cid string) {
	h.trace("peer requested")
	c, e := h.dial("/v1/data", cid)
	if e != nil {
		h.trace("data dial failed")
		return
	}
	defer c.Close()
	local, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-local.Done(); c.Close() }()
	if awaitReady(c) != nil {
		h.trace("relay match failed")
		return
	}
	h.trace("relay ready")
	s, e := noiseHandshake(c, h.key, false, nil)
	if e != nil {
		h.trace("Noise handshake failed")
		return
	}
	h.trace("Noise handshake complete")
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	var a authRequest
	if s.Read(&a) != nil || a.Type != "auth" {
		h.trace("auth frame unreadable")
		return
	}
	if (h.cfg.PluginManaged && !h.api.pluginEnabled(local)) || h.state.authorize(s.peer, a.PairToken, a.DeviceName) != nil {
		_ = s.Write(map[string]string{"type": "error", "code": "unauthorized", "message": "Pair this device on the host"})
		return
	}
	h.trace("device authorized")
	if s.Write(map[string]string{"type": "auth.ok"}) != nil {
		return
	}
	keepAlive(c, local.Done())
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-local.Done():
				return
			case <-t.C:
				if !h.state.known(s.peer) {
					cancel()
					c.Close()
					return
				}
			}
		}
	}()
	p := peer{h: h, s: s, ctx: local, streams: make(map[string]*terminalStream)}
	defer p.closeStreams()
	// Invalidation is bounded and debounced; snapshot is authoritative, not event replay.
	invalid := make(chan struct{}, 1)
	notify := func() {
		select {
		case invalid <- struct{}{}:
		default:
		}
	}
	go func() {
		for local.Err() == nil {
			// Periodically resubscribe so new panes have per-pane status subscriptions.
			sub, stop := context.WithTimeout(local, 30*time.Second)
			_ = h.api.events(sub, notify)
			stop()
			notify()
			select {
			case <-local.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	go func() {
		for {
			select {
			case <-local.Done():
				return
			case <-invalid:
				select {
				case <-local.Done():
					return
				case <-time.After(250 * time.Millisecond):
				}
				select {
				case <-invalid:
				default:
				}
				if s.Write(map[string]string{"type": "event", "event": "snapshot.invalidated"}) != nil {
					cancel()
					c.Close()
					return
				}
			}
		}
	}()
	for {
		var req rpcRequest
		e = s.Read(&req)
		if e != nil {
			return
		}
		if req.Type != "request" || req.ID == "" || len(req.ID) > 128 || len(req.Method) > 64 {
			return
		}
		if !h.state.known(s.peer) {
			return
		}
		h.trace("rpc " + req.Method)
		result, after, e := p.handle(req)
		var reply rpcResponse
		if e != nil {
			reply = failure(req.ID, "request_failed", e.Error())
		} else {
			reply = response(req.ID, result)
		}
		e = s.Write(reply)
		if errors.Is(e, errTooLarge) {
			e = s.Write(failure(req.ID, "too_large", "response exceeds protocol frame limit"))
		}
		if e != nil {
			if after != nil {
				after()
			}
			return
		}
		if after != nil {
			after()
		}
	}
}

type peer struct {
	h       *host
	s       *secureConn
	ctx     context.Context
	mu      sync.Mutex
	streams map[string]*terminalStream
}
type terminalStream struct {
	cmd    *exec.Cmd
	output io.ReadCloser
	input  io.WriteCloser
	cancel context.CancelFunc
	mode   string
	id     string
	once   sync.Once
	mu     sync.Mutex
}

func (t *terminalStream) stop() {
	t.once.Do(func() {
		t.cancel()
		if t.input != nil {
			t.input.Close()
		}
		t.output.Close()
	})
}
func (p *peer) closeStreams() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, t := range p.streams {
		t.stop()
	}
	p.streams = make(map[string]*terminalStream)
}
func (p *peer) getStream(id string) (*terminalStream, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.streams[id]
	if t == nil {
		return nil, errors.New("unknown terminal stream")
	}
	return t, nil
}
func (p *peer) deleteStream(id string) { p.mu.Lock(); defer p.mu.Unlock(); delete(p.streams, id) }
func validSize(cols, rows int) bool    { return cols >= 10 && cols <= 300 && rows >= 2 && rows <= 150 }
func (t *terminalStream) write(v any) error {
	if t.mode != "control" || t.input == nil {
		return errors.New("terminal is read-only")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if d, ok := t.input.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(3 * time.Second))
	}
	return json.NewEncoder(t.input).Encode(v)
}

type paneParams struct {
	PaneID     string `json:"pane_id"`
	TerminalID string `json:"terminal_id"`
	Source     string `json:"source"`
	Lines      int    `json:"lines"`
	Mode       string `json:"mode"`
	Cols       int    `json:"cols"`
	Rows       int    `json:"rows"`
}
type streamParams struct {
	StreamID string `json:"stream_id"`
	Data     string `json:"data"`
	Cols     int    `json:"cols"`
	Rows     int    `json:"rows"`
}

func checkTarget(pane paneInfo, expected string) error {
	if expected != "" && pane.TerminalID != expected {
		return errors.New("terminal changed; refresh session list")
	}
	return nil
}
func (p *peer) handle(r rpcRequest) (any, func(), error) {
	if len(r.Params) == 0 {
		r.Params = json.RawMessage("{}")
	}
	api := p.h.api
	switch r.Method {
	case "snapshot":
		v, e := api.snapshot(p.ctx)
		return v, nil, e
	case "pane.read", "terminal.open":
		var q paneParams
		if json.Unmarshal(r.Params, &q) != nil {
			return nil, nil, errors.New("invalid params")
		}
		pane := q.PaneID

		actual, e := api.resolve(p.ctx, pane, false)
		if e != nil {
			return nil, nil, e
		}
		if e = checkTarget(actual, q.TerminalID); e != nil {
			return nil, nil, e
		}
		switch r.Method {
		case "pane.read":
			if q.Source == "" {
				q.Source = "recent"
			}
			if q.Source != "recent" && q.Source != "visible" && q.Source != "recent-unwrapped" {
				return nil, nil, errors.New("invalid source")
			}
			if q.Lines == 0 {
				q.Lines = 100
			}
			if q.Lines < 1 || q.Lines > 200 {
				return nil, nil, errors.New("lines must be 1-200")
			}
			v, e := api.call(p.ctx, "pane.read", map[string]any{"pane_id": pane, "source": q.Source, "lines": q.Lines, "format": "text", "strip_ansi": true})
			return v, nil, e
		case "terminal.open":
			if q.Mode == "" {
				q.Mode = "observe"
			}
			if q.Mode == "control" && q.TerminalID == "" {
				return nil, nil, errors.New("control requires current terminal_id; refresh session list")
			}
			if q.Mode != "observe" && q.Mode != "control" {
				return nil, nil, errors.New("invalid mode")
			}
			if q.Cols == 0 {
				q.Cols = 80
			}
			if q.Rows == 0 {
				q.Rows = 24
			}
			if !validSize(q.Cols, q.Rows) {
				return nil, nil, errors.New("invalid terminal dimensions")
			}
			p.mu.Lock()
			n := len(p.streams)
			p.mu.Unlock()
			if n >= 4 {
				return nil, nil, errors.New("terminal stream limit")
			}
			id, e := randomHex(16)
			if e != nil {
				return nil, nil, e
			}
			ctx, cancel := context.WithCancel(p.ctx)
			cmd, out, in, e := api.terminal(ctx, actual.TerminalID, q.Mode, q.Cols, q.Rows)
			if e != nil {
				cancel()
				return nil, nil, e
			}
			t := &terminalStream{cmd: cmd, output: out, input: in, cancel: cancel, mode: q.Mode, id: id}
			p.mu.Lock()
			p.streams[id] = t
			p.mu.Unlock()
			// Caller sends RPC response before starting output delivery.
			return map[string]string{"stream_id": id}, func() { go p.stream(t) }, nil
		}
	case "terminal.input", "terminal.resize", "terminal.close":
		var q streamParams
		if json.Unmarshal(r.Params, &q) != nil {
			return nil, nil, errors.New("invalid params")
		}
		t, e := p.getStream(q.StreamID)
		if e != nil {
			return nil, nil, e
		}
		switch r.Method {
		case "terminal.close":
			if t.mode == "control" {
				_ = t.write(map[string]string{"type": "terminal.release"})
			}
			t.stop()
			p.deleteStream(q.StreamID)
		case "terminal.resize":
			if !validSize(q.Cols, q.Rows) {
				return nil, nil, errors.New("invalid dimensions")
			}
			if e = t.write(map[string]any{"type": "terminal.resize", "cols": q.Cols, "rows": q.Rows}); e != nil {
				return nil, nil, e
			}
		case "terminal.input":
			b, e := base64.StdEncoding.DecodeString(q.Data)
			if e != nil || len(b) == 0 || len(b) > 4096 {
				return nil, nil, errors.New("invalid input (max 4096 bytes)")
			}
			if e = t.write(map[string]string{"type": "terminal.input", "bytes": b64(b)}); e != nil {
				return nil, nil, e
			}
		}
		return map[string]bool{"ok": true}, nil, nil
	default:
		return nil, nil, errors.New("unsupported method")
	}
	return nil, nil, errors.New("unsupported request")
}
func (p *peer) stream(t *terminalStream) {
	defer func() {
		t.stop()
		_ = t.cmd.Wait()
		p.deleteStream(t.id)
		_ = p.s.Write(map[string]string{"type": "terminal.closed", "stream_id": t.id})
	}()
	s := scannerFor(t.output)
	for s.Scan() {
		var f struct {
			Type   string `json:"type"`
			Bytes  string `json:"bytes"`
			Full   bool   `json:"full"`
			Width  int    `json:"width"`
			Height int    `json:"height"`
			Seq    uint64 `json:"seq"`
		}
		if json.Unmarshal(s.Bytes(), &f) != nil || f.Type == "terminal.closed" {
			return
		}
		if f.Type != "terminal.frame" {
			continue
		}
		b, e := base64.StdEncoding.DecodeString(f.Bytes)
		if e != nil {
			return
		}
		// Use small chunks with no ANSI interpretation; terminal emulator reassembles
		// continuation bytes. Full flag belongs to first chunk only.
		full := f.Full
		for len(b) > 0 {
			n := len(b)
			if n > 24*1024 {
				n = 24 * 1024
			}
			v := map[string]any{"type": "terminal.output", "stream_id": t.id, "data": b64(b[:n]), "full": full, "width": f.Width, "height": f.Height, "seq": f.Seq}
			if p.s.Write(v) != nil {
				p.s.Close()
				return
			}
			full = false
			b = b[n:]
		}
	}
}
func (h *host) pair() (pairInfo, error) {
	token, e := h.state.issuePair()
	if e != nil {
		return pairInfo{}, e
	}
	return pairInfo{V: 1, RelayURL: h.cfg.RelayURL, HostID: idFor(h.key.Public), HostKey: b64(h.key.Public), RelayToken: h.cfg.RelayToken, PairToken: token, HostName: h.cfg.HostName}, nil
}
func (h *host) String() string { return fmt.Sprintf("%s (%s)", h.cfg.HostName, idFor(h.key.Public)) }

type relayStatus struct {
	Online    bool      `json:"online"`
	ChangedAt time.Time `json:"changed_at"`
}

func (h *host) markRelay(online bool) {
	_ = writePrivate(filepath.Join(h.state.path, "relay-status.json"), relayStatus{Online: online, ChangedAt: time.Now().UTC()})
}
