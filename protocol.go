package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
	"github.com/gorilla/websocket"
)

const maxFrame = 65535
const maxPlain = maxFrame - 16
const handshakeTimeout = 20 * time.Second
const ioTimeout = 10 * time.Second
const pingPeriod = 20 * time.Second

var hostPattern = regexp.MustCompile("^[a-f0-9]{32}$")
var tokenPattern = regexp.MustCompile("^[!-~]{32,256}$")
var errTooLarge = errors.New("message exceeds protocol limit")
var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}
func idFor(pub []byte) string      { h := sha256.Sum256(pub); return hex.EncodeToString(h[:16]) }
func validToken(s string) bool     { return tokenPattern.MatchString(s) }
func equalSecret(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func b64(b []byte) string          { return base64.StdEncoding.EncodeToString(b) }
func validateRelayURL(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil || u == nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.ForceQuery || u.RawQuery != "" || u.RawPath != "" || u.Fragment != "" || strings.Contains(s, "#") || (u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("relay URL must be ws:// or wss://host[:port] without path, credentials, query or fragment")
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, errors.New("relay URL must use ws:// or wss://")
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid relay port")
		}
	}
	return u, nil
}
func endpoint(base string, path string, values url.Values) string {
	u, _ := url.Parse(base)
	u.Path = path
	u.RawQuery = values.Encode()
	return u.String()
}
func dialWS(base, path, token string, values url.Values) (*websocket.Conn, error) {
	return dialWSContext(context.Background(), base, path, token, values)
}
func dialWSContext(ctx context.Context, base, path, token string, values url.Values) (*websocket.Conn, error) {
	if _, e := validateRelayURL(base); e != nil {
		return nil, e
	}
	r, e := routeFor(path, values)
	if e != nil {
		return nil, e
	}
	if !validToken(token) {
		return nil, errAdmission
	}
	d := *websocket.DefaultDialer
	d.HandshakeTimeout = handshakeTimeout
	// Gorilla Dial returns an error on non-101 responses; never redirect or
	// downgrade to ws. Default WSS cert verification remains enabled.
	c, res, e := d.DialContext(ctx, endpoint(base, path, values), nil)
	if e != nil {
		if res != nil {
			res.Body.Close()
		}
		return nil, e
	}
	watch := make(chan struct{})
	defer close(watch)
	go func() {
		select {
		case <-ctx.Done():
			c.Close()
		case <-watch:
		}
	}()
	if e = relayAuthClient(c, []byte(token), r); e != nil {
		c.Close()
		return nil, errAdmission
	}
	return c, nil
}
func writeWS(c *websocket.Conn, kind int, b []byte) error {
	if len(b) > maxFrame {
		return errTooLarge
	}
	c.SetWriteDeadline(time.Now().Add(ioTimeout))
	return c.WriteMessage(kind, b)
}
func writeText(c *websocket.Conn, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return writeWS(c, websocket.TextMessage, b)
}
func readBinary(c *websocket.Conn) ([]byte, error) {
	k, b, e := c.ReadMessage()
	if e != nil {
		return nil, e
	}
	if k != websocket.BinaryMessage {
		return nil, errors.New("expected binary frame")
	}
	return b, nil
}
func awaitReady(c *websocket.Conn) error {
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	k, b, e := c.ReadMessage()
	if e != nil {
		return e
	}
	var m struct{ Type string }
	if k != websocket.TextMessage || json.Unmarshal(b, &m) != nil || m.Type != "ready" {
		return errors.New("relay did not match peer")
	}
	return nil
}

// Noise XX is an established end-to-end authenticated transport. Peer static keys
// must be compared to the pairing data/allowlist before granting application access.
type secureConn struct {
	c          *websocket.Conn
	send, recv *noise.CipherState
	peer       []byte
	mu         sync.Mutex
}

func noiseHandshake(c *websocket.Conn, key noise.DHKey, initiator bool, pin []byte) (*secureConn, error) {
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	hs, e := noise.NewHandshakeState(noise.Config{CipherSuite: suite, Pattern: noise.HandshakeXX, Initiator: initiator, StaticKeypair: key})
	if e != nil {
		return nil, e
	}
	var first, second *noise.CipherState
	var msg []byte
	if initiator {
		msg, _, _, e = hs.WriteMessage(nil, nil)
		if e == nil {
			e = writeWS(c, websocket.BinaryMessage, msg)
		}
		if e != nil {
			return nil, e
		}
		msg, e = readBinary(c)
		if e != nil {
			return nil, e
		}
		var payload []byte
		payload, _, _, e = hs.ReadMessage(nil, msg)
		if e != nil || len(payload) != 0 {
			return nil, errors.New("invalid Noise response")
		}
		if len(pin) != 32 || subtle.ConstantTimeCompare(pin, hs.PeerStatic()) != 1 {
			return nil, errors.New("host key mismatch")
		}
		msg, first, second, e = hs.WriteMessage(nil, nil)
		if e == nil {
			e = writeWS(c, websocket.BinaryMessage, msg)
		}
		if e != nil {
			return nil, e
		}
	} else {
		msg, e = readBinary(c)
		if e != nil {
			return nil, e
		}
		payload, _, _, e := hs.ReadMessage(nil, msg)
		if e != nil || len(payload) != 0 {
			return nil, errors.New("invalid Noise initiation")
		}
		msg, _, _, e = hs.WriteMessage(nil, nil)
		if e == nil {
			e = writeWS(c, websocket.BinaryMessage, msg)
		}
		if e != nil {
			return nil, e
		}
		msg, e = readBinary(c)
		if e != nil {
			return nil, e
		}
		var final []byte
		final, first, second, e = hs.ReadMessage(nil, msg)
		if e != nil || len(final) != 0 {
			return nil, errors.New("invalid Noise final message")
		}
	}
	if first == nil || second == nil || len(hs.PeerStatic()) != 32 {
		return nil, errors.New("incomplete Noise handshake")
	}
	if !initiator {
		first, second = second, first
	}
	return &secureConn{c: c, send: first, recv: second, peer: append([]byte(nil), hs.PeerStatic()...)}, nil
}
func (s *secureConn) Write(v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > maxPlain {
		return errTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, e = s.send.Encrypt(nil, nil, b)
	if e != nil {
		return e
	}
	return writeWS(s.c, websocket.BinaryMessage, b)
}
func (s *secureConn) Read(v any) error {
	b, e := readBinary(s.c)
	if e != nil {
		return e
	}
	b, e = s.recv.Decrypt(nil, nil, b)
	if e != nil {
		return fmt.Errorf("invalid secure frame: %w", e)
	}
	return json.Unmarshal(b, v)
}
func (s *secureConn) Close() { s.c.Close() }

func keepAlive(c *websocket.Conn, done <-chan struct{}) {
	c.SetReadDeadline(time.Now().Add(3 * pingPeriod))
	c.SetPongHandler(func(string) error { return c.SetReadDeadline(time.Now().Add(3 * pingPeriod)) })
	go func() {
		t := time.NewTicker(pingPeriod)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if c.WriteControl(websocket.PingMessage, nil, time.Now().Add(ioTimeout)) != nil {
					c.Close()
					return
				}
			}
		}
	}()
}

type pairInfo struct {
	V          int    `json:"v"`
	RelayURL   string `json:"relay_url"`
	HostID     string `json:"host_id"`
	HostKey    string `json:"host_key"`
	RelayToken string `json:"relay_token"`
	PairToken  string `json:"pair_token"`
	HostName   string `json:"host_name"`
}
type authRequest struct {
	Type       string `json:"type"`
	PairToken  string `json:"pair_token"`
	DeviceName string `json:"device_name"`
}
type rpcRequest struct {
	Type   string          `json:"type"`
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}
type rpcError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
type rpcResponse struct {
	Type   string    `json:"type"`
	ID     string    `json:"id"`
	Result any       `json:"result,omitempty"`
	Error  *rpcError `json:"error,omitempty"`
}

func response(id string, result any) rpcResponse {
	return rpcResponse{Type: "response", ID: id, Result: result}
}
func failure(id, code, msg string) rpcResponse {
	return rpcResponse{Type: "response", ID: id, Error: &rpcError{Code: code, Message: msg}}
}
