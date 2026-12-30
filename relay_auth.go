package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const relayAuthTTL = 8 * time.Second
const relayAuthMax = 1024
const relayAuthDomain = "herdlink-relay-auth-v2"

var authHex = regexp.MustCompile("^[a-f0-9]{64}$")
var errAdmission = errors.New("relay admission failed")

// Only unambiguous, literal routing identifiers enter the HMAC transcript.
// The same validation is used by the relay and dialing hosts.
type route struct{ path, hostID, connectionID string }

func routeFor(path string, values url.Values) (route, error) {
	r := route{path: path}
	if len(values["host_id"]) != 1 || !hostPattern.MatchString(values.Get("host_id")) {
		return r, errAdmission
	}
	r.hostID = values.Get("host_id")
	switch path {
	case "/v1/host", "/v1/client":
		if len(values) != 1 {
			return r, errAdmission
		}
	case "/v1/data":
		if len(values) != 2 || len(values["connection_id"]) != 1 || !hostPattern.MatchString(values.Get("connection_id")) {
			return r, errAdmission
		}
		r.connectionID = values.Get("connection_id")
	default:
		return r, errAdmission
	}
	return r, nil
}
func parseRoute(path, raw string) (route, error) {
	values, e := url.ParseQuery(raw)
	if e != nil {
		return route{}, errAdmission
	}
	return routeFor(path, values)
}
func relayMAC(token []byte, role string, r route, cn, sn string) []byte {
	mac := hmac.New(sha256.New, token)
	// No trailing LF. Every field except the fixed literals is validated before use.
	mac.Write([]byte(strings.Join([]string{relayAuthDomain, role, r.path, r.hostID, r.connectionID, cn, sn}, "\n")))
	return mac.Sum(nil)
}
func proofValid(encoded string, expected []byte) bool {
	if !authHex.MatchString(encoded) {
		return false
	}
	raw, e := hex.DecodeString(encoded)
	return e == nil && hmac.Equal(raw, expected)
}

// Parse precisely the expected string fields; reject repeated, unknown,
// non-string or missing fields and trailing JSON. No generic decoding of
// unauthenticated large messages.
func authRead(c *websocket.Conn, fields ...string) (map[string]string, error) {
	k, b, e := c.ReadMessage()
	if e != nil || k != websocket.TextMessage || len(b) > relayAuthMax {
		return nil, errAdmission
	}
	d := json.NewDecoder(bytes.NewReader(b))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return nil, errAdmission
	}
	allowed := make(map[string]bool, len(fields))
	for _, f := range fields {
		allowed[f] = true
	}
	out := make(map[string]string, len(fields))
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return nil, errAdmission
		}
		name, ok := key.(string)
		if !ok || !allowed[name] {
			return nil, errAdmission
		}
		if _, seen := out[name]; seen {
			return nil, errAdmission
		}
		tok, e := d.Token()
		if e != nil {
			return nil, errAdmission
		}
		v, ok := tok.(string)
		if !ok {
			return nil, errAdmission
		}
		out[name] = v
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') || len(out) != len(fields) {
		return nil, errAdmission
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errAdmission
	}
	return out, nil
}
func authWrite(c *websocket.Conn, m map[string]string) error {
	b, e := json.Marshal(m)
	if e != nil || len(b) > relayAuthMax {
		return errAdmission
	}
	return c.WriteMessage(websocket.TextMessage, b)
}
func authStart(c *websocket.Conn) error {
	c.SetReadLimit(relayAuthMax)
	deadline := time.Now().Add(relayAuthTTL)
	if e := c.SetReadDeadline(deadline); e != nil {
		return e
	}
	if e := c.SetWriteDeadline(deadline); e != nil {
		return e
	}
	return nil
}
func authFinish(c *websocket.Conn) error {
	c.SetReadLimit(maxFrame)
	if e := c.SetReadDeadline(time.Time{}); e != nil {
		return e
	}
	return c.SetWriteDeadline(time.Time{})
}
func relayAuthClient(c *websocket.Conn, token []byte, r route) error {
	if authStart(c) != nil {
		return errAdmission
	}
	cn, e := randomHex(32)
	if e != nil {
		return errAdmission
	}
	if authWrite(c, map[string]string{"type": "relay.hello", "client_nonce": cn}) != nil {
		return errAdmission
	}
	challenge, e := authRead(c, "type", "server_nonce", "proof")
	if e != nil || challenge["type"] != "relay.challenge" || !authHex.MatchString(challenge["server_nonce"]) {
		return errAdmission
	}
	sn := challenge["server_nonce"]
	if !proofValid(challenge["proof"], relayMAC(token, "server", r, cn, sn)) {
		return errAdmission
	}
	if authWrite(c, map[string]string{"type": "relay.proof", "proof": hex.EncodeToString(relayMAC(token, "client", r, cn, sn))}) != nil {
		return errAdmission
	}
	ack, e := authRead(c, "type")
	if e != nil || ack["type"] != "relay.auth.ok" {
		return errAdmission
	}
	return authFinish(c)
}
func relayAuthServer(c *websocket.Conn, token []byte, r route) error {
	if authStart(c) != nil {
		return errAdmission
	}
	hello, e := authRead(c, "type", "client_nonce")
	if e != nil || hello["type"] != "relay.hello" || !authHex.MatchString(hello["client_nonce"]) {
		return errAdmission
	}
	cn := hello["client_nonce"]
	sn, e := randomHex(32)
	if e != nil {
		return errAdmission
	}
	if authWrite(c, map[string]string{"type": "relay.challenge", "server_nonce": sn, "proof": hex.EncodeToString(relayMAC(token, "server", r, cn, sn))}) != nil {
		return errAdmission
	}
	answer, e := authRead(c, "type", "proof")
	if e != nil || answer["type"] != "relay.proof" || !proofValid(answer["proof"], relayMAC(token, "client", r, cn, sn)) {
		return errAdmission
	}
	if authWrite(c, map[string]string{"type": "relay.auth.ok"}) != nil {
		return errAdmission
	}
	return authFinish(c)
}
