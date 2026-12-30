package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"time"
)

const maxLocalLine = 8 << 20

var panePattern = regexp.MustCompile(`^w[A-Za-z0-9]+:p[A-Za-z0-9]+$`)
var termPattern = regexp.MustCompile(`^term_[A-Za-z0-9_-]+$`)

type herdrAPI struct {
	socket, bin string
	dial        func(context.Context) (net.Conn, error)
}
type localResponse struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}
type paneInfo struct {
	PaneID     string `json:"pane_id"`
	TerminalID string `json:"terminal_id"`
}
type snapshotFields struct {
	Panes  []paneInfo `json:"panes"`
	Agents []paneInfo `json:"agents"`
}

func (h herdrAPI) connect(ctx context.Context) (net.Conn, error) {
	if h.dial != nil {
		return h.dial(ctx)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	return d.DialContext(ctx, "unix", h.socket)
}
func requestLocal(c net.Conn, id, method string, params any) error {
	return json.NewEncoder(c).Encode(map[string]any{"id": id, "method": method, "params": params})
}
func scannerFor(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), maxLocalLine)
	return s
}
func (h herdrAPI) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c, e := h.connect(ctx)
	if e != nil {
		return nil, e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if e = requestLocal(c, "herdlink", method, params); e != nil {
		return nil, e
	}
	s := scannerFor(c)
	if !s.Scan() {
		if e = s.Err(); e != nil {
			return nil, e
		}
		return nil, io.ErrUnexpectedEOF
	}
	var res localResponse
	if e = json.Unmarshal(s.Bytes(), &res); e != nil {
		return nil, e
	}
	if res.ID != "herdlink" {
		return nil, errors.New("invalid Herdr response")
	}
	if res.Error != nil {
		return nil, fmt.Errorf("Herdr: %s", res.Error.Code)
	}
	if len(res.Result) == 0 {
		return nil, errors.New("empty Herdr response")
	}
	return res.Result, nil
}
func (h herdrAPI) snapshot(ctx context.Context) (json.RawMessage, error) {
	return h.call(ctx, "session.snapshot", map[string]any{})
}
func snapshotData(raw json.RawMessage) (snapshotFields, error) {
	var wrapped struct {
		Snapshot *snapshotFields `json:"snapshot"`
	}
	if e := json.Unmarshal(raw, &wrapped); e != nil {
		return snapshotFields{}, e
	}
	if wrapped.Snapshot != nil {
		return *wrapped.Snapshot, nil
	}
	var s snapshotFields
	e := json.Unmarshal(raw, &s)
	return s, e
}
func (h herdrAPI) resolve(ctx context.Context, pane string, agents bool) (paneInfo, error) {
	if !panePattern.MatchString(pane) {
		return paneInfo{}, errors.New("invalid pane ID")
	}
	raw, e := h.snapshot(ctx)
	if e != nil {
		return paneInfo{}, e
	}
	s, e := snapshotData(raw)
	if e != nil {
		return paneInfo{}, e
	}
	list := s.Panes
	if agents {
		list = s.Agents
	}
	for _, p := range list {
		if p.PaneID == pane && termPattern.MatchString(p.TerminalID) {
			return p, nil
		}
	}
	return paneInfo{}, errors.New("pane not found")
}
func (h herdrAPI) events(ctx context.Context, notify func()) error {
	c, e := h.connect(ctx)
	if e != nil {
		return e
	}
	defer c.Close()
	watch := make(chan struct{})
	defer close(watch)
	go func() {
		select {
		case <-ctx.Done():
			c.Close()
		case <-watch:
		}
	}()
	kinds := []string{"workspace.created", "workspace.updated", "workspace.renamed", "workspace.closed", "tab.created", "tab.closed", "tab.renamed", "pane.created", "pane.updated", "pane.closed", "pane.exited", "pane.agent_detected", "layout.updated"}
	subs := make([]map[string]string, 0, len(kinds))
	for _, k := range kinds {
		subs = append(subs, map[string]string{"type": k})
	}
	raw, e := h.snapshot(ctx)
	if e != nil {
		return e
	}
	snap, e := snapshotData(raw)
	if e != nil {
		return e
	}
	for _, p := range snap.Panes {
		if panePattern.MatchString(p.PaneID) {
			subs = append(subs, map[string]string{"type": "pane.agent_status_changed", "pane_id": p.PaneID})
		}
	}
	if e = requestLocal(c, "events", "events.subscribe", map[string]any{"subscriptions": subs}); e != nil {
		return e
	}
	s := scannerFor(c)
	if !s.Scan() {
		return errors.New("subscription rejected")
	}
	var reply localResponse
	if e = json.Unmarshal(s.Bytes(), &reply); e != nil || reply.Error != nil {
		return errors.New("subscription rejected")
	}
	notify()
	for s.Scan() {
		var v struct {
			Error *rpcError `json:"error"`
		}
		if json.Unmarshal(s.Bytes(), &v) != nil || v.Error != nil {
			return errors.New("event stream lost")
		}
		notify()
		if string(s.Bytes()) != "" {
			var event struct {
				Event string `json:"event"`
				Type  string `json:"type"`
			}
			_ = json.Unmarshal(s.Bytes(), &event)
			if event.Event == "pane.created" || event.Event == "pane.closed" || event.Type == "pane.created" || event.Type == "pane.closed" {
				return nil
			}
		}
	}
	return s.Err()
}
func (h herdrAPI) terminal(ctx context.Context, terminalID, mode string, cols, rows int) (*exec.Cmd, io.ReadCloser, io.WriteCloser, error) {
	if !termPattern.MatchString(terminalID) {
		return nil, nil, nil, errors.New("invalid terminal ID")
	}
	args := []string{"terminal", "session", mode, terminalID, "--cols", fmt.Sprint(cols), "--rows", fmt.Sprint(rows)}
	// Explicit control selection by the paired device. Never take over by default.
	if mode == "control" {
		args = append(args, "--takeover")
	}
	cmd := exec.CommandContext(ctx, h.bin, args...)
	cmd.Env = append(os.Environ(), "HERDR_SOCKET_PATH="+h.socket)
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		return nil, nil, nil, e
	}
	var stdin io.WriteCloser
	if mode == "control" {
		stdin, e = cmd.StdinPipe()
		if e != nil {
			stdout.Close()
			return nil, nil, nil, e
		}
	}
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		stdout.Close()
		if stdin != nil {
			stdin.Close()
		}
		return nil, nil, nil, e
	}
	return cmd, stdout, stdin, nil
}

func (h herdrAPI) pluginEnabled(ctx context.Context) bool {
	raw, e := h.call(ctx, "plugin.list", map[string]string{"plugin_id": "herdlink"})
	if e != nil {
		return false
	}
	var res struct {
		Plugins []struct {
			ID      string `json:"plugin_id"`
			Enabled bool   `json:"enabled"`
		} `json:"plugins"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return false
	}
	for _, p := range res.Plugins {
		if p.ID == "herdlink" && p.Enabled {
			return true
		}
	}
	return false
}
