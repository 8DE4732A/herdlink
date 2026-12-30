//go:build !windows

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRealHerdr(t *testing.T) {
	bin := os.Getenv("HERDLINK_REAL_HERDR")
	if bin == "" {
		t.Skip("set HERDLINK_REAL_HERDR to real Herdr v0.9.5 executable")
	}
	dir, e := os.MkdirTemp("/tmp", "hl.")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "h.sock")
	cfg := filepath.Join(dir, "config")
	if e = os.MkdirAll(cfg, 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("HERDR_SOCKET_PATH", socket)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("HERDR_SESSION", "default")
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	plugin := filepath.Join(dir, "plugin")
	if e = os.Mkdir(plugin, 0700); e != nil {
		t.Fatal(e)
	}
	manifest, e := os.ReadFile("herdr-plugin.toml")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(plugin, "herdr-plugin.toml"), manifest, 0600); e != nil {
		t.Fatal(e)
	}
	if out, e := exec.CommandContext(ctx, "go", "build", "-o", filepath.Join(plugin, "herdlink"), ".").CombinedOutput(); e != nil {
		t.Fatalf("plugin binary build: %v %s", e, out)
	}
	if out, e := exec.CommandContext(ctx, bin, "plugin", "link", plugin).CombinedOutput(); e != nil {
		t.Fatalf("plugin link: %v %s", e, out)
	}
	cmd := exec.CommandContext(ctx, bin, "server")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = exec.Command(bin, "server", "stop").Run(); cancel(); _ = cmd.Wait() }()
	api := herdrAPI{bin: bin, socket: socket}
	until := time.Now().Add(10 * time.Second)
	for {
		if _, e = api.snapshot(ctx); e == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("real Herdr failed to start: %v", e)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !api.pluginEnabled(ctx) {
		t.Fatal("actual registered plugin not enabled")
	}
	until = time.Now().Add(7 * time.Second)
	for {
		raw, e := api.call(ctx, "plugin.log.list", map[string]any{"plugin_id": "herdlink", "limit": 10})
		if e == nil {
			var res struct {
				Logs []struct{ Event, Status string } `json:"logs"`
			}
			if json.Unmarshal(raw, &res) == nil {
				done := false
				for _, log := range res.Logs {
					if log.Event == "startup" && log.Status == "failed" {
						t.Fatalf("actual plugin startup failed: %s", raw)
					}
					if log.Event == "startup" && log.Status == "succeeded" {
						done = true
					}
				}
				if done {
					break
				}
			}
		}
		if time.Now().After(until) {
			t.Fatalf("plugin one-shot startup not observed: %v %s", e, raw)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if out, e := exec.CommandContext(ctx, bin, "plugin", "disable", "herdlink").CombinedOutput(); e != nil {
		t.Fatalf("plugin disable: %v %s", e, out)
	}
	if api.pluginEnabled(ctx) {
		t.Fatal("disabled plugin incorrectly enabled")
	}
	if out, e := exec.CommandContext(ctx, bin, "plugin", "enable", "herdlink").CombinedOutput(); e != nil {
		t.Fatalf("plugin enable: %v %s", e, out)
	}
	if !api.pluginEnabled(ctx) {
		t.Fatal("reenabled plugin missing")
	}
	if out, e := exec.CommandContext(ctx, bin, "workspace", "create", "--cwd", dir, "--label", "herdlink-fixture").CombinedOutput(); e != nil {
		t.Fatalf("workspace creation: %v %s", e, out)
	}
	raw, e := api.snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	snap, e := snapshotData(raw)
	if e != nil || len(snap.Panes) == 0 {
		t.Fatalf("snapshot invalid: %s %v", raw, e)
	}
	pane := snap.Panes[len(snap.Panes)-1]
	actual, e := api.resolve(ctx, pane.PaneID, false)
	if e != nil {
		t.Fatal(e)
	}
	streamCtx, stop := context.WithCancel(ctx)
	defer stop()
	term, out, in, e := api.terminal(streamCtx, actual.TerminalID, "control", 80, 24)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { stop(); _ = out.Close(); _ = in.Close(); _ = term.Wait() }()
	frames := make(chan bool, 1)
	go func() {
		s := scannerFor(out)
		for s.Scan() {
			var f struct{ Type, Bytes string }
			if json.Unmarshal(s.Bytes(), &f) == nil && f.Type == "terminal.frame" && f.Bytes != "" {
				select {
				case frames <- true:
				default:
				}
			}
		}
	}()
	select {
	case <-frames:
	case <-time.After(7 * time.Second):
		t.Fatal("no real terminal frame")
	}
	// Test exact terminal controller wire format and verify a command reached the
	// real PTY without matching its echoed command string.
	b := []byte("printf '%s%s\\n' HERD LINK_SMOKE\n")
	if e = json.NewEncoder(in).Encode(map[string]string{"type": "terminal.input", "bytes": b64(b)}); e != nil {
		t.Fatal(e)
	}
	until = time.Now().Add(7 * time.Second)
	for {
		raw, e = api.call(ctx, "pane.read", map[string]any{"pane_id": actual.PaneID, "source": "recent", "lines": 25, "format": "text"})
		if e == nil && strings.Contains(string(raw), "HERDLINK_SMOKE") {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("real terminal input failed: %v %s", e, raw)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if e = json.NewEncoder(in).Encode(map[string]string{"type": "terminal.release"}); e != nil {
		t.Fatal(e)
	}
	// An Android user opens a read-only terminal by default. Verify an actual
	// Herdr observer delivers the current screen, not just an empty envelope.
	observeCtx, observeStop := context.WithCancel(ctx)
	observer, observeOut, _, e := api.terminal(observeCtx, actual.TerminalID, "observe", 120, 60)
	if e != nil {
		observeStop()
		t.Fatal(e)
	}
	defer func() { observeStop(); _ = observeOut.Close(); _ = observer.Wait() }()
	visible := make(chan bool, 1)
	go func() {
		s := scannerFor(observeOut)
		for s.Scan() {
			var f struct {
				Type, Bytes   string
				Width, Height int
				Full          bool
			}
			if json.Unmarshal(s.Bytes(), &f) != nil || f.Type != "terminal.frame" {
				continue
			}
			data, e := base64.StdEncoding.DecodeString(f.Bytes)
			if e == nil && f.Width == 120 && f.Height == 60 && strings.Contains(string(data), "HERDLINK_SMOKE") {
				select {
				case visible <- true:
				default:
				}
			}
		}
	}()
	select {
	case <-visible:
	case <-time.After(7 * time.Second):
		t.Fatal("real read-only observer did not render existing terminal text")
	}
	observeStop()
	if out, e := exec.CommandContext(ctx, bin, "plugin", "unlink", "herdlink").CombinedOutput(); e != nil {
		t.Fatalf("plugin unlink: %v %s", e, out)
	}
	if api.pluginEnabled(ctx) {
		t.Fatal("unlinked plugin incorrectly enabled")
	}
}
