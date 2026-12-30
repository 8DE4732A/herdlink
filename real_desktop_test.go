package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Runs the actual desktop controller, actual Herdr server, and authenticated
// phone-side protocol. The local test server is isolated and stopped only by
// test teardown; desktop Stop/Quit must leave the Herdr workspace alive.
func TestRealDesktopHerdr(t *testing.T) {
	bin := os.Getenv("HERDLINK_REAL_DESKTOP_HERDR")
	if bin == "" {
		t.Skip("set HERDLINK_REAL_DESKTOP_HERDR to pinned native Herdr")
	}
	dir, e := os.MkdirTemp("", "hltray-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	cfg := filepath.Join(dir, "config")
	socket := filepath.Join(dir, "h.sock")
	if e = os.MkdirAll(filepath.Join(cfg, "herdr"), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Setenv("HERDR_SOCKET_PATH", socket)
	t.Setenv("HERDR_SESSION", "default")
	t.Setenv("TERM", "xterm-256color")
	if runtime.GOOS == "windows" {
		if e = os.WriteFile(filepath.Join(cfg, "herdr", "config.toml"), []byte("onboarding = false\n[terminal]\ndefault_shell = \"powershell.exe\"\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "server")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		stopctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		_ = exec.CommandContext(stopctx, bin, "server", "stop").Run()
		cancel()
		_ = cmd.Wait()
	}()
	api := herdrAPI{socket: socket, bin: bin}
	until := time.Now().Add(20 * time.Second)
	for {
		if _, e = api.snapshot(ctx); e == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("native API unavailable: %v", e)
		}
		time.Sleep(150 * time.Millisecond)
	}
	// Select the new, explicitly focused fixture pane. Snapshot ordering
	// is not identity; unrelated startup/default panes may be blank.
	prior, e := api.snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	before, e := snapshotData(prior)
	if e != nil {
		t.Fatal(e)
	}
	existing := map[string]bool{}
	for _, p := range before.Panes {
		existing[p.PaneID] = true
	}
	if out, e := exec.CommandContext(ctx, bin, "workspace", "create", "--cwd", dir, "--label", "tray-fixture", "--focus").CombinedOutput(); e != nil {
		t.Fatalf("workspace create: %v %s", e, out)
	}
	raw, e := api.snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	snap, e := snapshotData(raw)
	if e != nil {
		t.Fatal(e)
	}
	var pane paneInfo
	for _, candidate := range snap.Panes {
		if !existing[candidate.PaneID] {
			if pane.PaneID != "" {
				t.Fatal("ambiguous newly created fixture pane")
			}
			pane = candidate
		}
	}
	if pane.PaneID == "" || pane.TerminalID == "" {
		t.Fatal("native fixture pane missing")
	}
	// A native ConPTY may emit an initial frame before the shell/prompt
	// exists. Poll the actual terminal state, rather than treating an empty
	// frame as ready or sleeping for an arbitrary number of milliseconds.
	// Herdr v0.9.5 may report revision=0 for a rendered PS prompt, so
	// actual text (and the Windows shell prompt) is the readiness signal.
	until = time.Now().Add(25 * time.Second)
	for {
		raw, e = api.call(ctx, "pane.read", map[string]any{"pane_id": pane.PaneID, "source": "recent", "lines": 25, "format": "text", "strip_ansi": true})
		var state struct {
			Read struct {
				Text string `json:"text"`
			} `json:"read"`
		}
		if e == nil && json.Unmarshal(raw, &state) == nil && strings.TrimSpace(state.Read.Text) != "" {
			if runtime.GOOS != "windows" || (strings.Contains(state.Read.Text, "PS ") && strings.Contains(state.Read.Text, ">")) {
				break
			}
		}
		if time.Now().After(until) {
			t.Fatalf("native fixture shell never reached ready prompt: %v %s", e, raw)
		}
		time.Sleep(150 * time.Millisecond)
	}

	r := newRelay(testToken)
	srv := httptest.NewServer(r)
	defer srv.Close()
	defer r.close()
	base := "ws" + strings.TrimPrefix(srv.URL, "http")
	d, e := newDesktop(locations{config: filepath.Join(dir, "hlconfig", "config.json"), state: filepath.Join(dir, "hlstate"), socket: socket, herdr: bin, svc: "test-herdlink"})
	if e != nil {
		t.Fatal(e)
	}
	d.legacyLoaded = func(locations) bool { return false }
	defer d.quit()
	if e = d.settings(desktopSettings{Relay: base, Token: testToken, Name: "Native fixture", Herdr: bin}); e != nil {
		t.Fatal(e)
	}
	if e = d.start(); e != nil {
		t.Fatal(e)
	}
	awaitState(t, d, func(s desktopStatus) bool { return s.State == "Online" })
	pair, e := d.pair()
	if e != nil {
		t.Fatal(e)
	}
	pi := decodePair(t, pair)
	phone := keyFor(t)
	s, e := connectPeer(t, d.active, base, phone, d.active.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, pi.PairToken)
	reply := request(t, s, "snapshot", "snapshot", map[string]string{})
	if reply["error"] != nil {
		t.Fatal(reply)
	}
	q := map[string]any{"pane_id": pane.PaneID, "terminal_id": pane.TerminalID, "mode": "observe", "cols": 80, "rows": 24}
	reply = request(t, s, "observe", "terminal.open", q)
	if reply["error"] != nil {
		t.Fatal(reply)
	}
	id := reply["result"].(map[string]any)["stream_id"].(string)
	_ = awaitType(t, s, "terminal.output")
	awaitState(t, d, func(v desktopStatus) bool { return v.Viewers == 1 && v.Phones == 1 })
	if reply = request(t, s, "readonly", "terminal.input", map[string]string{"stream_id": id, "data": "YQ=="}); reply["error"] == nil {
		t.Fatal("native observer accepted input")
	}
	reply = request(t, s, "close", "terminal.close", map[string]string{"stream_id": id})
	if reply["error"] != nil {
		t.Fatal(reply)
	}
	awaitState(t, d, func(v desktopStatus) bool { return v.Viewers == 0 })
	q["mode"] = "control"
	reply = request(t, s, "control", "terminal.open", q)
	if reply["error"] != nil {
		t.Fatal(reply)
	}
	id = reply["result"].(map[string]any)["stream_id"].(string)
	_ = awaitType(t, s, "terminal.output")
	awaitState(t, d, func(v desktopStatus) bool { return v.Controllers == 1 })
	input := "printf '%s%s\\n' HERD LINK_TRAY\n"
	if runtime.GOOS == "windows" {
		input = "Write-Output ('HERD'+'LINK_TRAY')\r"
	}
	if reply = request(t, s, "input", "terminal.input", map[string]string{"stream_id": id, "data": b64([]byte(input))}); reply["error"] != nil {
		t.Fatal(reply)
	}
	until = time.Now().Add(12 * time.Second)
	for {
		raw, e = api.call(ctx, "pane.read", map[string]any{"pane_id": pane.PaneID, "source": "recent", "lines": 25, "format": "text"})
		if e == nil && strings.Contains(string(raw), "HERDLINK_TRAY") {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("native terminal input did not arrive: %v %s", e, raw)
		}
		time.Sleep(150 * time.Millisecond)
	}
	// Quit while phone holds control. The native Herdr server remains live.
	d.quit()
	if d.status().Running {
		t.Fatal("desktop did not stop")
	}
	if _, e = api.snapshot(ctx); e != nil {
		t.Fatal("desktop quit stopped Herdr server")
	}
	// A fresh local observer proves socket and pane remain usable.
	raw, e = api.call(ctx, "pane.read", map[string]any{"pane_id": pane.PaneID, "source": "recent", "lines": 25, "format": "text"})
	if e != nil || !strings.Contains(string(raw), "HERDLINK_TRAY") {
		t.Fatal("pane lost after quit", e)
	}
}
