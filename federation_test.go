//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fixtureMachineID = "abababababababababababababababab"
const disabledMachineID = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
const fixtureTarget = "fixture-remote.internal"

type federationFixture struct {
	catalog, log string
	host         *host
}

func (f federationFixture) set(t *testing.T, profiles ...savedMachine) {
	t.Helper()
	if profiles == nil {
		profiles = []savedMachine{}
	}
	if e := writePrivate(f.catalog, profiles); e != nil {
		t.Fatal(e)
	}
}
func fixtureProfile() savedMachine {
	return savedMachine{ID: fixtureMachineID, Label: "Fixture remote", Target: fixtureTarget, Session: "shared-fixture", Enabled: true}
}
func createFakeFederation(t *testing.T, h *host) federationFixture {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	catalog := filepath.Join(dir, "profiles.json")
	log := filepath.Join(dir, "ssh.log")
	f := federationFixture{catalog: catalog, log: log, host: h}
	f.set(t, fixtureProfile(), savedMachine{ID: disabledMachineID, Label: "Disabled test machine", Target: "disabled.internal", Session: "default", Enabled: false})
	local := filepath.Join(dir, "local-herdr")
	// Keep the existing fake local API/terminal behavior. Only add the actual
	// upstream machine list CLI output shape.
	script := "#!/bin/sh\nif [ \"$*\" = 'machine list --json' ]; then exec cat " + shellQuote(catalog) + "; fi\nexec " + shellQuote(h.api.bin) + " \"$@\"\n"
	if e := os.WriteFile(local, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	h.api.bin = local
	remote := filepath.Join(dir, "herdr")
	scriptRemote := `#!/bin/sh
# Reject stale session/socket env, the wrong named session, and any unexpected
# command. The remote bridge must use the exact pinned Herdr CLI arguments.
[ -z "${HERDR_SOCKET_PATH+x}" ] && [ -z "${HERDR_SESSION+x}" ] || exit 98
[ "$1" = --session ] && [ "$2" = shared-fixture ] || exit 99
shift 2
if [ "$1" = api ] && [ "$2" = snapshot ]; then
 printf '%s\n' '{"id":"snapshot","result":{"type":"session_snapshot","snapshot":{"workspaces":[{"workspace_id":"w1","label":"Fixture remote workspace"}],"panes":[{"pane_id":"w1:p1","terminal_id":"term_remote"}],"agents":[]}}}'
 exit 0
fi
if [ "$1" = pane ] && [ "$2" = read ] && [ "$3" = w1:p1 ]; then
 printf '%s\n' 'Remote fixture history'
 exit 0
fi
if [ "$1" = terminal ] && [ "$2" = session ] && [ "$4" = term_remote ]; then
 mode="$3"
 printf '%s\n' '{"type":"terminal.frame","seq":1,"width":80,"height":24,"full":true,"bytes":"G1szMm1SZW1vdGUgdGVybWluYWw="}'
 if [ "$mode" = observe ]; then exec sleep 60; fi
 [ "$mode" = control ] || exit 100
 while IFS= read -r line; do
  case "$line" in
   *terminal.release*) exit 0 ;;
   *terminal.input*) printf '%s\n' '{"type":"terminal.frame","seq":2,"bytes":"cmVtb3RlIGlucHV0IG9r"}' ;;
  esac
 done
 exit 0
fi
exit 101
`
	if e := os.WriteFile(remote, []byte(scriptRemote), 0700); e != nil {
		t.Fatal(e)
	}
	ssh := filepath.Join(dir, "fake-ssh")
	sshScript := "#!/bin/sh\nwhile [ $# -gt 0 ] && [ \"$1\" != -- ]; do shift; done\nshift\n[ \"$1\" = " + shellQuote(fixtureTarget) + " ] || exit 102\nprintf '%s\\n' 'ssh command' >> " + shellQuote(log) + "\nshift\n[ $# -eq 1 ] || exit 103\nexport PATH=" + shellQuote(dir) + ":\"$PATH\"\nexport HERDR_SOCKET_PATH=/wrong/sock HERDR_SESSION=wrong\nexec /bin/sh -c \"$1\"\n"
	if e := os.WriteFile(ssh, []byte(sshScript), 0700); e != nil {
		t.Fatal(e)
	}
	h.fed.sshBin = ssh
	return f
}

func TestSSHTargetAndMachineIDValidation(t *testing.T) {
	for _, valid := range []string{"workbox", "user@workbox", "ssh://dev@host.example:2222/", "ssh://dev@[2001:db8::1]:2222", "[::1]"} {
		if _, e := parseSSHTarget(valid); e != nil {
			t.Fatalf("valid target %q rejected", valid)
		}
	}
	for _, bad := range []string{"", "-oProxyCommand=evil", "x;echo pwn", "x y", "x\ncommand", "$(id)", "ssh://a:p@host", "ssh://host/path", "ssh://host?cmd=id", "ssh://host:0", "ssh://host:65536", "ssh://host/#", "user@@host", "ssh://a@host%3b", "host\x00", "ssh://a@-host", "ssh://a@host:"} {
		if _, e := parseSSHTarget(bad); e == nil {
			t.Fatalf("unsafe target %q accepted", bad)
		}
	}
	for _, bad := range []json.RawMessage{json.RawMessage(`""`), json.RawMessage(`null`), json.RawMessage(`5`), json.RawMessage(`"name"`), json.RawMessage(`"LOCAL"`)} {
		if _, e := machineID(bad); e == nil {
			t.Fatalf("unsafe machine selector %s", bad)
		}
	}
	if id, e := machineID(nil); e != nil || id != "local" {
		t.Fatal("omitted local broken")
	}
	if id, e := machineID(json.RawMessage(`"local"`)); e != nil || id != "local" {
		t.Fatal("explicit local broken")
	}
	m := savedMachine{ID: fixtureMachineID, Label: "fixture", Target: "ssh://dev@host.example:2222", Session: "work", Enabled: true}
	args, e := sshArguments(m, remoteCommand(m.Session, "api", "snapshot"))
	if e != nil {
		t.Fatal(e)
	}
	joined := strings.Join(args, " ")
	for _, v := range []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "ClearAllForwardings=yes", "ForwardAgent=no", "PermitLocalCommand=no", "RemoteCommand=none", "-l dev -p 2222 -- host.example", "HERDR_SOCKET_PATH HERDR_SESSION", "'--session' 'work' 'api' 'snapshot'"} {
		if !strings.Contains(joined, v) {
			t.Fatalf("missing SSH guard %s", v)
		}
	}
}

func TestFederatedRPCBoundToSelectedMachine(t *testing.T) {
	h, _, base := startFixture(t)
	f := createFakeFederation(t, h)
	phone := keyFor(t)
	pair, _ := h.pair()
	s, e := connectPeer(t, h, base, phone, h.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, pair.PairToken)
	v := request(t, s, "list0", "machines.list", map[string]any{})
	r := v["result"].(map[string]any)
	if r["shared"] != false || len(r["machines"].([]any)) != 1 {
		t.Fatal(v)
	}
	if v = request(t, s, "no-share", "snapshot", map[string]string{"machine_id": fixtureMachineID}); v["error"] == nil {
		t.Fatal("sharing defaulted on")
	}
	if _, e = os.Stat(f.log); !os.IsNotExist(e) {
		t.Fatal("disabled sharing launched SSH")
	}
	if e = h.state.setMachineShare(true, ""); e != nil {
		t.Fatal(e)
	}
	v = request(t, s, "list1", "machines.list", map[string]any{})
	r = v["result"].(map[string]any)
	machines := r["machines"].([]any)
	if r["shared"] != true || len(machines) != 2 || machines[0].(map[string]any)["id"] != "local" || machines[1].(map[string]any)["id"] != fixtureMachineID {
		t.Fatal(v)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), fixtureTarget) || strings.Contains(string(raw), "shared-fixture") || strings.Contains(string(raw), "target") {
		t.Fatal("SSH profile fields leaked")
	}
	if v = request(t, s, "disabled", "snapshot", map[string]string{"machine_id": disabledMachineID}); v["error"] == nil {
		t.Fatal("disabled profile accessed")
	}
	if v = request(t, s, "unknown", "snapshot", map[string]string{"machine_id": strings.Repeat("12", 16)}); v["error"] == nil {
		t.Fatal("unknown profile fell back")
	}
	v = request(t, s, "local", "snapshot", map[string]string{"machine_id": "local"})
	raw, _ = json.Marshal(v)
	if !strings.Contains(string(raw), "term_abc") || strings.Contains(string(raw), "term_remote") {
		t.Fatal("local route incorrect")
	}
	v = request(t, s, "remote", "snapshot", map[string]string{"machine_id": fixtureMachineID})
	raw, _ = json.Marshal(v)
	if !strings.Contains(string(raw), "term_remote") || strings.Contains(string(raw), "term_abc") {
		t.Fatal("remote route incorrect", v)
	}
	v = request(t, s, "history", "pane.read", map[string]any{"machine_id": fixtureMachineID, "pane_id": "w1:p1", "terminal_id": "term_remote", "lines": 20})
	raw, _ = json.Marshal(v)
	if !strings.Contains(string(raw), "Remote fixture history") {
		t.Fatal(v)
	}
	v = request(t, s, "wrong-terminal", "terminal.open", map[string]any{"machine_id": fixtureMachineID, "pane_id": "w1:p1", "terminal_id": "term_abc", "mode": "control"})
	if v["error"] == nil {
		t.Fatal("local terminal ID accepted for remote")
	}
	openParams := map[string]any{"machine_id": fixtureMachineID, "pane_id": "w1:p1", "terminal_id": "term_remote", "mode": "observe", "cols": 80, "rows": 24}
	v = request(t, s, "obs", "terminal.open", openParams)
	if v["error"] != nil {
		t.Fatal(v)
	}
	id := v["result"].(map[string]any)["stream_id"].(string)
	frame := awaitType(t, s, "terminal.output")
	if frame["stream_id"] != id || frame["data"] != "G1szMm1SZW1vdGUgdGVybWluYWw=" {
		t.Fatal(frame)
	}
	if v = request(t, s, "readonly", "terminal.input", map[string]string{"stream_id": id, "data": "YQ=="}); v["error"] == nil {
		t.Fatal("remote observer accepted input")
	}
	_ = request(t, s, "close-obs", "terminal.close", map[string]string{"stream_id": id})
	openParams["mode"] = "control"
	v = request(t, s, "ctrl", "terminal.open", openParams)
	if v["error"] != nil {
		t.Fatal(v)
	}
	id = v["result"].(map[string]any)["stream_id"].(string)
	if frame = awaitType(t, s, "terminal.output"); frame["stream_id"] != id {
		t.Fatal(frame)
	}
	// Bind by stream_id: even a forged local machine_id on the input cannot
	// reroute input to any other terminal or machine.
	_ = s.Write(map[string]any{"type": "request", "id": "input", "method": "terminal.input", "params": map[string]string{"stream_id": id, "data": "YQ==", "machine_id": "local"}})
	gotAck, gotOutput := false, false
	for !gotAck || !gotOutput {
		msg := readMap(t, s)
		if msg["type"] == "response" && msg["id"] == "input" {
			if msg["error"] != nil {
				t.Fatal(msg)
			}
			gotAck = true
		}
		if msg["type"] == "terminal.output" && msg["stream_id"] == id && msg["data"] == "cmVtb3RlIGlucHV0IG9r" {
			gotOutput = true
		}
	}
	// Removing this profile revokes active remote stream without touching local.
	f.set(t)
	for {
		msg := awaitType(t, s, "terminal.closed")
		if msg["stream_id"] == id {
			break
		}
	}
	if v = request(t, s, "after-remove", "terminal.input", map[string]string{"stream_id": id, "data": "YQ=="}); v["error"] == nil {
		t.Fatal("removed stream accepted input")
	}
	if v = request(t, s, "removed-snapshot", "snapshot", map[string]string{"machine_id": fixtureMachineID}); v["error"] == nil {
		t.Fatal("removed profile routed")
	}
	// New generation on disable/enable invalidates previously selected profile.
	f.set(t, fixtureProfile())
	_ = request(t, s, "list-refresh", "machines.list", map[string]any{})
	v = request(t, s, "ctrl2", "terminal.open", openParams)
	if v["error"] != nil {
		t.Fatal(v)
	}
	id = v["result"].(map[string]any)["stream_id"].(string)
	_ = awaitType(t, s, "terminal.output")
	_ = h.state.setMachineShare(false, "")
	_ = h.state.setMachineShare(true, "")
	for {
		msg := awaitType(t, s, "terminal.closed")
		if msg["stream_id"] == id {
			break
		}
	}
	if v = request(t, s, "old", "terminal.input", map[string]string{"stream_id": id, "data": "YQ=="}); v["error"] == nil {
		t.Fatal("old generation remained active")
	}
	_ = h.state.setMachineShare(false, "")
	v = request(t, s, "list-last", "machines.list", map[string]any{})
	r = v["result"].(map[string]any)
	if r["shared"] != false || len(r["machines"].([]any)) != 1 {
		t.Fatal(v)
	}
	// Local remains fully usable even after remote sharing disabled.
	v = request(t, s, "local-last", "snapshot", map[string]any{})
	raw, _ = json.Marshal(v)
	if !strings.Contains(string(raw), "term_abc") {
		t.Fatal(v)
	}
}
func TestBoundedRemoteSubprocessAndUnsafeRegistry(t *testing.T) {
	ctx := context.Background()
	start := time.Now()
	if _, e := fixedOutput(ctx, 150*time.Millisecond, "/bin/sh", []string{"-c", "sleep 60"}, os.Environ()); e == nil || time.Since(start) > 3*time.Second {
		t.Fatal("timeout failed", e, time.Since(start))
	}
	if _, e := fixedOutput(ctx, 2*time.Second, "/bin/sh", []string{"-c", fmt.Sprintf("head -c %d /dev/zero", maxRemoteOutput+1)}, os.Environ()); !errors.Is(e, errRemoteUnavailable) {
		t.Fatalf("oversize not denied: %v", e)
	}
	h, _, _ := startFixture(t)
	f := createFakeFederation(t, h)
	_ = h.state.setMachineShare(true, "")
	f.set(t, fixtureProfile(), fixtureProfile())
	r := h.fed.list(ctx)
	if len(r.Machines) != 1 || r.Warning == "" {
		t.Fatal("ambiguous profile registry accepted", r)
	}
	// Invalid share state fails closed, no remote profiles are returned.
	if e := os.Chmod(filepath.Join(h.state.path, "machine-sharing.json"), 0644); e != nil {
		t.Fatal(e)
	}
	r = h.fed.list(ctx)
	if r.Shared || len(r.Machines) != 1 {
		t.Fatal("unsafe sharing file accepted")
	}
}
