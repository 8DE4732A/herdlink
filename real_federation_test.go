//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Opt-in CI smoke: use an isolated real Herdr named session, real OpenSSH
// loopback server and actual upstream machine catalog/list command. No user
// SSH config, remote daemon, or real saved profiles are touched.
func TestRealFederation(t *testing.T) {
	bin := os.Getenv("HERDLINK_REAL_HERDR")
	if bin == "" || os.Getenv("HERDLINK_REAL_SSH") != "1" {
		t.Skip("requires pinned Herdr and ephemeral CI loopback sshd")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run real federation fixture as the unprivileged CI runner")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// Keep socket paths short enough for AF_UNIX.
	dir, e := os.MkdirTemp("/tmp", "hlfed.")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	remoteCfg := filepath.Join(dir, "rc")
	remoteState := filepath.Join(dir, "rs")
	localState := filepath.Join(dir, "ls")
	localCfg := filepath.Join(dir, "lc")
	binDir := filepath.Join(dir, "bin")
	for _, d := range []string{remoteCfg, remoteState, localState, localCfg, binDir} {
		if e = os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.Symlink(bin, filepath.Join(binDir, "herdr")); e != nil {
		t.Fatal(e)
	}
	session := "federation-smoke"
	remoteEnv := envOverride(os.Environ(), "XDG_CONFIG_HOME", remoteCfg)
	remoteEnv = envOverride(remoteEnv, "XDG_STATE_HOME", remoteState)
	remoteEnv = envOverride(remoteEnv, "HERDR_SOCKET_PATH", "")
	remoteEnv = envOverride(remoteEnv, "HERDR_SESSION", "")
	remoteEnv = envOverride(remoteEnv, "TERM", "xterm-256color")
	remoteEnv = envOverride(remoteEnv, "PATH", binDir+":/usr/bin:/bin")
	runRemote := func(ctx context.Context, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, bin, append([]string{"--session", session}, args...)...)
		cmd.Env = remoteEnv
		return cmd.CombinedOutput()
	}
	server := ownedCommand(ctx, bin, "--session", session, "server")
	server.Env = remoteEnv
	server.Stdout = io.Discard
	server.Stderr = io.Discard
	if e = server.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		stopCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = runRemote(stopCtx, "server", "stop")
		stop()
		cancel()
		_ = server.Wait()
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, e = runRemote(ctx, "api", "snapshot"); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("isolated remote Herdr failed to start:", e)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if out, e := runRemote(ctx, "workspace", "create", "--cwd", dir, "--label", "Remote SSH fixture"); e != nil {
		t.Fatalf("remote workspace: %v %s", e, out)
	}
	// Use isolated keys + known_hosts; never alter the runner's existing SSH
	// authorization or global SSH config. Test listener is loopback-only.
	for _, name := range []string{"host_key", "client_key"} {
		if out, e := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, name)).CombinedOutput(); e != nil {
			t.Fatalf("fixture keygen: %v %s", e, out)
		}
	}
	clientPub, e := os.ReadFile(filepath.Join(dir, "client_key.pub"))
	if e != nil {
		t.Fatal(e)
	}
	auth := filepath.Join(dir, "authorized_keys")
	if e = os.WriteFile(auth, clientPub, 0600); e != nil {
		t.Fatal(e)
	}
	hostPub, e := os.ReadFile(filepath.Join(dir, "host_key.pub"))
	if e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	known := filepath.Join(dir, "known_hosts")
	pub := strings.Fields(string(hostPub))
	if len(pub) < 2 {
		t.Fatal("fixture host key malformed")
	}
	if e = os.WriteFile(known, []byte(fmt.Sprintf("[127.0.0.1]:%d %s %s\n", port, pub[0], pub[1])), 0600); e != nil {
		t.Fatal(e)
	}
	runner, e := user.Current()
	if e != nil || !sshNamePattern.MatchString(runner.Username) {
		t.Fatal("invalid CI user")
	}
	// Deliberately inject stale Herdr env on the remote login; the production
	// fixed script must unset it and explicitly select the saved named session.
	wrapper := filepath.Join(dir, "remote-shell")
	wrapperText := "#!/bin/sh\nexport XDG_CONFIG_HOME=" + shellQuote(remoteCfg) + " XDG_STATE_HOME=" + shellQuote(remoteState) + "\nexport PATH=" + shellQuote(binDir) + ":/usr/bin:/bin\nexport TERM=xterm-256color HERDR_SOCKET_PATH=/fixture-wrong.sock HERDR_SESSION=wrong\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n"
	if e = os.WriteFile(wrapper, []byte(wrapperText), 0700); e != nil {
		t.Fatal(e)
	}
	sshdConfig := filepath.Join(dir, "sshd_config")
	pidFile := filepath.Join(dir, "sshd.pid")
	logFile := filepath.Join(dir, "sshd.log")
	configText := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nAllowUsers %s\nPubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nPermitTTY no\nAllowAgentForwarding no\nAllowTcpForwarding no\nX11Forwarding no\nUsePAM yes\nStrictModes no\nForceCommand %s\nLogLevel ERROR\n", port, filepath.Join(dir, "host_key"), auth, pidFile, runner.Username, wrapper)
	if e = os.WriteFile(sshdConfig, []byte(configText), 0600); e != nil {
		t.Fatal(e)
	}
	if out, e := exec.CommandContext(ctx, "sudo", "-n", "mkdir", "-p", "/run/sshd").CombinedOutput(); e != nil {
		t.Fatalf("fixture sshd runtime dir: %v %s", e, out)
	}
	if out, e := exec.CommandContext(ctx, "sudo", "-n", "/usr/sbin/sshd", "-f", sshdConfig, "-E", logFile).CombinedOutput(); e != nil {
		t.Fatalf("fixture sshd startup: %v %s", e, out)
	}
	defer func() {
		if b, e := os.ReadFile(pidFile); e == nil {
			if pid, e := strconv.Atoi(strings.TrimSpace(string(b))); e == nil && pid > 1 {
				_ = exec.Command("sudo", "-n", "kill", strconv.Itoa(pid)).Run()
			}
		}
	}()
	sshCfg := filepath.Join(dir, "ssh_config")
	sshCfgText := fmt.Sprintf("Host hl-fixture\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentityFile %s\n  UserKnownHostsFile %s\n  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n", port, runner.Username, filepath.Join(dir, "client_key"), known)
	if e = os.WriteFile(sshCfg, []byte(sshCfgText), 0600); e != nil {
		t.Fatal(e)
	}
	localSSH := filepath.Join(dir, "ssh-wrapper")
	if e = os.WriteFile(localSSH, []byte("#!/bin/sh\nexec /usr/bin/ssh -F "+shellQuote(sshCfg)+" \"$@\"\n"), 0700); e != nil {
		t.Fatal(e)
	}
	// Create the exact v0.9.5 saved catalog schema. Use the real Herdr machine
	// list CLI, not a fake API, to enumerate it. No upstream machine-add/bootstrap.
	t.Setenv("XDG_STATE_HOME", localState)
	t.Setenv("XDG_CONFIG_HOME", localCfg)
	id := strings.Repeat("ab", 16)
	catalog := map[string]any{"version": 1, "ssh": []savedMachine{{ID: id, Label: "Real SSH fixture", Target: "hl-fixture", Session: session, Enabled: true}}}
	catalogDir := filepath.Join(localState, "herdr", "client")
	if e = os.MkdirAll(catalogDir, 0700); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(catalog)
	if e = os.WriteFile(filepath.Join(catalogDir, "endpoints.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	h, e := newHost(config{HerdrBin: bin, Socket: filepath.Join(dir, "deliberately-missing-local.sock")}, stateFor(t))
	if e != nil {
		t.Fatal(e)
	}
	h.fed.sshBin = localSSH
	if e = h.state.setMachineShare(true, ""); e != nil {
		t.Fatal(e)
	}
	list := h.fed.list(ctx)
	if !list.Shared || len(list.Machines) != 2 || list.Machines[1].ID != id {
		t.Fatalf("upstream machine catalog/list not available: %v", list)
	}
	m, e := h.fed.resolve(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	snap, e := h.fed.snapshot(ctx, m)
	if e != nil {
		t.Fatal("real SSH remote snapshot failed:", e)
	}
	panes, e := snapshotData(snap)
	if e != nil || len(panes.Panes) == 0 {
		t.Fatal("real remote no panes", e)
	}
	pane := panes.Panes[len(panes.Panes)-1]
	if pane.TerminalID == "" {
		t.Fatal("remote terminal missing")
	}
	actual, e := h.fed.resolvePane(ctx, m, pane.PaneID)
	if e != nil || actual.TerminalID != pane.TerminalID {
		t.Fatal("remote pane resolution failed", e)
	}
	streamCtx, stopStream := context.WithCancel(ctx)
	defer stopStream()
	cmd, out, in, e := h.fed.terminal(streamCtx, m, actual.TerminalID, "control", 80, 24)
	if e != nil {
		t.Fatal("remote terminal launch failed", e)
	}
	defer func() { stopStream(); out.Close(); in.Close(); _ = cmd.Wait() }()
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
	case <-time.After(8 * time.Second):
		t.Fatal("actual SSH controller produced no frames")
	}
	if e = json.NewEncoder(in).Encode(map[string]string{"type": "terminal.input", "bytes": b64([]byte("printf '%s%s\\n' HERD LINK_FED_SMOKE\n"))}); e != nil {
		t.Fatal(e)
	}
	deadline = time.Now().Add(8 * time.Second)
	for {
		v, e := h.fed.read(ctx, m, pane.PaneID, "recent", 30)
		b, _ := json.Marshal(v)
		if e == nil && strings.Contains(string(b), "HERDLINK_FED_SMOKE") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("real SSH terminal command did not reach remote Herdr: %v", e)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if e = json.NewEncoder(in).Encode(map[string]string{"type": "terminal.release"}); e != nil {
		t.Fatal(e)
	}
	stopStream()
	if _, e = h.fed.snapshot(ctx, m); e != nil {
		t.Fatal("remote Herdr stopped on detach", e)
	}
}
