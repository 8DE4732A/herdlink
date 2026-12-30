package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxMachineProfiles = 64
const profileCacheTTL = time.Second
const machineListTimeout = 4 * time.Second
const remoteReadTimeout = 12 * time.Second
const remoteFirstFrameTimeout = 15 * time.Second
const maxRemoteOutput = 1 << 20

var errRemoteUnavailable = errors.New("remote machine unavailable")
var errRemoteSharingDisabled = errors.New("remote machine sharing disabled")
var errInvalidMachine = errors.New("invalid machine ID")
var sessionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var sshNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
var sshHostPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)

type machineShareState struct {
	Enabled   bool   `json:"enabled"`
	Epoch     string `json:"epoch,omitempty"`
	StateHome string `json:"state_home,omitempty"`
	// This is a local socket pathname only, not a key, credential, or remote URL.
	AgentSocket string `json:"agent_socket,omitempty"`
}

func (d diskState) machineShare() (machineShareState, error) {
	var state machineShareState
	e := readPrivate(filepath.Join(d.path, "machine-sharing.json"), &state)
	if os.IsNotExist(e) {
		return machineShareState{}, nil
	}
	if e != nil {
		return machineShareState{}, e
	}
	if state.Enabled && (!hostPattern.MatchString(state.Epoch) || (state.StateHome != "" && !filepath.IsAbs(state.StateHome))) {
		return machineShareState{}, errRemoteSharingDisabled
	}
	return state, nil
}
func (d diskState) setMachineShare(enabled bool, agent string) error {
	return d.locked(func() error {
		state := machineShareState{Enabled: enabled}
		if enabled {
			epoch, e := randomHex(16)
			if e != nil {
				return e
			}
			state.Epoch = epoch
			// Preserve only the explicitly selected local Herdr state directory,
			// which may differ from a launchd/systemd process environment.
			home := os.Getenv("XDG_STATE_HOME")
			if home != "" {
				if !filepath.IsAbs(home) || strings.IndexFunc(home, unicode.IsControl) >= 0 {
					return errors.New("invalid local XDG_STATE_HOME")
				}
				state.StateHome = home
			}
			if validAgentSocket(agent) {
				state.AgentSocket = agent
			}
		}
		return writePrivate(filepath.Join(d.path, "machine-sharing.json"), state)
	})
}
func validAgentSocket(path string) bool {
	if path == "" || !filepath.IsAbs(path) || len(path) > 4096 {
		return false
	}
	fi, e := os.Stat(path)
	if e != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Getuid())
}

type savedMachine struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Target     string `json:"target"`
	Session    string `json:"session"`
	Enabled    bool   `json:"enabled"`
	shareEpoch string
}
type machineItem struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Kind    string `json:"kind"`
	Enabled bool   `json:"enabled"`
}
type machinesResult struct {
	Machines []machineItem `json:"machines"`
	Shared   bool          `json:"shared"`
	Warning  string        `json:"warning,omitempty"`
}

func machineID(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "local", nil
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", errInvalidMachine
	}
	if s == "local" || hostPattern.MatchString(s) {
		return s, nil
	}
	return "", errInvalidMachine
}
func validLabel(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 128 && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}
func validSession(s string) bool { return sessionPattern.MatchString(s) && s != "." && s != ".." }

// Saved target is a trusted local profile, never a phone argument. Restrict
// it further than the upstream CLI to known OpenSSH alias/user/host/URI forms;
// avoid passing option-like args, passwords, wildcards, shell substitutions,
// or untrusted text to local ProxyCommand token expansion.
type sshTarget struct{ Host, User, Port string }

func parseSSHTarget(s string) (sshTarget, error) {
	var t sshTarget
	if s == "" || len(s) > 1024 || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 || strings.HasPrefix(s, "-") {
		return t, errRemoteUnavailable
	}
	if strings.HasPrefix(s, "ssh://") {
		u, e := url.Parse(s)
		if e != nil || u.Scheme != "ssh" || u.Hostname() == "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") || u.RawPath != "" || (u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") {
			return t, errRemoteUnavailable
		}
		t.Host = u.Hostname()
		t.Port = u.Port()
		if u.User != nil {
			if _, ok := u.User.Password(); ok {
				return t, errRemoteUnavailable
			}
			t.User = u.User.Username()
			if t.User == "" {
				return t, errRemoteUnavailable
			}
		}
	} else {
		// Plain aliases/hosts and user@host (OpenSSH's port syntax in a saved
		// profile is ssh://..., not a colon appended to a bare hostname).
		a := strings.Split(s, "@")
		if len(a) > 2 {
			return t, errRemoteUnavailable
		}
		if len(a) == 2 {
			t.User = a[0]
			if t.User == "" {
				return t, errRemoteUnavailable
			}
			t.Host = a[1]
		} else {
			t.Host = a[0]
		}
		if strings.HasPrefix(t.Host, "[") && strings.HasSuffix(t.Host, "]") {
			t.Host = t.Host[1 : len(t.Host)-1]
		}
	}
	if t.User != "" && !sshNamePattern.MatchString(t.User) {
		return t, errRemoteUnavailable
	}
	if !sshHostPattern.MatchString(t.Host) && net.ParseIP(t.Host) == nil {
		return t, errRemoteUnavailable
	}
	if t.Port != "" {
		n, e := strconv.Atoi(t.Port)
		if e != nil || n < 1 || n > 65535 {
			return t, errRemoteUnavailable
		}
	}
	return t, nil
}

func validSavedMachine(m savedMachine) bool {
	if !hostPattern.MatchString(m.ID) || !validLabel(m.Label) || !validSession(m.Session) {
		return false
	}
	_, e := parseSSHTarget(m.Target)
	return e == nil
}
func sameMachine(a, b savedMachine) bool {
	return a.ID == b.ID && a.Label == b.Label && a.Target == b.Target && a.Session == b.Session && a.Enabled && b.Enabled && a.shareEpoch == b.shareEpoch
}

// Direct subprocesses are confined to the commands constructed by Host.
// Kill our own process group, including any SSH proxy children, on context
// cancellation. Never send a stop command to the remote Herdr daemon.
func ownedCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		e := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(e, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return e
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

type cappedOutput struct {
	buf      bytes.Buffer
	max      int
	cancel   context.CancelFunc
	exceeded bool
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		w.exceeded = true
		w.cancel()
		return 0, errTooLarge
	}
	return w.buf.Write(p)
}
func fixedOutput(ctx context.Context, timeout time.Duration, bin string, args, env []string) ([]byte, error) {
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := ownedCommand(call, bin, args...)
	cmd.Env = env
	out := &cappedOutput{max: maxRemoteOutput, cancel: cancel}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if e := cmd.Run(); e != nil {
		return nil, errRemoteUnavailable
	}
	if out.exceeded {
		return nil, errRemoteUnavailable
	}
	return out.buf.Bytes(), nil
}
func envOverride(base []string, key, value string) []string {
	out := make([]string, 0, len(base)+1)
	prefix := key + "="
	for _, v := range base {
		if !strings.HasPrefix(v, prefix) {
			out = append(out, v)
		}
	}
	if value != "" {
		out = append(out, prefix+value)
	}
	return out
}

type federation struct {
	h          *host
	sshBin     string
	mu         sync.Mutex
	profiles   []savedMachine
	expires    time.Time
	cacheErr   error
	cacheEpoch string
}

func newFederation(h *host) *federation {
	bin := "/usr/bin/ssh"
	if _, e := os.Stat(bin); e != nil {
		if p, e := exec.LookPath("ssh"); e == nil {
			bin = p
		}
	}
	return &federation{h: h, sshBin: bin}
}
func (f *federation) share() (machineShareState, error) {
	return f.h.state.machineShare()
}
func (f *federation) listProfiles(ctx context.Context, force bool) ([]savedMachine, error) {
	share, e := f.share()
	if e != nil || !share.Enabled {
		return nil, errRemoteSharingDisabled
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !force && share.Epoch == f.cacheEpoch && time.Now().Before(f.expires) {
		return f.profiles, f.cacheErr
	}
	// machine list reads the local catalog; it never starts a remote bridge.
	env := envOverride(os.Environ(), "HERDR_SOCKET_PATH", f.h.api.socket)
	env = envOverride(env, "XDG_STATE_HOME", share.StateHome)
	raw, e := fixedOutput(ctx, machineListTimeout, f.h.api.bin, []string{"machine", "list", "--json"}, env)
	var profiles []savedMachine
	if e == nil {
		e = json.Unmarshal(raw, &profiles)
		if e != nil || profiles == nil || len(profiles) > maxMachineProfiles {
			e = errRemoteUnavailable
		}
	}
	if e == nil {
		seen := map[string]bool{}
		for _, m := range profiles {
			if !hostPattern.MatchString(m.ID) || seen[m.ID] {
				e = errRemoteUnavailable
				break
			}
			seen[m.ID] = true
		}
	}
	if e != nil {
		f.profiles = nil
		f.cacheErr = errRemoteUnavailable
	} else {
		f.profiles = profiles
		f.cacheErr = nil
	}
	f.expires = time.Now().Add(profileCacheTTL)
	f.cacheEpoch = share.Epoch
	return f.profiles, f.cacheErr
}
func (f *federation) list(ctx context.Context) machinesResult {
	result := machinesResult{Machines: []machineItem{{ID: "local", Label: "Local", Kind: "local", Enabled: true}}}
	s, e := f.share()
	if e != nil {
		result.Warning = "Saved machine sharing unavailable"
		return result
	}
	result.Shared = s.Enabled
	epoch := s.Epoch
	if !s.Enabled {
		return result
	}
	profiles, e := f.listProfiles(ctx, true)
	if e != nil {
		result.Warning = "Saved machines unavailable"
		return result
	}
	for _, m := range profiles {
		if !m.Enabled {
			continue
		}
		if !validSavedMachine(m) {
			result.Warning = "Some saved machines unavailable"
			continue
		}
		// The public structure never contains target, session, SSH config or paths.
		result.Machines = append(result.Machines, machineItem{ID: m.ID, Label: m.Label, Kind: "remote", Enabled: true})
	}
	// Respect an explicit local disable that happened while reading the catalog.
	if s, e = f.share(); e != nil || !s.Enabled || s.Epoch != epoch {
		return machinesResult{Machines: result.Machines[:1], Shared: false}
	}
	return result
}
func (f *federation) resolve(ctx context.Context, id string) (savedMachine, error) {
	if !hostPattern.MatchString(id) {
		return savedMachine{}, errInvalidMachine
	}
	shared, e := f.share()
	if e != nil || !shared.Enabled {
		return savedMachine{}, errRemoteSharingDisabled
	}
	profiles, e := f.listProfiles(ctx, false)
	if e != nil {
		return savedMachine{}, errRemoteUnavailable
	}
	fresh, e := f.share()
	if e != nil || !fresh.Enabled || fresh.Epoch != shared.Epoch {
		return savedMachine{}, errRemoteSharingDisabled
	}
	for _, m := range profiles {
		if m.ID == id && m.Enabled && validSavedMachine(m) {
			m.shareEpoch = shared.Epoch
			return m, nil
		}
	}
	return savedMachine{}, errRemoteUnavailable
}
func (f *federation) current(ctx context.Context, m savedMachine) bool {
	fresh, e := f.resolve(ctx, m.ID)
	return e == nil && sameMachine(fresh, m)
}

// The shell accepts only fixed commands and validated IDs/session/parameters.
// Every argv token is quoted individually so OpenSSH cannot flatten it as
// another shell command. PATH adds the usual Herdr install locations; it
// never installs a binary or restarts a daemon.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

const remoteScript = `unset HERDR_SOCKET_PATH HERDR_SESSION HERDR_ENV HERDR_PANE_ID HERDR_TAB_ID HERDR_WORKSPACE_ID
PATH="${PATH:-/usr/bin:/bin}:$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin"
export PATH
exec herdr "$@"`

func remoteCommand(session string, args ...string) string {
	// /bin/sh is explicit for fish/zsh/bash login shells.
	vals := []string{"/bin/sh", "-c", remoteScript, "herdlink", "--session", session}
	vals = append(vals, args...)
	for i := range vals {
		vals[i] = shellQuote(vals[i])
	}
	return strings.Join(vals, " ")
}
func sshArguments(m savedMachine, remote string) ([]string, error) {
	t, e := parseSSHTarget(m.Target)
	if e != nil || !validSession(m.Session) {
		return nil, errRemoteUnavailable
	}
	args := []string{"-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "Tunnel=no", "-o", "RequestTTY=no", "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none", "-o", "ControlMaster=no", "-o", "ControlPersist=no", "-o", "ForkAfterAuthentication=no"}
	if t.User != "" {
		args = append(args, "-l", t.User)
	}
	if t.Port != "" {
		args = append(args, "-p", t.Port)
	}
	return append(args, "--", t.Host, remote), nil
}
func (f *federation) sshEnv() []string {
	env := os.Environ()
	sock := os.Getenv("SSH_AUTH_SOCK")
	if s, e := f.share(); e == nil && s.Enabled && validAgentSocket(s.AgentSocket) {
		sock = s.AgentSocket
	}
	if !validAgentSocket(sock) {
		sock = ""
	}
	return envOverride(env, "SSH_AUTH_SOCK", sock)
}
func (f *federation) command(ctx context.Context, m savedMachine, remote string) ([]byte, error) {
	if !f.current(ctx, m) {
		return nil, errRemoteUnavailable
	}
	args, e := sshArguments(m, remote)
	if e != nil {
		return nil, e
	}
	return fixedOutput(ctx, remoteReadTimeout, f.sshBin, args, f.sshEnv())
}
func (f *federation) snapshot(ctx context.Context, m savedMachine) (json.RawMessage, error) {
	out, e := f.command(ctx, m, remoteCommand(m.Session, "api", "snapshot"))
	if e != nil {
		return nil, e
	}
	var response localResponse
	if json.Unmarshal(out, &response) != nil || response.Error != nil || len(response.Result) == 0 {
		return nil, errRemoteUnavailable
	}
	var result struct {
		Type     string          `json:"type"`
		Snapshot json.RawMessage `json:"snapshot"`
	}
	if json.Unmarshal(response.Result, &result) != nil || result.Type != "session_snapshot" || len(result.Snapshot) == 0 {
		return nil, errRemoteUnavailable
	}
	if !f.current(ctx, m) {
		return nil, errRemoteUnavailable
	}
	return response.Result, nil
}
func (f *federation) resolvePane(ctx context.Context, m savedMachine, pane string) (paneInfo, error) {
	if !panePattern.MatchString(pane) || len(pane) > 128 {
		return paneInfo{}, errors.New("invalid pane ID")
	}
	raw, e := f.snapshot(ctx, m)
	if e != nil {
		return paneInfo{}, e
	}
	s, e := snapshotData(raw)
	if e != nil {
		return paneInfo{}, errRemoteUnavailable
	}
	for _, p := range s.Panes {
		if p.PaneID == pane && len(p.TerminalID) <= 128 && termPattern.MatchString(p.TerminalID) {
			return p, nil
		}
	}
	return paneInfo{}, errors.New("remote pane not found")
}
func (f *federation) read(ctx context.Context, m savedMachine, pane, source string, lines int) (any, error) {
	out, e := f.command(ctx, m, remoteCommand(m.Session, "pane", "read", pane, "--source", source, "--lines", strconv.Itoa(lines), "--format", "text"))
	if e != nil {
		return nil, e
	}
	if !utf8.Valid(out) || !f.current(ctx, m) {
		return nil, errRemoteUnavailable
	}
	// CLI prints only text; wrap into the same shape as local pane.read.
	return map[string]any{"type": "pane_read", "read": map[string]any{"text": string(out), "source": source, "format": "text", "pane_id": pane}}, nil
}
func (f *federation) terminal(ctx context.Context, m savedMachine, terminalID, mode string, cols, rows int) (*exec.Cmd, io.ReadCloser, io.WriteCloser, error) {
	if !termPattern.MatchString(terminalID) || len(terminalID) > 128 || !validSize(cols, rows) || (mode != "observe" && mode != "control") {
		return nil, nil, nil, errRemoteUnavailable
	}
	if !f.current(ctx, m) {
		return nil, nil, nil, errRemoteUnavailable
	}
	command := []string{"terminal", "session", mode, terminalID, "--cols", fmt.Sprint(cols), "--rows", fmt.Sprint(rows)}
	if mode == "control" {
		command = append(command, "--takeover")
	}
	args, e := sshArguments(m, remoteCommand(m.Session, command...))
	if e != nil {
		return nil, nil, nil, e
	}
	cmd := ownedCommand(ctx, f.sshBin, args...)
	cmd.Env = f.sshEnv()
	cmd.Stderr = io.Discard
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, nil, nil, errRemoteUnavailable
	}
	var input io.WriteCloser
	if mode == "control" {
		input, e = cmd.StdinPipe()
		if e != nil {
			out.Close()
			return nil, nil, nil, errRemoteUnavailable
		}
	}
	if e = cmd.Start(); e != nil {
		out.Close()
		if input != nil {
			input.Close()
		}
		return nil, nil, nil, errRemoteUnavailable
	}
	return cmd, out, input, nil
}
