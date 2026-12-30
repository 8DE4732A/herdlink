package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The tray runs the very same Host in-process. No service or startup hook is
// registered; ownership ends when the app quits. The persisted Enabled bit
// stays false, so old plugin ensure hooks cannot silently start a second Host.
type desktop struct {
	mu           sync.Mutex
	loc          locations
	cfg          config
	configured   bool
	active       *host
	cancel       context.CancelFunc
	done         chan struct{}
	lastError    string
	stopping     bool
	closed       bool
	newBridge    func(config, diskState) (*host, error)
	stopLegacy   func(locations) error
	legacyLoaded func(locations) bool
}

type desktopStatus struct {
	State                                              string
	Configured, Running, Legacy, Share, ShareSupported bool
	Relay, Name, Socket, Herdr, Error                  string
	Phones, Viewers, Controllers                       int32
	Devices                                            []desktopDevice
}
type desktopDevice struct{ ID, Name, Added string }
type desktopSettings struct {
	Relay, Token, Name, Herdr string
	Share                     bool
}

func findHerdr() string {
	if p, e := exec.LookPath("herdr"); e == nil {
		if a, e := filepath.Abs(p); e == nil {
			return a
		}
	}
	home, _ := os.UserHomeDir()
	var p []string
	if runtime.GOOS == "windows" {
		p = []string{filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "Herdr", "bin", "herdr.exe"), filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "Herdr", "current", "herdr.exe"), filepath.Join(home, ".herdr", "packages", "standalone", "current", "herdr.exe"), filepath.Join(os.Getenv("LOCALAPPDATA"), "herdr", "bin", "herdr.exe"), filepath.Join(os.Getenv("LOCALAPPDATA"), "herdr", "current", "herdr.exe")}
	} else {
		p = []string{"/opt/homebrew/bin/herdr", "/usr/local/bin/herdr", filepath.Join(home, ".local", "bin", "herdr"), filepath.Join(home, ".cargo", "bin", "herdr")}
	}
	for _, a := range p {
		if fi, e := os.Stat(a); e == nil && fi.Mode().IsRegular() {
			return a
		}
	}
	return ""
}
func desktopPaths() (locations, error) {
	l, e := paths()
	if e != nil {
		return l, e
	}
	if l.herdr == "" {
		l.herdr = findHerdr()
	}
	if os.Getenv("HERDR_PLUGIN_CONFIG_DIR") != "" || os.Getenv("HERDR_PLUGIN_STATE_DIR") != "" {
		return l, nil
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return l, e
	}
	hash := sha256.Sum256([]byte(l.socket))
	id := hex.EncodeToString(hash[:8])
	plugin := l
	plugin.config = filepath.Join(herdrRoot(home, false), "plugins", "config", "herdlink", id, "config.json")
	plugin.state = filepath.Join(herdrRoot(home, true), "plugins", "herdlink", id)
	exists := func(p string) bool { _, e := os.Lstat(p); return e == nil || !os.IsNotExist(e) }
	old := exists(l.config) || exists(filepath.Join(l.state, "identity.json"))
	installed := exists(plugin.config) || exists(filepath.Join(plugin.state, "identity.json"))
	if installed && old {
		return l, errors.New("multiple HerdLink identities found; launch tray from chosen plugin environment (HERDR_PLUGIN_CONFIG_DIR/HERDR_PLUGIN_STATE_DIR)")
	}
	if installed {
		return plugin, nil
	}
	return l, nil
}
func uidString() string { return strconv.Itoa(os.Getuid()) }
func legacyLoaded(l locations) bool {
	if runtime.GOOS == "darwin" {
		file, e := serviceFile(l)
		if e == nil {
			if _, e = os.Lstat(file); e == nil {
				return true
			}
		}
		return quiet("launchctl", "print", "gui/"+uidString()+"/"+l.svc)
	}
	if runtime.GOOS == "linux" {
		return quiet("systemctl", "--user", "is-active", "--quiet", l.svc+".service")
	}
	return false
}
func desktopStopLegacy(l locations) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return stopService(l)
}
func newDesktop(l locations) (*desktop, error) {
	d := &desktop{loc: l, newBridge: newHost, stopLegacy: desktopStopLegacy, legacyLoaded: legacyLoaded}
	c := config{Socket: l.socket, HerdrBin: l.herdr}
	c.HostName, _ = os.Hostname()
	if e := readPrivate(l.config, &c); e != nil && !os.IsNotExist(e) {
		return nil, errors.New("cannot read existing private HerdLink configuration")
	}
	if c.RelayURL != "" {
		d.configured = true
	}
	d.cfg = c
	return d, nil
}
func (d *desktop) legacy() bool {
	return (d.configured && !d.cfg.DesktopManaged && (d.cfg.Enabled || d.cfg.PluginManaged)) || d.legacyLoaded(d.loc)
}
func (d *desktop) status() desktopStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := desktopStatus{State: "Disabled", Configured: d.configured, Relay: d.cfg.RelayURL, Name: d.cfg.HostName, Socket: d.cfg.Socket, Herdr: d.cfg.HerdrBin, Error: d.lastError, ShareSupported: machineSharingSupported()}
	s.Legacy = d.legacy()
	if s.Legacy {
		s.State = "Existing bridge — migrate"
	}
	if d.active != nil {
		s.Running = true
		s.State = "Connecting"
		if d.active.failed.Load() {
			s.State = "Error — retrying"
		}
		if d.active.online.Load() {
			s.State = "Online"
		}
		if d.stopping {
			s.State = "Stopping"
		}
		s.Phones = d.active.peers.Load()
		s.Viewers = d.active.viewers.Load()
		s.Controllers = d.active.controllers.Load()
	}
	if d.lastError != "" && d.active == nil && !s.Legacy {
		s.State = "Error"
	}
	st := diskState{d.loc.state}
	share, _ := st.machineShare()
	s.Share = share.Enabled
	t, e := st.trust()
	if e == nil {
		for id, v := range t.Devices {
			s.Devices = append(s.Devices, desktopDevice{ID: id, Name: v.Name, Added: v.Added.Local().Format("2006-01-02 15:04")})
		}
	}
	sort.Slice(s.Devices, func(i, j int) bool { return s.Devices[i].ID < s.Devices[j].ID })
	return s
}

// Explicit one-way migration. Disable old plugin autostart before booting its
// launchd service out. Stable key/trust/config paths are left in place.
func (d *desktop) migrate() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.active != nil {
		return errors.New("stop remote access first")
	}
	if !d.configured {
		return errors.New("configure HerdLink first")
	}
	c := d.cfg
	c.Enabled = false
	c.DesktopManaged = true
	c.PluginManaged = false
	if e := writePrivate(d.loc.config, c); e != nil {
		return errors.New("cannot save migration")
	}
	d.cfg = c
	_ = diskState{d.loc.state}.clearPair()
	if e := d.stopLegacy(d.loc); e != nil {
		d.lastError = "Could not stop previous HerdLink service; stop it manually."
		return errors.New(d.lastError)
	}
	d.lastError = ""
	return nil
}
func (d *desktop) settings(v desktopSettings) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.active != nil {
		return errors.New("stop remote access before editing settings")
	}
	if d.legacy() {
		return errors.New("migrate the existing bridge first")
	}
	c := d.cfg
	c.RelayURL = strings.TrimSuffix(strings.TrimSpace(v.Relay), "/")
	c.HostName = strings.TrimSpace(v.Name)
	c.HerdrBin = strings.TrimSpace(v.Herdr)
	if v.Token != "" {
		c.RelayToken = strings.TrimSpace(v.Token)
	}
	c.Enabled = false
	c.PluginManaged = false
	c.DesktopManaged = true
	if !validLabel(c.HostName) {
		return errors.New("host name must be 1–128 bytes")
	}
	if e := validateConfig(c); e != nil {
		return e
	}
	if f, e := os.Stat(c.HerdrBin); e != nil || !f.Mode().IsRegular() {
		return errors.New("select the absolute Herdr executable path")
	}
	if v.Share && !machineSharingSupported() {
		return errors.New("sharing saved SSH machines is not supported on Windows yet")
	}
	st := diskState{d.loc.state}
	share, e := st.machineShare()
	if e != nil {
		return errors.New("cannot read machine sharing state")
	}
	if share.Enabled != v.Share {
		if e = st.setMachineShare(v.Share, os.Getenv("SSH_AUTH_SOCK")); e != nil {
			return errors.New("cannot update machine sharing")
		}
	}
	if e = writePrivate(d.loc.config, c); e != nil {
		return errors.New("cannot save private settings")
	}
	_ = st.clearPair()
	d.cfg = c
	d.configured = true
	d.lastError = ""
	return nil
}
func (d *desktop) start() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.stopping {
		return errors.New("HerdLink is stopping")
	}
	if d.active != nil {
		return nil
	}
	if !d.configured {
		return errors.New("configure relay and Herdr first")
	}
	if d.legacy() {
		return errors.New("migrate the existing bridge first")
	}
	c := d.cfg
	c.Enabled = true
	c.PluginManaged = false
	if e := validateConfig(c); e != nil {
		return e
	}
	st := diskState{d.loc.state}
	unlock, e := st.bridgeLock()
	if e != nil {
		return errors.New("another bridge already uses this identity")
	}
	h, e := d.newBridge(c, st)
	if e != nil {
		unlock()
		return errors.New("cannot initialize private host identity")
	}
	// Verify Herdr is running. Do not start it or restart a session.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	_, e = h.api.snapshot(ctx)
	cancel()
	if e != nil {
		unlock()
		d.lastError = "Herdr is not running or unavailable at the configured socket."
		return errors.New(d.lastError)
	}
	if e = st.clearPair(); e != nil {
		unlock()
		return errors.New("cannot clear previous pairing token")
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.active = h
	d.cancel = stop
	d.done = done
	d.lastError = ""
	go func() {
		err := h.runLocked(ctx)
		_ = st.clearPair()
		unlock()
		d.mu.Lock()
		d.active = nil
		d.stopping = false
		d.cancel = nil
		d.done = nil
		if err != nil {
			d.lastError = "Bridge stopped unexpectedly"
		}
		close(done)
		d.mu.Unlock()
	}()
	return nil
}
func (d *desktop) stop() error {
	d.mu.Lock()
	if d.active == nil {
		d.mu.Unlock()
		return nil
	}
	d.stopping = true
	d.cancel()
	done := d.done
	d.mu.Unlock()
	<-done
	return nil
}
func (d *desktop) quit() { d.mu.Lock(); d.closed = true; d.mu.Unlock(); _ = d.stop() }
func (d *desktop) pair() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active == nil || d.stopping || !d.active.online.Load() {
		return "", errors.New("start remote access and wait until Online")
	}
	p, e := d.active.pair()
	if e != nil {
		return "", errors.New("cannot issue pairing token")
	}
	b, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	return "herdlink://pair?data=" + base64.RawURLEncoding.EncodeToString(b), nil
}
func (d *desktop) revoke(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.legacy() {
		return errors.New("migrate the existing bridge first")
	}
	if d.closed {
		return errors.New("HerdLink is closing")
	}
	return diskState{d.loc.state}.revoke(id)
}
