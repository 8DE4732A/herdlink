package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func makeDesktop(t *testing.T) (*desktop, *relay, string) {
	t.Helper()
	r := newRelay(testToken)
	srv := httptest.NewServer(r)
	t.Cleanup(func() { r.close(); srv.Close() })
	base := "ws" + strings.TrimPrefix(srv.URL, "http")
	dir := t.TempDir()
	l := locations{state: filepath.Join(dir, "state"), config: filepath.Join(dir, "config", "config.json"), socket: filepath.Join(dir, "mock.sock"), svc: "test"}
	exe, _ := os.Executable()
	l.herdr = exe
	d, e := newDesktop(l)
	if e != nil {
		t.Fatal(e)
	}
	d.legacyLoaded = func(locations) bool { return false }
	d.stopLegacy = func(locations) error { return nil }
	api, _ := fakeAPI(t)
	d.newBridge = func(c config, s diskState) (*host, error) {
		h, e := newHost(c, s)
		if e == nil {
			h.api = api
		}
		return h, e
	}
	t.Cleanup(d.quit)
	return d, r, base
}
func awaitState(t *testing.T, d *desktop, want func(desktopStatus) bool) {
	t.Helper()
	deadline := time.Now().Add(7 * time.Second)
	for time.Now().Before(deadline) {
		if want(d.status()) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("desktop state did not converge: %+v", d.status())
}
func decodePair(t *testing.T, link string) pairInfo {
	t.Helper()
	s := strings.TrimPrefix(link, "herdlink://pair?data=")
	b, e := base64.RawURLEncoding.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	var p pairInfo
	if e = json.Unmarshal(b, &p); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestDesktopLifecycle(t *testing.T) {
	d, _, base := makeDesktop(t)
	if d.status().Running {
		t.Fatal("auto started")
	}
	if _, e := d.pair(); e == nil {
		t.Fatal("pair while disabled")
	}
	if e := d.settings(desktopSettings{Relay: base, Name: "Desk", Token: testToken, Herdr: d.loc.herdr}); e != nil {
		t.Fatal(e)
	}
	var c config
	if e := readPrivate(d.loc.config, &c); e != nil || c.Enabled || !c.DesktopManaged {
		t.Fatal("desktop persists autostart")
	}
	if e := d.start(); e != nil {
		t.Fatal(e)
	}
	awaitState(t, d, func(s desktopStatus) bool { return s.State == "Online" })
	if _, e := diskStateBridgeLock(d.loc.state); e == nil {
		t.Fatal("second bridge accepted")
	}
	if e := d.settings(desktopSettings{}); e == nil {
		t.Fatal("changed config while running")
	}
	link, e := d.pair()
	if e != nil {
		t.Fatal(e)
	}
	p := decodePair(t, link)
	phone := keyFor(t)
	s, e := connectPeer(t, d.active, base, phone, d.active.key.Public)
	if e != nil {
		t.Fatal(e)
	}
	authenticate(t, s, p.PairToken)
	awaitState(t, d, func(s desktopStatus) bool { return s.Phones == 1 && len(s.Devices) == 1 })
	if e = d.revoke(b64(phone.Public)); e != nil {
		t.Fatal(e)
	}
	awaitState(t, d, func(s desktopStatus) bool { return s.Phones == 0 && len(s.Devices) == 0 })
	if e = d.stop(); e != nil {
		t.Fatal(e)
	}
	if d.status().Running {
		t.Fatal("still running after stop")
	}
	if e = d.start(); e != nil {
		t.Fatal(e)
	}
	awaitState(t, d, func(s desktopStatus) bool { return s.State == "Online" })
	p2, e := d.pair()
	if e != nil {
		t.Fatal(e)
	}
	if decodePair(t, p2).HostID != p.HostID {
		t.Fatal("host identity changed")
	}
	d.quit()
	if d.status().Running {
		t.Fatal("quit did not stop")
	}
	if e = d.start(); e == nil {
		t.Fatal("start after quit")
	}
}
func diskStateBridgeLock(path string) (func(), error) { return diskState{path}.bridgeLock() }
func TestDesktopSettingsAndMigration(t *testing.T) {
	d, _, base := makeDesktop(t)
	c := config{RelayURL: base, RelayToken: testToken, HostName: "Existing", HerdrBin: d.loc.herdr, Socket: d.loc.socket, Enabled: true, PluginManaged: true}
	if e := writePrivate(d.loc.config, c); e != nil {
		t.Fatal(e)
	}
	key, e := (diskState{d.loc.state}).key()
	if e != nil {
		t.Fatal(e)
	}
	d.cfg = c
	d.configured = true
	calls := 0
	d.stopLegacy = func(locations) error { calls++; return nil }
	if !d.status().Legacy || calls != 0 {
		t.Fatal("migration was automatic")
	}
	if e = d.start(); e == nil {
		t.Fatal("duplicate plugin bridge started")
	}
	if e = d.migrate(); e != nil || calls != 1 {
		t.Fatal(e)
	}
	key2, e := (diskState{d.loc.state}).key()
	if e != nil || b64(key.Public) != b64(key2.Public) {
		t.Fatal("migration lost identity")
	}
	if e = d.settings(desktopSettings{Relay: base, Name: "Changed", Herdr: d.loc.herdr, Share: machineSharingSupported()}); e != nil {
		t.Fatal(e)
	}
	if d.cfg.RelayToken != testToken || d.cfg.Enabled || !d.cfg.DesktopManaged {
		t.Fatal("settings invalid")
	}
	if d.status().Share != machineSharingSupported() {
		t.Fatal("sharing did not follow explicit setting")
	}
	if e = d.settings(desktopSettings{Relay: base, Name: "Changed", Herdr: d.loc.herdr}); e != nil {
		t.Fatal(e)
	}
	if d.status().Share {
		t.Fatal("sharing did not disable")
	}
}
func TestDesktopHTTPProtection(t *testing.T) {
	d, _, base := makeDesktop(t)
	u, e := newDesktopUI(d)
	if e != nil {
		t.Fatal(e)
	}
	defer u.close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Timeout: 7 * time.Second, Jar: jar}
	query := func(method, raw, origin, host string, v url.Values) (int, string, http.Header) {
		t.Helper()
		body := strings.NewReader(v.Encode())
		req, e := http.NewRequest(method, raw, body)
		if e != nil {
			t.Fatal(e)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if host != "" {
			req.Host = host
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		return res.StatusCode, string(b), res.Header
	}
	if n, _, _ := query("GET", u.origin+"/", "", "", nil); n != 404 {
		t.Fatal(n)
	}
	if n, _, _ := query("GET", u.url(), "", "evil.example", nil); n != 404 {
		t.Fatal(n)
	}
	if n, _, _ := query("GET", u.url(), "", "", nil); n != 404 {
		t.Fatal("settings without session", n)
	}
	expired, e := u.launchURL("")
	if e != nil {
		t.Fatal(e)
	}
	u.mu.Lock()
	u.launchExpiry = time.Now().Add(-time.Second)
	u.mu.Unlock()
	if n, _, _ := query("GET", expired, "", "", nil); n != 404 {
		t.Fatal("expired launch token", n)
	}
	launch, e := u.launchURL("")
	if e != nil {
		t.Fatal(e)
	}
	if n, _, _ := query("POST", launch, u.origin, "", nil); n != 404 {
		t.Fatal("POST launch", n)
	}
	if n, _, _ := query("GET", launch, "https://evil.example", "", nil); n != 404 {
		t.Fatal("cross-origin launch", n)
	}
	if n, _, _ := query("GET", launch, "", "", nil); n != 200 {
		t.Fatal("valid launch", n)
	}
	if n, _, _ := query("GET", launch, "", "", nil); n != 404 {
		t.Fatal("launch replay", n)
	}
	form := url.Values{"csrf": {u.token}, "action": {"save"}, "relay": {base}, "token": {testToken}, "name": {"<script>evil</script>"}, "herdr": {d.loc.herdr}}
	for _, origin := range []string{"", "https://evil.example", "null"} {
		if n, body, hdr := query("POST", u.url(), origin, "", form); n != 403 || !strings.Contains(body, "Request rejected") || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") || hdr.Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("origin", origin, n)
		}
	}
	form.Set("csrf", "wrong")
	if n, _, _ := query("POST", u.url(), u.origin, "", form); n != 403 {
		t.Fatal(n)
	}
	form.Set("csrf", u.token)
	n, b, h := query("POST", u.url(), u.origin, "", form)
	if n != 200 || !d.status().Configured || strings.Contains(b, testToken) || strings.Contains(b, "<script>evil</script>") || h.Get("Cache-Control") != "no-store" || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("unsafe settings response", n)
	}
	if h.Get("Referrer-Policy") != "same-origin" {
		t.Fatal("authenticated HTML must preserve same-origin POST Origin")
	}
	if h.Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP")
	}
	form = url.Values{"csrf": {u.token}, "action": {"start"}}
	if n, _, _ := query("POST", u.url(), u.origin, "", form); n != 200 {
		t.Fatal(n)
	}
	awaitState(t, d, func(s desktopStatus) bool { return s.State == "Online" })
	form.Set("action", "pair")
	if n, b, _ := query("POST", u.url(), u.origin, "", form); n != 200 || !strings.Contains(b, "data:image/png;base64,") || !strings.Contains(b, "herdlink://pair?data=") {
		t.Fatal("pair page", strconv.Itoa(n), strings.Contains(b, "data:image/png;base64,"))
	}
	if n, b, _ := query("GET", u.url(), "", "", nil); n != 200 || strings.Contains(b, "herdlink://pair?data=") {
		t.Fatal("GET leaked pair")
	}
	// No cross-origin shutdown can stop a running bridge.
	form.Set("action", "stop")
	if n, _, _ := query("POST", u.url(), "https://evil.example", "", form); n != 403 || !d.status().Running {
		t.Fatal("CSRF stopped bridge")
	}
	if n, _, _ := query("POST", u.url(), u.origin, "", form); n != 200 || d.status().Running {
		t.Fatal("stop failed")
	}
}
func TestDesktopDialCancel(t *testing.T) {
	d, _, base := makeDesktop(t)
	_ = base
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e := dialWSContext(ctx, "ws://127.0.0.1:9", "/v1/host", testToken, url.Values{"host_id": {strings.Repeat("1", 32)}})
	if e == nil {
		t.Fatal("cancelled dial succeeded")
	}
	d.quit()
}

// This fixture is opt-in because it starts a real Playwright browser. Unlike
// httptest's synthetic POSTs, the browser computes Origin from the document's
// Referrer-Policy (no-referrer causes an opaque/null Origin for HTML forms).
func TestDesktopBrowserForms(t *testing.T) {
	if os.Getenv("HERDLINK_TEST_BROWSER") == "" {
		t.Skip("set HERDLINK_TEST_BROWSER=chromium or webkit")
	}
	d, _, base := makeDesktop(t)
	d.cfg = config{RelayURL: base, RelayToken: testToken, HostName: "Existing", HerdrBin: d.loc.herdr, Socket: d.loc.socket, Enabled: true, PluginManaged: true}
	d.configured = true
	if e := writePrivate(d.loc.config, d.cfg); e != nil {
		t.Fatal(e)
	}
	st := diskState{d.loc.state}
	key, e := st.key()
	if e != nil {
		t.Fatal(e)
	}
	phone := keyFor(t)
	token, e := st.issuePair()
	if e != nil {
		t.Fatal(e)
	}
	if e := st.authorize(phone.Public, token, "Fixture Phone"); e != nil {
		t.Fatal(e)
	}
	u, e := newDesktopUI(d)
	if e != nil {
		t.Fatal(e)
	}
	defer u.close()
	launch, e := u.launchURL("")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	python := os.Getenv("HERDLINK_TEST_PYTHON")
	if python == "" {
		python = "python3"
	}
	cmd := exec.CommandContext(ctx, python, "desktop/tests/forms.py")
	cmd.Env = append(os.Environ(), "HERDLINK_TEST_LAUNCH="+launch)
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("browser regression: %v\n%s", e, out)
	}
	t.Logf("%s", out)
	keyAfter, e := st.key()
	if e != nil || b64(key.Public) != b64(keyAfter.Public) {
		t.Fatal("migration changed Host identity")
	}
	if st.known(phone.Public) || d.status().Running || d.status().Legacy {
		t.Fatal("browser actions did not persist")
	}
	var saved config
	if e := readPrivate(d.loc.config, &saved); e != nil || saved.HostName != "Browser verified" || saved.Enabled || saved.PluginManaged || !saved.DesktopManaged || saved.RelayToken != testToken {
		t.Fatal("browser configuration not persisted correctly")
	}
}
