package main

import (
	"context"
	"encoding/base64"
	"errors"
	"html/template"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

type desktopUI struct {
	d                                                   *desktop
	host, origin, token, base, cookieName, cookieSecret string
	mu                                                  sync.Mutex
	launchToken                                         string
	launchExpiry                                        time.Time
	server                                              *http.Server
}

func newDesktopUI(d *desktop) (*desktopUI, error) {
	token, e := randomHex(32)
	if e != nil {
		return nil, e
	}
	base, e := randomHex(16)
	if e != nil {
		return nil, e
	}
	cookie, e := randomHex(32)
	if e != nil {
		return nil, e
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	u := &desktopUI{d: d, host: ln.Addr().String(), token: token, cookieName: "hl_" + base, cookieSecret: cookie}
	u.origin = "http://" + u.host
	u.base = "/" + base + "/"
	u.server = &http.Server{Handler: u, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	go func() { _ = u.server.Serve(ln) }()
	return u, nil
}
func (u *desktopUI) url() string { return u.origin + u.base }
func (u *desktopUI) launchURL(section string) (string, error) {
	token, e := randomHex(32)
	if e != nil {
		return "", e
	}
	u.mu.Lock()
	u.launchToken = token
	u.launchExpiry = time.Now().Add(30 * time.Second)
	u.mu.Unlock()
	if section != "pair" && section != "devices" {
		section = ""
	}
	path := u.origin + "/launch/" + token
	if section != "" {
		path += "#" + section
	}
	return path, nil
}
func (u *desktopUI) redeem(r *http.Request) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.launchToken == "" || !time.Now().Before(u.launchExpiry) || !equalSecret(r.URL.Path, "/launch/"+u.launchToken) {
		return false
	}
	u.launchToken = ""
	u.launchExpiry = time.Time{}
	return true
}
func (u *desktopUI) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = u.server.Shutdown(ctx)
	_ = u.server.Close()
}

type desktopPage struct {
	desktopStatus
	Base, CSRF, Notice, Link string
	QR                       template.URL
}

func (u *desktopUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Single-use browser launch token, independent HttpOnly cookie, random path,
	// exact Host and POST Origin checks. Requests
	// from other websites cannot read or change state, even with DNS rebinding.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if r.Host != u.host || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/launch/") {
		if r.Method != "GET" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != u.origin) || !u.redeem(r) {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: u.cookieName, Value: u.cookieSecret, Path: u.base, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, u.base, http.StatusSeeOther)
		return
	}
	if r.URL.Path != u.base {
		http.NotFound(w, r)
		return
	}
	credential, e := r.Cookie(u.cookieName)
	if e != nil || !equalSecret(credential.Value, u.cookieSecret) {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed. Reopen HerdLink settings from the tray.", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == "GET" && r.Header.Get("Origin") != "" && r.Header.Get("Origin") != u.origin {
		http.Error(w, "Request rejected. Reopen HerdLink settings from the tray and try again.", http.StatusForbidden)
		return
	}
	p := desktopPage{Base: u.base, CSRF: u.token}
	if r.Method == "POST" {
		mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.Header.Get("Origin") != u.origin || mediaErr != nil || mediaType != "application/x-www-form-urlencoded" {
			http.Error(w, "Request rejected. Reopen HerdLink settings from the tray and try again.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.ParseForm() != nil || !equalSecret(r.PostForm.Get("csrf"), u.token) {
			http.Error(w, "Request rejected. Reopen HerdLink settings from the tray and try again.", http.StatusForbidden)
			return
		}
		var e error
		switch r.PostForm.Get("action") {
		case "save":
			e = u.d.settings(desktopSettings{Relay: r.PostForm.Get("relay"), Token: r.PostForm.Get("token"), Name: r.PostForm.Get("name"), Herdr: r.PostForm.Get("herdr"), Share: r.PostForm.Get("share") == "on"})
		case "start":
			e = u.d.start()
		case "stop":
			e = u.d.stop()
		case "migrate":
			if r.PostForm.Get("confirm") != "on" {
				e = errors.New("confirm migration first")
			} else {
				e = u.d.migrate()
			}
		case "pair":
			p.Link, e = u.d.pair()
			if e == nil {
				var b []byte
				b, e = qrcode.Encode(p.Link, qrcode.Medium, 320)
				if e == nil {
					p.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(b))
				} else {
					p.Link = ""
				}
			}
		case "revoke":
			e = u.d.revoke(r.PostForm.Get("device"))
		default:
			e = errors.New("unknown action")
		}
		if e != nil {
			p.Notice = e.Error()
		} else {
			p.Notice = "Done"
		}
	}
	p.desktopStatus = u.d.status()
	// HTML forms apply their document's referrer policy to Origin. The
	// previous no-referrer policy made genuine same-origin browser POSTs
	// carry Origin: null and caused all actions to be rejected. Preserve
	// strict exact-Origin checks while withholding referrers cross-origin.
	// Bootstrap and all rejected requests retain no-referrer above.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Templates escape names, relay URLs and device names. Never echo the relay
	// token in settings; the explicit one-time pairing page contains a QR only.
	_ = desktopTemplate.Execute(w, p)
}

var desktopTemplate = template.Must(template.New("desktop").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HerdLink</title>
<style>body{font:16px system-ui,sans-serif;background:#f5f7f8;color:#182429;margin:0}main{max-width:680px;margin:28px auto;padding:16px}section{background:white;border:1px solid #d4dddd;border-radius:14px;padding:18px;margin:14px 0}h1{font-size:26px;margin:0}h2{font-size:18px;margin:0 0 12px}label{display:block;margin:12px 0}input:not([type=checkbox]){display:block;width:100%;box-sizing:border-box;padding:10px;margin-top:6px;border:1px solid #88999c;border-radius:8px;font:inherit}button,a.button{display:inline-block;border:1px solid #16776f;background:#16776f;color:white;text-decoration:none;padding:10px 14px;border-radius:8px;font:inherit;cursor:pointer}button.secondary,a.button{background:white;color:#16776f}button.danger{background:#9e2929;border-color:#9e2929}.muted{color:#58676b;font-size:14px}.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.device{border-top:1px solid #d4dddd;padding:12px 0;display:flex;justify-content:space-between;gap:12px;align-items:center}.notice{border-left:4px solid #16776f;padding-left:12px}img{max-width:100%;height:auto;display:block;margin:14px auto}code{overflow-wrap:anywhere}@media(prefers-color-scheme:dark){body{background:#11191a;color:#ecf3f3}section{background:#1b292b;border-color:#405052}.muted{color:#a5b6b8}input{background:#11191a;color:#ecf3f3}.device{border-color:#405052}}</style></head>
<body><main><h1>HerdLink · Remote access</h1><p class="muted">Private settings on this computer only.</p>
{{if .Notice}}<p role="status" class="notice">{{.Notice}}</p>{{end}}
<section><h2>{{.State}}</h2><p>{{.Phones}} authenticated phones · {{.Viewers}} viewers · {{.Controllers}} controllers</p>{{if .Error}}<p>{{.Error}}</p>{{end}}
<div class="row"><a class="button" href="{{.Base}}">Refresh</a>{{if .Running}}<form method="post" action="{{.Base}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button name="action" value="stop" class="danger">Stop remote access</button></form>{{else if and .Configured (not .Legacy)}}<form method="post" action="{{.Base}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button name="action" value="start">Start remote access</button></form>{{end}}</div>
<p class="muted">Starting or stopping HerdLink does not start or stop Herdr or its agents. Remote access is off when this app quits.</p></section>
{{if .Legacy}}<section><h2>Move existing bridge into the tray</h2><p>This stops the previous HerdLink service, disables its automatic restart, and retains its identity and paired devices. It does not stop Herdr.</p><form method="post" action="{{.Base}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><label><input type="checkbox" name="confirm" required> I have stopped any manually launched HerdLink Host and want the tray to own remote access.</label><button name="action" value="migrate">Migrate existing bridge</button></form></section>{{else}}
<section><h2>Settings</h2>{{if .Running}}<p>Stop remote access to edit settings.</p>{{else}}<form method="post" action="{{.Base}}" autocomplete="off"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Relay URL<input name="relay" type="url" required placeholder="wss://relay.example.com or ws://VPS_IP:8789" value="{{.Relay}}"></label><p class="muted">WSS recommended. Direct WS exposes connection metadata; terminal contents remain end-to-end encrypted.</p>
<label>Relay token<input name="token" type="password" autocomplete="new-password" placeholder="{{if .Configured}}Leave blank to keep existing token{{else}}Paste a random 32+ character token{{end}}"></label>
<label>Host name<input name="name" required maxlength="128" value="{{.Name}}"></label>
<label>Herdr executable (absolute path)<input name="herdr" required value="{{.Herdr}}"></label>
<p class="muted">Herdr session socket: <code>{{.Socket}}</code></p>
{{if .ShareSupported}}<label><input type="checkbox" name="share" {{if .Share}}checked{{end}}> Share saved SSH machines with all paired devices</label>{{else}}<p class="muted">Sharing saved SSH machines is not supported by the Windows tray yet. Native local sessions are supported.</p>{{end}}
<button name="action" value="save">Save settings</button></form>{{end}}</section>
<section id="pair"><h2>Pair Android device</h2>{{if eq .State "Online"}}<form method="post" action="{{.Base}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button name="action" value="pair">Generate pairing QR</button></form>{{else}}<p>Start remote access and wait until Online.</p>{{end}}
{{if .Link}}<img src="{{.QR}}" alt="Single-use pairing QR"><label>Or copy this link<input value="{{.Link}}" readonly></label><p class="muted">Single-use, expires in five minutes. Do not share this link or QR with anyone else.</p>{{end}}</section>
<section id="devices"><h2>Paired devices</h2>{{range .Devices}}<div class="device"><div>{{.Name}}<br><span class="muted">{{.Added}}</span></div><form method="post" action="{{$.Base}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="device" value="{{.ID}}"><button name="action" value="revoke" class="danger">Revoke</button></form></div>{{else}}<p>No paired devices yet.</p>{{end}}</section>{{end}}
</main></body></html>`))
