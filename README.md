# HerdLink

A lightweight Herdr plugin (macOS/Linux) for securely observing and controlling existing TUI sessions from [HerdLink Android](https://github.com/8DE4732A/herdlink-android). No SSH from the phone or VPS, desktop GUI replacement, database, remote execution wrapper, account service or agent runtime. Your Herdr daemon remains the source of truth.

**Early MVP**: Go host and VPS relay, GPL-3.0 (see LICENSE). Use Herdr v0.9.5 or later with `terminal session observe/control`, Go 1.24+ for plugin builds. Verify your upstream Herdr supports these commands. Windows is not supported. Physical Android device / real internet tests should still be performed before relying on it.

## 1. Relay (VPS)

Generate a **genuinely random** private token. Do not choose a memorable password: captured HMAC transcripts permit offline guessing of weak tokens, especially on direct WS. Keep the local operator-provisioned secret private (mode 0600), transfer it securely to Host once during setup:

```bash
umask 077
openssl rand -hex 32 > relay.token
```

**Option A: Domainless direct WS (public IP, no certificate or reverse proxy needed).**

```bash
herdlink relay --listen 0.0.0.0:8789 --token-file relay.token
```

Allow TCP 8789 in the VPS firewall only as intended; apply connection/request rate limits per source at the firewall. Configure the Host with `ws://YOUR_VPS_IP:8789` (IPv6: bracket the IP). This is an explicit choice, not automatic downgrade. The token is not sent as a bearer header: all sockets use fresh mutual HMAC challenge proofs, followed by the existing end-to-end Noise XX encryption and pinned host/device keys.

**Security tradeoff:** direct WS exposes routing IDs, connection metadata, sizes/timing and HMAC challenge/proof transcripts to observers. A network attacker can interfere with or relay the connection, mount denial of service, or try to guess a weak token offline. A random 256-bit token is essential. Pinned Noise still encrypts/authenticates terminal and pairing data; a network attacker without the trusted keys cannot decrypt it or inject valid encrypted terminal input. Prefer WSS when possible.

**Option B: WSS with TLS reverse proxy (recommended where available).**

```bash
herdlink relay --listen 127.0.0.1:8789 --token-file relay.token
```

Example Caddyfile:

```
relay.example.com {
    reverse_proxy 127.0.0.1:8789
}
```

Configure Host with `wss://relay.example.com` using normal certificate validation. Keep the plain port inaccessible externally in this mode. The same mutual HMAC and Noise protocols are enforced for WS and WSS; invalid certificates do not trigger fallback, and redirects are refused.

Do not enable access logs, request tracing, payload capture, swap/core dumps if strict no data-at-rest is required. Relay retains no DB, user data or durable route history. Its operator admission token file is the only deployment secret it needs; route/connection metadata is transient. Enforce per-IP limits at your firewall/TLS edge (global relay upgrade limit 10/s with burst 64 **before** HMAC auth, max 32 pending handshakes, 8-second admission deadline, 1024-byte auth frame cap). Use an OS supervisor with a suitable restart policy. Relay restart drops routes but Host and App reconnect. A holder of the admission secret can mount denial of service, so protect it; device keys and host pin are still required for access.

**Compatibility:** admission v2 intentionally rejects original bearer-based builds. Update Host, Relay, and Android together to matching builds. The QR/application protocol stays at v1, so existing pairing credentials can be reused when the configured relay address/token stay unchanged. If the address changes, pair with the new URI. For an already-running plugin, invoke `herdlink.stop` before upgrading and `herdlink.start` after upgrading (or reconfigure the new relay address) so the background executable is refreshed; no Herdr restart is needed.

## 2. Host plugin

Install source plugin (requires Go and git in PATH; install only trusted source/ref):
```bash
herdr plugin install 8DE4732A/herdlink
```
For pre-merge PR acceptance, use `herdr plugin install 8DE4732A/herdlink --ref feature/mvp` instead (verified v0.9.5 CLI syntax).
Until a version is published, for development checkout use `go build -o herdlink .` then `herdr plugin link "$PWD"`. For release tarball binaries, extract then locally `herdr plugin link "$PWD"`.

Open plugin popup using:
```bash
herdr plugin pane open --plugin herdlink --entrypoint configure
```
Enter your explicit ws://IP:port or wss:// address, machine name and the VPS admission secret (hidden). This configures the current Herdr server's socket and starts a launchd (macOS) or systemd user service (Linux). If service manager is unavailable, use `herdlink host --config <private config path> --state-dir <private state path>` in a foreground terminal instead. The plugin uses per-socket config/state subdirectories; named sessions can be configured separately.

Start, stop and status through Herdr:
```bash
herdr plugin action invoke herdlink.start
herdr plugin action invoke herdlink.stop
herdr plugin action invoke herdlink.status
```
Startup hook automatically ensures configured/enabled service is running once Herdr server starts; TUI attach/detach does not stop the bridge. IMPORTANT: Stop explicitly before disabling or uninstalling the plugin to remove the OS supervisor registration. Plugin-managed hosts also fail closed if the Herdr plugin is disabled or absent (checked before connecting, at authentication and every 10 seconds while online). Background bridge uses a private binary copy under the plugin state directory, and a per-session OS service. Do not stop/restart Herdr just to install.

## 3. Pair Android

```bash
herdr plugin pane open --plugin herdlink --entrypoint pair
```
Scan the displayed QR code in HerdLink Android, or copy its pairing link into the app. The token is one-use and lasts 5 minutes. Keep the link private; generate again if necessary. Select a machine, view Agent status, open a terminal in read-only mode; explicitly choose Control before typing. Exiting the remote client releases terminal ownership without closing the Herdr session.

For a terminal-only setup outside a Herdr plugin popup, run the same binary with `HERDR_PLUGIN_CONFIG_DIR`, `HERDR_PLUGIN_STATE_DIR`, `HERDR_SOCKET_PATH` and `HERDR_BIN_PATH` matching the plugin context. Commands: `configure`, `pair --url-only`, `devices`, `revoke <public key>`. Config path from `herdr plugin config-dir herdlink`; device list prints public keys only. Revoke affects existing connections within about one second. Pairing QR contains credentials; do not capture screenshots or paste into shared chats. No credentials or terminal output sent to logs by the bridge.

## 4. Optional: share the remote machines already saved in local Herdr

Upgrade the Mac/Linux **Host plugin and Android app** to builds containing machine sharing. Stop the old plugin bridge first, update its installed feature-branch source/binary, then start the updated bridge; retain the existing state/config files and pairing. **No VPS relay update, new token, or additional device pairing is needed.**

HerdLink defaults to local-only access. If your local Herdr already contains machines added via `herdr machine add`, opt in explicitly:

```bash
herdr plugin action invoke herdlink.share-machines
herdr plugin action invoke herdlink.machines-status
```

The Android machine selector shows Local first, followed by enabled saved profiles. Saved profile labels are not a reachability guarantee; opening a remote machine fetches its current snapshot. A failed remote request remains a remote error and cannot fall back to Local.

**Security:** enabling this shares terminal access to enabled saved machines with all currently paired devices; enable only if intended. To stop sharing:

```bash
herdr plugin action invoke herdlink.unshare-machines
```

Changing sharing does not restart Herdr or the bridge and does not disconnect local sessions. Disabling/re-enabling sharing renews its local generation and revokes previously opened remote streams. Disabled/removed/changed saved profiles invalidate live streams on the next registry check (normally ~1–2 seconds, plus bounded local registry read time); no automatic command replay. CLI equivalents within the same plugin context are `herdlink machines enable|disable|status`.

The **Host** invokes existing OpenSSH profiles with strict saved host-key verification and no interactive prompts, PTY allocation, or port/agent/X11 forwarding. A fixed SSH command runs the existing remote Herdr binary in the saved named session; the remote shell must support POSIX `/bin/sh` and find Herdr in PATH or a standard install directory. Remote Herdr must already be installed and running. There is no SSH tunnel from Android or VPS, no remote installation, no restart and no arbitrary RPC forwarding. Native remote Windows shells are not supported by this POSIX federation implementation. Saved SSH aliases, user@host and ssh://user@host:port target forms are supported.

Remote snapshots/history are bounded read operations; only the selected remote is queried. A live remote terminal uses one long-running SSH process bound to that saved machine and terminal, and disconnect releases the controller without stopping remote Herdr. If remote SSH access fails, verify the same saved alias works noninteractively from the Host and that the host key is already trusted. Interactive password/MFA prompts are intentionally refused. On enabling sharing, HerdLink can preserve an existing validated same-user `SSH_AUTH_SOCK` path (not credentials) and local `XDG_STATE_HOME`; renew the sharing action if your agent socket changes. If a launchd/systemd user service still cannot access your SSH agent, stop the bridge and use the foreground Host with its existing `--config` and `--state-dir` in the shell that has working SSH authentication. Do not start two Host processes for the same paired identity.

The VPS sees no saved profile target, session, or SSH secret. Only public label/id/kind/enabled is returned by the application machine catalog; actual terminal data remains end-to-end Noise encrypted.

## Tests
```bash
go vet ./...
go test -race ./...
HERDLINK_REAL_HERDR=/absolute/path/to/herdr go test -v -run '^TestRealHerdr$'
```

GitHub Actions runs race tests and pinned Herdr v0.9.5 plugin startup/lifecycle + Unix socket/real PTY tests, plus a real loopback OpenSSH saved-machine federation smoke on an isolated named Herdr session, and cross-builds linux/darwin amd64/arm64. See Actions artifacts (GitHub sign-in is required; builds expire according to repository retention). Download the matching platform artifact, unzip it, extract the included tar.gz, verify checksum and link the extracted plugin directory. Test fixtures cover mutual HMAC reference vectors, replay, wrong route/role/token, forged relay proof, malformed/ambiguous auth, pre-auth rate/pending limits, WSS certificate rejection and no redirects, pairing expiry and atomic consumption, revocation, forged host key, malformed encrypted frames, Noise authentication, relay reconnect and explicit terminal observation/control. No real cloud VPS or mobile device access is required for these tests.

For cross-language testing, opt into the isolated loopback TLS fixture (or set `HERDLINK_INTEROP_WS=1` to use plain WS): set `HERDLINK_INTEROP_DIR` to a new private directory, then start `go test -v -run '^TestInteropServer$' -timeout=3m`. The fixture emits only local test credentials (and certificate for WSS) there and uses fake Herdr; run the Android repository's opt-in JVM interop test in the same network namespace. The Android test signals completion with a `done` file. For the two-machine mock federation fixture, also set `HERDLINK_INTEROP_FEDERATION=1`. Never reuse the fixture credentials for deployment.

## Security and limitations

- End-to-end Noise XX transport, pinned Host static key and locally authorized device keys. Device identity, pairing and conversation are never stored on VPS; the operator-provisioned relay admission secret is local configuration, not transmitted raw. Relay sees routing identifier, IPs, message sizes and timing; it cannot read terminal data.
- Host relay admission token and identity/paired devices stored in private host files. Config/token mode 0600, state dirs 0700. Only paired mobile devices may read/control terminals; treat pairing as granting substantial access to the current user account.
- No unbounded frame, stream, or socket queue; no generic Herdr or shell RPC. Terminal control itself can type arbitrary commands into the user's own selected shell/agent. Multiple controls require explicit takeover, read-only observers cannot write. No input replay after disconnect.
- `agent.prompt` direct RPC deliberately excluded because Herdr does not guarantee atomic occupant bindings. Use observed terminal control instead. Very large snapshots (>65KB) require narrower workspaces or a future pagination protocol; explicit error returned.
- Terminal control and session attach API differs across Herdr versions. MVP supports macOS and Linux Herdr v0.9.5+; Android builds and release status tracked separately. No historical agent transcript parsing or heavy file/browser features. Herdr must keep running; closing the TUI client alone is fine, stopping Herdr ends its session processes.

[Protocol specification](PROTOCOL.md) | [Herdr plugin API](https://herdr.dev/tui/docs/plugins/) | [Herdr Socket API](https://herdr.dev/tui/docs/socket-api/)

## Desktop menu-bar / notification-area app (macOS and Windows)

The desktop app replaces the background plugin service when you choose to manage HerdLink from the operating-system tray. It uses exactly the existing relay/Noise/phone protocol; keep your existing VPS and Android app. There is no Electron, embedded browser, autostart registration, or new network-facing daemon. Herdr itself remains installed/running separately.

Download the matching **HerdLink-desktop-macos-arm64** (Apple Silicon), **HerdLink-desktop-macos-amd64** (Intel), or **HerdLink-desktop-windows-amd64** artifact from the [Desktop tray test and package workflow](https://github.com/8DE4732A/herdlink/actions/workflows/desktop.yml). If the native Apple Silicon runner has not completed, the Intel runner also creates a separately checked `HerdLink-desktop-macos-arm64-cross` package (ARM64 binary and code-signing validated; native runtime smoke remains pending until the ARM runner or physical Mac tests it). GitHub sign-in is required for Actions artifacts; they expire. Verify the embedded zip against `SHA256SUMS`. The macOS bundle is ad-hoc signed, not notarized; the Windows executable is unsigned. If the operating system raises a warning, verify the checksum and source before choosing its normal local approval mechanism; do not disable system-wide security.

- Mac: extract the inner zip, drag `HerdLink.app` into Applications, and open it. An icon appears in the menu bar (no Dock or window).
- Windows: extract the inner zip and double-click `HerdLink.exe`. The icon is in the notification area (possibly behind the overflow arrow), with no console window. Use the native Herdr **v0.9.5 or later** Windows build installed and already running under the same user/integrity level; the desktop bridge uses Herdr's actual named-pipe API and NDJSON terminal controller. It is not a WSL wrapper. Remote saved SSH machine sharing is not supported by the Windows tray yet; native local sessions are supported. Users whose Herdr runs *inside WSL* should use the Linux CLI/plug-in there instead. Herdr's own Windows-specific restrictions still apply.
- Click **Settings / status**, enter the existing relay WS/WSS URL, relay token, host name and absolute Herdr executable path, and Save. macOS defaults to PATH and common Homebrew/local install locations; Windows searches PATH and common Herdr installation directories. Start Herdr separately if needed. The app defaults to the standard Herdr socket for the local default session; use a named session/custom marker by launching the tray executable with `HERDR_SOCKET_PATH` in the environment (and optionally `HERDR_BIN_PATH`). It never starts/restarts Herdr.
- Click **Start remote access**. The tray shows Disabled / Connecting / Online / Error — retrying and current authenticated phone, observe-stream, and control-stream counts. Settings/status provides paired-device details and errors. Once Online, choose **Pair device (QR)** and Generate pairing QR; scan using HerdLink Android, or copy the single-use link. The token expires after five minutes. Revocation closes that phone's active streams promptly.
- Settings can be changed after stopping access. On Mac, explicitly enable sharing existing saved SSH profiles to all paired devices if desired; see the saved-machine requirements above. The tray runs in the logged-in user context; if agent/keychain access requires a shell environment, launch it from that environment.
- **Stop remote access** and **Quit HerdLink** close the bridge, phone connections and controller streams. Both leave every Herdr server/workspace/agent running. The next tray launch is disabled until you click Start.

### Migrate an existing Mac plugin or standalone bridge

Do not run two bridge processes with the same identity. The tray automatically checks the same socket-derived identity in the standard standalone and Herdr plugin config/state locations (`~/.config/herdlink`, `~/.local/state/herdlink`, `~/.config/herdr/plugins/config/herdlink`, `~/.local/state/herdr/plugins/herdlink` or the corresponding XDG locations). If it detects an existing plugin-managed bridge, choose **Settings / status → Migrate existing bridge** after stopping any manually launched foreground Host. The action turns off the old config's autostart bit and stops only the matching HerdLink launchd service. It **retains the existing identity key, relay token and trusted phone keys**. Start via tray when ready; no re-pairing or VPS change required. If the old service cannot stop, resolve it first; do not start another copy. Existing Herdr plugin startup hooks remain inert for desktop-managed state. If multiple identities exist, choose the specific plugin config/state roots via `HERDR_PLUGIN_CONFIG_DIR` and `HERDR_PLUGIN_STATE_DIR` and matching socket in the environment; the tray refuses to silently choose between them. For custom paths, launch from a shell with those variables set. Do not use Herdr's server stop command to migrate.

### Local settings security

The small settings/QR page is served on a temporary **127.0.0.1-only** port with a short-lived single-use launch URL (30 seconds), exchanged for an independent HttpOnly SameSite=Strict session cookie scoped to a random path, exact Host check, exact POST Origin and CSRF check, bounded form input, no CORS, no external resources, no-store and no-referrer. The relay token is not rendered in settings and neither URLs nor terminal content are logged. Pairing QR/link deliberately contains enrollment material: keep it private and close the tab when finished. A browser may retain the one-time launch URL in its local history, but it cannot be reused after redemption or expiry; the settings cookie becomes invalid when the app quits. Local processes with the ability to observe or race a browser launch are outside the trusted local desktop boundary. The browser listener is never reachable from the relay. Private state uses mode 0700/0600 on macOS/Linux; Windows protects it with a current-user/System-only DACL and Windows file locks. Remote access is never enabled silently on app launch. This does not protect against malicious software already running as the same local user.

Build locally on Mac with `CGO_ENABLED=1 go build -tags tray .`; on Windows with `go build -tags tray -ldflags="-H=windowsgui" -o HerdLink.exe .`. Without the tray tag the normal CLI/relay continues to build independently.


## Versioned releases

Download the matching package and `SHA256SUMS` from [GitHub Releases](https://github.com/8DE4732A/herdlink/releases). Stable releases package:

- Linux amd64/arm64 and macOS Intel/Apple Silicon CLI tarballs (the `herdlink` Host/Relay binary, plugin manifest and documentation).
- macOS Intel/Apple Silicon menu-bar `.app` archives, with application icon and ad-hoc code signature (not notarized).
- Windows x64 desktop zip, containing the no-console `HerdLink.exe` tray app plus `herdlink-cli.exe` console binary for foreground Host/Relay and CLI commands. Windows background launchd/systemd service commands are not supported.

Verify the downloaded filename against the release checksum before extracting. On macOS/Linux:

```sh
shasum -a 256 -c SHA256SUMS
```

(Download all listed assets to verify the whole file, or compare the individual archive's SHA256 with its matching line.) On Windows PowerShell, use `Get-FileHash <archive> -Algorithm SHA256` and compare the matching line. Existing relay and pairing identity do not change when upgrading.

Maintainers: merge to main, then push a stable Git tag such as `v0.2.0` to build and publish a versioned release. The first release uses the one-time `.github/first-release-v0.1.0` merge marker, because a workflow-created tag does not trigger a second Actions run. The release workflow validates stable tag/version, main ancestry and exact tested commit, runs the core and desktop/browser suites, verifies and stages seven archives with checksums, then creates an immutable release. It refuses to repoint tags or overwrite existing releases/assets. Feature-branch runs are packaging previews only and cannot publish. Apple Silicon release bundles use the Intel runner's verified native Apple SDK arm64 cross-build to avoid ARM runner allocation delays; standalone desktop CI also runs native ARM tests.
