# HerdLink

A lightweight Herdr plugin (macOS/Linux) for securely observing and controlling existing TUI sessions from [HerdLink Android](https://github.com/8DE4732A/herdlink-android). No SSH, desktop GUI replacement, database, remote execution wrapper, account service or agent runtime. Your Herdr daemon remains the source of truth.

**Early MVP**: Go host and VPS relay, GPL-3.0 (see LICENSE). Use Herdr v0.9.5 or later with `terminal session observe/control`, Go 1.24+ for plugin builds. Verify your upstream Herdr supports these commands. Windows is not supported. Physical Android device / real internet tests should still be performed before relying on it.

## 1. Relay (VPS)

Generate a random private token (e.g. `umask 077; openssl rand -hex 32 > relay.token`). Keep it private; transfer it securely to the Host once for setup. Start binary from CI build:

```bash
herdlink relay --listen 127.0.0.1:8789 --token-file relay.token
```

Put a TLS reverse proxy in front of relay (public WSS only). Example Caddyfile:

```
relay.example.com {
    reverse_proxy 127.0.0.1:8789
}
```

Do not enable access logs, request tracing, payload capture, swap/core dumps if strict no data-at-rest is required. Do not expose the relay’s plain HTTP port. Enforce per-IP connection and request rate limits at your public firewall/TLS edge (the relay has a global authenticated upgrade limiter, 10/s with burst 64). Use an OS supervisor on VPS. Relay has no DB or session cache; restart loses only transient routes; Hosts reconnect. A holder of token may mount denial of service, so use a strong random token and protect it. Token authenticates relay admission, Noise keys authenticate devices and pin Hosts end-to-end.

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
Enter wss:// address, machine name and the VPS admission secret (hidden). This configures the current Herdr server's socket and starts a launchd (macOS) or systemd user service (Linux). If service manager is unavailable, use `herdlink host --config <private config path> --state-dir <private state path>` in a foreground terminal instead. The plugin uses per-socket config/state subdirectories; named sessions can be configured separately.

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

## Tests
```bash
go vet ./...
go test -race ./...
HERDLINK_REAL_HERDR=/absolute/path/to/herdr go test -v -run '^TestRealHerdr$'
```

GitHub Actions runs race tests and a pinned Herdr v0.9.5 plugin startup/lifecycle + Unix socket/real PTY test and cross-builds linux/darwin amd64/arm64. See Actions artifacts (GitHub sign-in is required; builds expire according to repository retention). Download the matching platform artifact, unzip it, extract the included tar.gz, verify checksum and link the extracted plugin directory. Test fixtures cover unauthorized access, pairing expiry and atomic consumption, revocation, forged host key, malformed frames, Noise authentication, relay reconnect and explicit terminal observation/control. No real cloud VPS or mobile device access is required for these tests.

For cross-language testing, opt into the isolated loopback TLS fixture: set `HERDLINK_INTEROP_DIR` to a new private directory, then start `go test -v -run '^TestInteropServer$' -timeout=3m`. The fixture emits only local test credentials/certificate there and uses fake Herdr; run the Android repository's opt-in JVM interop test in the same network namespace. The Android test signals completion with a `done` file. Never reuse the fixture credentials for deployment.

## Security and limitations

- End-to-end Noise XX transport, pinned Host static key and locally authorized device keys. Credentials and device permissions never stored on VPS. Relay sees routing identifier, IPs, message sizes and timing; it cannot read terminal data.
- Host relay admission token and identity/paired devices stored in private host files. Config/token mode 0600, state dirs 0700. Only paired mobile devices may read/control terminals; treat pairing as granting substantial access to the current user account.
- No unbounded frame, stream, or socket queue; no generic Herdr or shell RPC. Terminal control itself can type arbitrary commands into the user's own selected shell/agent. Multiple controls require explicit takeover, read-only observers cannot write. No input replay after disconnect.
- `agent.prompt` direct RPC deliberately excluded because Herdr does not guarantee atomic occupant bindings. Use observed terminal control instead. Very large snapshots (>65KB) require narrower workspaces or a future pagination protocol; explicit error returned.
- Terminal control and session attach API differs across Herdr versions. MVP supports macOS and Linux Herdr v0.9.5+; Android builds and release status tracked separately. No historical agent transcript parsing or heavy file/browser features. Herdr must keep running; closing the TUI client alone is fine, stopping Herdr ends its session processes.

[Protocol specification](PROTOCOL.md) | [Herdr plugin API](https://herdr.dev/tui/docs/plugins/) | [Herdr Socket API](https://herdr.dev/tui/docs/socket-api/)
