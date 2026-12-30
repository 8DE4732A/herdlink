# HerdLink wire protocol v1 (relay admission v2)

The relay retains no user content, end-to-end keys, pairings, conversation or durable route records. Hosts and Android establish outbound WebSockets over either explicitly configured `ws://IP:port` or `wss://host[:port]` with normal TLS certificate verification. No automatic downgrade or redirect. It needs only the operator-provisioned, high-entropy random admission secret. It holds transient routing IDs and one bounded WebSocket message per forwarding direction, and does not log requests or their payloads.

## Relay endpoints and admission

Host ID is the first 16 bytes of SHA-256 of its 32-byte static X25519 public key, lowercase hex.

- Host control: GET `/v1/host?host_id=<id>`.
- Android: GET `/v1/client?host_id=<id>`.
- Host data: GET `/v1/data?host_id=<id>&connection_id=<id>`.

Every endpoint (WS and WSS) requires admission v2 **after** the WS upgrade and before any routing identity is published or looked up. No raw/encoded admission secret in headers or query; legacy Authorization headers are rejected, and no bearer fallback exists. Query must supply exactly the required keys, one each; identifiers are 32 lowercase hex digits. Reject duplicate, malformed or extra fields.

1. Dialer generates 32 cryptographically random bytes (`client_nonce`, 64 lowercase hex), sends text JSON `{"type":"relay.hello","client_nonce":"..."}`.
2. Relay generates independent fresh 32 cryptographically random bytes (`server_nonce`, 64 lowercase hex). Sends `{"type":"relay.challenge","server_nonce":"...","proof":"..."}`, where proof is the server HMAC below.
3. Dialer verifies the relay proof in constant time before returning its own proof. Sends `{"type":"relay.proof","proof":"..."}` containing the client HMAC.
4. Relay verifies the client proof in constant time, sends `{"type":"relay.auth.ok"}`. Only then proceeds to routing. Invalid or unsupported messages, proofs or timeouts close the connection; failed admission uses close 1008 (oversize may close 1009). A successfully admitted but unavailable route closes 1013.

HMAC-SHA256 key is the original configured admission secret as UTF-8 bytes. Message is exactly these seven UTF-8 fields joined by a single LF (0x0a), with no trailing LF:

```
herdlink-relay-auth-v2
<server or client, literal proof role>
<endpoint path, e.g. /v1/client>
<host_id>
<connection_id, empty string for host/client>
<client_nonce>
<server_nonce>
```

Proof is the 32-byte HMAC encoded as 64 lowercase hex digits. Every socket has new nonces; transcript binds proof role and complete route to prevent reflection/replay across connections. Compare validated proof bytes with constant-time HMAC equality. A JSON message is one WS text frame/message, capped at 1024 bytes; exact keys and string values only, no duplicates or trailing values. Both sides use an 8-second absolute read/write deadline for the whole admission; restore normal frame cap/deadlines after success.

Reference vector: ASCII key `0123456789abcdef` repeated 4 times, path `/v1/client`, host_id `11` repeated 16, empty connection_id, client_nonce `22` repeated 32, server_nonce `33` repeated 32. Server proof is `db2e3927bd50873ce856d716ae1ef5188270cb68f861480d76285f0fe8fed7d0`; client proof `bb14dd1209dc486995d0f24fca020adab982d8a128dce3fe7ed75c122e9352ab`.

After admission:

- Relay sends host control text `{"type":"connect","connection_id":"<id>"}`. Host opens matching data socket and performs its own admission. Relay sends both sides text `{"type":"ready"}`, after which only binary data is relayed.
- One online control socket per host ID, up to 64 hosts and 16 data connections per host. Global upgrade rate limited before authentication to 10/s burst 64; 32 concurrent pending handshakes maximum. No pre-auth registry exposure or routing lookup. No routing history. Relay sends ping control frames; peer must pong. On host control loss all its streams close; reconnect and restore from a fresh snapshot, never replay mutations.

Host IDs are routing identifiers, not authenticators: a holder of the admission secret could delay/deny service by impersonating a route, but the device pins the real Host public key. Relay admission protection and E2E identity verification are independent. Use a genuinely random admission token such as `openssl rand -hex 32`. On plain WS, observer sees connection metadata and HMAC transcripts, which permit offline guesses of weak tokens; active adversaries can proxy traffic or deny service. They cannot decrypt, impersonate pinned Noise endpoints, or forge E2E frames without the endpoint keys. WSS additionally protects transport metadata and challenge transcripts from network observers. All three components must update together: original bearer clients are intentionally incompatible.

## Pairing, Auth, encryption

The host produces a single-use five-minute pairing URI:

`herdlink://pair?data=<base64url-no-padding UTF-8 JSON>`

JSON fields: `v` (1), `relay_url`, `host_id`, `host_key` (32 bytes standard base64), `relay_token`, `pair_token`, `host_name`. Treat the URI like a secret; never post it, log it, or reuse it. Host stores identity and paired device keys locally in private files. Android stores its own static key and pairing details in protected storage. Relay does not store them.

On each ready connection, perform Noise_XX_25519_ChaChaPoly_SHA256 with empty prologue and handshake payloads. Android is initiator, host responder. Each handshake message is one WS binary frame. After message 2 Android verifies responder static public key equals the pinned QR key BEFORE sending message 3. Host obtains device static public key after message 3. Split: first cipher initiator→responder, second responder→initiator. Each encrypted message has empty associated data. Max ciphertext 65,535 bytes, max plaintext 65,519 bytes. Never retry failed or reordered Noise frames. Reconnect performs a fresh handshake.

First encrypted UTF-8 JSON:

```json
{"type":"auth","pair_token":"<secret only for first pairing>","device_name":"phone"}
```

Host atomically consumes pairing token on first trusted-device enrollment, rejects expired or unpaired devices, and replies `{"type":"auth.ok"}` or `{"type":"error","code":"unauthorized","message":"..."}`; then closes unauthorized sockets. Known peers omit `pair_token`. Device revocation on host disallows new connections and closes existing connections within the monitoring interval (~1 second); in-flight admitted operations may complete.

## Optional saved-machine federation (additive, relay protocol unchanged)

The Host can explicitly opt in locally to expose enabled Herdr SSH profiles already saved on that machine. Default sharing is disabled, and existing paired devices/identity and local APIs remain unchanged. The relay sees only existing encrypted frames and does not need an upgrade.

`machines.list` request (empty params) result:

```json
{"machines":[{"id":"local","label":"Local","kind":"local","enabled":true},{"id":"abababababababababababababababab","label":"workbox","kind":"remote","enabled":true}],"shared":true}
```

Local appears first unconditionally. If sharing is disabled return Local only and `shared:false`. If saved profiles cannot be loaded, return Local and an optional generic `warning` string; the catalog is not a live reachability check. Remote IDs must be exact saved 32-lowercase-hex profile identifiers. Only id/label/kind/enabled is exposed; no SSH target, saved session name, paths or credentials are returned by the machine catalog. Actual snapshot is still the Herdr snapshot of the selected machine.

`snapshot`, `pane.read`, and `terminal.open` accept additive string parameter `machine_id`. Omitted or literal `local` retains local routing. Unknown, empty, malformed, disabled, removed or unshared remote selection fails with ordinary `request_failed` (no remote-to-local fallback). For older Hosts, `machines.list` returns `request_failed` / unsupported method; clients may use legacy local-only behavior. Remote reads use fixed Host-side SSH actions, named session and validated target/pane identifiers. Terminal open resolves its own machine's pane and terminal; control still requires its current `terminal_id`. All stream operations are bound server-side to the exact opened machine generation and terminal ID. `terminal.input`, `terminal.resize`, and `terminal.close` still use only `stream_id` and respective original payload. No route selection is accepted from those operations. A removed/disabled/changed machine or disabled/re-enabled sharing closes affected streams, leaving the remote Herdr daemon running. `terminal.closed` may carry a generic optional `reason`.

Existing `snapshot.invalidated` events relate to the local Herdr daemon; remote selection clients refresh/poll only the actively selected remote snapshot. No background SSH probe for every profile. Remote requests time out and return generic errors; input is never replayed after disconnect.

## Application messages (all encrypted)

Request: `{"type":"request","id":"unique string","method":"snapshot","params":{}}`
Response: `{"type":"response","id":"same","result":{...}}` or `{"type":"response","id":"same","error":{"code":"...","message":"..."}}`.
All requests explicit allowlist; no arbitrary RPC forwarding.

| Method | Params | Result |
|---|---|---|
| machines.list | {} | machines[], shared, optional warning |
| snapshot | optional machine_id | raw Herdr session.snapshot result |
| pane.read | optional machine_id, pane_id, terminal_id (recommended), source (recent/visible/recent-unwrapped), lines (1–200) | raw Herdr pane.read result |
| terminal.open | optional machine_id, pane_id, terminal_id (required for control), mode observe/control, cols, rows | stream_id |
| terminal.input | stream_id, data (standard base64, ≤4096 decoded bytes) | ok |
| terminal.resize | stream_id, cols, rows | ok |
| terminal.close | stream_id | ok |

Observe is default, permits no input/resize and does not take ownership. Selecting control explicitly invokes Herdr's writable terminal attach with takeover. Input goes to the server-owned terminal ID resolved on open, not current focus. Control requires the current terminal_id and a mismatch rejects as stale; observation may omit terminal_id. Dimensions bounded, max four streams per peer. Separate agent.prompt is intentionally unsupported: Herdr lacks atomic occupant guards; use explicit control and send text/Enter once you've observed the chosen terminal. The server does not replay input.

Event: `{"type":"event","event":"snapshot.invalidated"}`. Refetch authoritative snapshot (don't replay state changes). Terminal stream after open response:
`{"type":"terminal.output","stream_id":"...","data":"<standard base64 ANSI>","full":true,"width":80,"height":24,"seq":1}`. Each chunk ≤24KiB decoded; full true only first chunk of full repaint, seq shared if split. Concatenate before ANSI parsing or use a streaming ANSI renderer. `{"type":"terminal.closed","stream_id":"..."}` ends stream. Closing the phone connection releases its resources without stopping Herdr's terminals. Oversize snapshots return explicit too_large, not partial data.

The local Herdr daemon owns the actual PTYs and execution state; the relay and device never spawn agents directly.
