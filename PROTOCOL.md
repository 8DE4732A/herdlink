# HerdLink wire protocol v1

The relay retains no user content, keys, pairings, conversation or durable route records. Host and Android establish outbound TLS WebSockets to it. The relay needs an operator-provisioned random admission secret; it must run behind a WSS TLS reverse proxy. It holds transient routing IDs and one bounded WebSocket message per forwarding direction, and does not log requests or their payloads.

## Relay endpoints

All require `Authorization: Bearer <relay token>`; clients must use WSS with normal certificate verification. Host ID is the first 16 bytes of SHA-256 of its 32-byte static X25519 public key, lowercase hex.

- Host control: GET `/v1/host?host_id=<id>`.
- Android: GET `/v1/client?host_id=<id>`.
- Host data: GET `/v1/data?host_id=<id>&connection_id=<id>`.
- Relay sends control text `{"type":"connect","connection_id":"<id>"}`. Host opens matching data socket. Relay sends both sides text `{"type":"ready"}`, after which only binary data relayed.
- One online control socket per host ID, up to 64 hosts and 16 data connections per host. Global authorized upgrade rate limited to 10 per second, burst 64. No routing history. Relay sends ping control frames; peer must pong. On host control loss, all its streams close; reconnect and restore from a fresh snapshot, never replay mutations.

Host IDs are routing identifiers, not authenticators: a holder of the admission secret could delay/deny service by impersonating a route, but the device pins the real Host public key. Relay admission protection and E2E identity verification are separate. The relay can see identifiers, traffic timing and encrypted frame sizes.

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

## Application messages (all encrypted)

Request: `{"type":"request","id":"unique string","method":"snapshot","params":{}}`
Response: `{"type":"response","id":"same","result":{...}}` or `{"type":"response","id":"same","error":{"code":"...","message":"..."}}`.
All requests explicit allowlist; no arbitrary RPC forwarding.

| Method | Params | Result |
|---|---|---|
| snapshot | {} | raw Herdr session.snapshot result |
| pane.read | pane_id, terminal_id (recommended), source (recent/visible/recent-unwrapped), lines (1–200) | raw Herdr pane.read result |
| terminal.open | pane_id, terminal_id (required for control), mode observe/control, cols, rows | stream_id |
| terminal.input | stream_id, data (standard base64, ≤4096 decoded bytes) | ok |
| terminal.resize | stream_id, cols, rows | ok |
| terminal.close | stream_id | ok |

Observe is default, permits no input/resize and does not take ownership. Selecting control explicitly invokes Herdr's writable terminal attach with takeover. Input goes to the server-owned terminal ID resolved on open, not current focus. Control requires the current terminal_id and a mismatch rejects as stale; observation may omit terminal_id. Dimensions bounded, max four streams per peer. Separate agent.prompt is intentionally unsupported: Herdr lacks atomic occupant guards; use explicit control and send text/Enter once you've observed the chosen terminal. The server does not replay input.

Event: `{"type":"event","event":"snapshot.invalidated"}`. Refetch authoritative snapshot (don't replay state changes). Terminal stream after open response:
`{"type":"terminal.output","stream_id":"...","data":"<standard base64 ANSI>","full":true,"width":80,"height":24,"seq":1}`. Each chunk ≤24KiB decoded; full true only first chunk of full repaint, seq shared if split. Concatenate before ANSI parsing or use a streaming ANSI renderer. `{"type":"terminal.closed","stream_id":"..."}` ends stream. Closing the phone connection releases its resources without stopping Herdr's terminals. Oversize snapshots return explicit too_large, not partial data.

The local Herdr daemon owns the actual PTYs and execution state; the relay and device never spawn agents directly.
