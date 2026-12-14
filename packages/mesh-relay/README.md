# @peepsick/usb-mesh-relay

Self-hosted WSS relay for **USB Agent Mesh federation phase 7.1**. It is a
transport with routing policy — **not** an identity, trust or policy authority.

```bash
npx tsc -p packages/mesh-relay/tsconfig.json
node packages/mesh-relay/bin/usb-mesh-relay.mjs \
  --port 8787 --tls-cert relay.crt.pem --tls-key relay.key.pem --state ./relay-state
```

Startup prints the relay id (`usb-mesh-relay:<base32 fingerprint>`), which each
node pins with:

```bash
usb mesh federation init --relay wss://relay.example:8787 \
  --relay-key usb-mesh-relay:... --workspace ws_...
```

## What it does (7.1)

- TLS **1.3 only** (`wss://`); optional mutual TLS with `--tls-client-ca FILE`.
- Issues a fresh signed `relay.challenge`; verifies `node.hello` node-key proof,
  timestamp window, node-id/key match and nonce single use (replay cache).
- Routes node-signed `pair.request` / `pair.approve` / `pair.deny` and
  `federation.revoke` / `federation.unpair` frames between live sessions.
- Revocation: records the revoked node id durably, fans out the node-signed
  frame, sends a signed revocation snapshot (generation + digest), and
  **terminates the revoked node's live connections immediately**. Reconnects are
  refused.
- Health: authenticated `relay.health` over WSS and `GET /health` on the
  loopback HTTP listener (status, counters, TLS version, limits). No keys/tokens.
- Limits: max frame size, per-connection message rate, connection cap, idle
  timeout, bounded outbound queue.
- Structured JSON logs with ids/counters only — never keys, tokens or payloads.

## What it deliberately does not do

- **No authorization.** The relay cannot mint, rotate or vouch for a node, and it
  has no code path that creates membership. Membership exists only because two
  operators ran `federation pair` and `federation approve`.
- **No store-and-forward event replication.** 7.1 has no batch envelope at all.
  Pairing/revocation frames are only routed to live sessions; an offline target
  gets `relay.peer_unavailable`. Event replication is 7.2 and is **not started**.
- No cross-node locks/tasks (7.3, **not started**), no hosted SaaS, no database.
- No node private keys: it never receives them.

## Flags

| Flag | Meaning |
|---|---|
| `--port N` | listen port (default 8787, `0` = ephemeral) |
| `--host HOST` | bind host (default `127.0.0.1`) |
| `--tls-cert FILE` / `--tls-key FILE` | PEM certificate/key (required, TLS 1.3) |
| `--tls-client-ca FILE` | require mutual TLS signed by this CA |
| `--state DIR` | relay key + revoked set (0600, atomic) |
| `--pairing-ttl-ms N` | pairing request TTL (max 600000) |
| `--max-frame-bytes N` | max frame (default 262144) |
| `--max-connections N` | concurrent socket cap (default 64) |
| `--max-messages-per-minute N` | per-connection rate limit (default 240) |
| `--idle-timeout-ms N` | idle close (default 90000) |
| `--queue-limit N` | bounded outbound queue (default 64) |
| `--json` | single JSON startup line, silence structured logs |

`--json` is intended for supervisors/tests; normal operation prints one JSON log
line per event.

## State and trust

`<state>/relay.key` (0600) is the relay's Ed25519 transport identity;
`<state>/relay.json` (0600) holds the revoked node id set and its monotonic
generation. Both survive restarts, so the relay id (and therefore the node pin)
and the revoked set are stable. Losing `relay.key` changes the relay id and
forces operators to re-pin — that is intentional.

The relay-signed revocation snapshot is a **freshness/liveness** statement. Nodes
still make the authorization decision; if the snapshot is missing, stale,
rolled back or wrongly signed, node-side authorization fails closed.

## Tests / evidence

- `node scripts/check-federation-7.1.mjs` — offline, real relay + real node
  daemons, TLS 1.3, attack cases (spoofing, replayed handshake, malicious relay,
  revocation termination, limits).
- `evidence/federation/2026-12-14/` — same-host loopback run (explicitly **not**
  physical multi-machine validation).

Dependencies: `ws` only, plus `node:*` (`node:crypto`, `node:https`,
`node:stream`). No npm package beyond `ws` was added.

## Residual risks (documented, not hidden)

- The revoked-node set is a routing/availability policy, not authorization. Any
  authenticated node can ask the relay to terminate another node's transport
  connection (availability denial). Node-side membership and authorization are
  unaffected: a peer revocation only applies if it is signed by a paired node.
  The relay verifies a revocation frame's node signature and signer id before
  recording the target, so a third party cannot forge one.
- A compromised paired node can revoke its peers (it can already send signed
  frames as itself); operators rotate/re-pair.
- The relay sees routing metadata (node ids, workspace ids, connection times).
  It never sees node private keys or pairing tokens, and 7.1 carries no message
  content (7.2 E2E design untouched).
- `GET /health` is unauthenticated on the bind address (default `127.0.0.1`);
  bind carefully if reverse-proxied.
