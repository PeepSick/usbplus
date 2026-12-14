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
  `federation.unpair` frames between live sessions.
- **Operator authority (hardening).** `pair.request`/`pair.approve` must carry an
  operator signature over the pairing binding; the relay pins both operator
  public keys per workspace from the fully verified pairing record. A
  `federation.revoke` is applied only when it carries an operator signature over
  the exact scope (workspace + target + action + generation + freshness + nonce),
  the operator key is pinned for that workspace, the nonce is fresh and the
  generation is above the durable per-workspace high-water mark. A node-key-only
  revocation is refused (`relay.operator_signature_required`).
- Revocation: records the revoked node id durably, fans out the operator-signed
  frame, sends a signed revocation snapshot (generation + digest), and
  **terminates the revoked node's live connections immediately**. Reconnects are
  refused. Refused membership actions are durably listed in `relay.json.refusals`.
- Health: authenticated `relay.health` over WSS and `GET /health` on the
  loopback HTTP listener return **liveness/readiness only**
  (`{ok, status, protocol_version}`) � no ids, counts, keys or dependency
  versions.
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
`<state>/relay.json` (0600) holds the revoked node id set, its monotonic
generation, the **per-workspace revocation high-water mark**, the pinned
operator public keys per workspace and a bounded refusal audit. All survive
restarts, so the relay id (and therefore the node pin), the revoked set and the
operator registry/high-water are stable. A lower/equal generation after a
restart is refused (`relay.revocation_stale`). Losing `relay.key` changes the relay id and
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

- The revoked-node set is a routing/availability policy, not authorization, but a
  global revocation now needs the operator key: a compromised node key can no
  longer revoke another node (cross-node DoS). Node-side membership and
  authorization still make the final decision and fail closed.
- A compromised **operator** key is authority for that workspace (it can revoke).
  Protect it like a CA key; the relay only ever sees the public half.
- Operator pinning is trust-on-first-use from a fully verified pairing: pair
  deliberately on a fresh workspace/relay and confirm fingerprints out of band.
- Deleting `relay.json` resets the relay high-water; nodes that already saw a
  higher generation fail closed until the operator restores the state file.
- The relay sees routing metadata (node ids, workspace ids, connection times).
  It never sees node private keys or pairing tokens, and 7.1 carries no message
  content (7.2 E2E design untouched).
- `GET /health` is unauthenticated on the bind address (default `127.0.0.1`);
  bind carefully if reverse-proxied.
