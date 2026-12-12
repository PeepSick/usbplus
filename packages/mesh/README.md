# @peepsick/usb-mesh

USB Agent Mesh core runtime. **Phases 1–2**: protocol envelopes, Ed25519 agent
identity, an append-only `FileStore`, a loopback daemon with presence/heartbeat,
a SHA-256 audit chain, and the phase-2 communication engine — direct/team/task/
broadcast/supervisor messages, per-recipient inboxes, acknowledgements,
retry/backoff, dead-lettering, history paging and the `mesh_*` MCP surface.

> **There is no agent support in phases 1–2.** The test suites connect
> *simulated transport clients* with real Ed25519 identities over the real local
> WebSocket/HTTP transport. They are not Claude Code, Codex or any vendor agent,
> and no output, README or suite may claim otherwise. Real adapters are phase 6.

## What exists

| Area | Phase 1–2 |
|---|---|
| Protocol | `usb-mesh-protocol/v1` envelope, 21 frozen message types, presence/task/lock/trust enums, validators, opaque cursors; channel kinds DIRECT/TEAM/TASK/BROADCAST/SUPERVISOR |
| Identity | Ed25519 keypairs, `agent_id = usb-mesh:<base32 fingerprint>`, signed envelopes, signed adapter-manifest verification shape (no adapter implementations) |
| Store | `MeshStore` interface, `FileStore`: `events.jsonl` fsync per append, `snapshot-<seq>.json`, `indexes/`, `deadletters.jsonl`, `daemon.lock` via `O_EXCL`, torn-tail recovery, replay, event-id dedupe |
| Delivery | per-recipient inbox, `POST /mesh/v1/messages/<id>/ack` + WS `ack`, at-least-once, retry/backoff, dead-letter after N attempts, `message_id` idempotency, ordering only inside `workspace+channel`/`task`, history paging |
| Audit | SHA-256 hash chain (`prev_hash`/`hash`), verification, tamper-detection test hook |
| Runtime | HTTP + WebSocket daemon bound to `127.0.0.1`, ephemeral port, scoped session tokens, operator token for command routes, presence/heartbeat lease expiry, event replay, graceful start/stop, team channel registry |
| MCP | `usb mesh mcp --agent <id>`: stdio JSON-RPC exposing only `mesh_register`, `mesh_heartbeat`, `mesh_send`, `mesh_inbox`, `mesh_ack`, `mesh_status` |
| CLI | `usb mesh init`, `up`, `status`, `agents`, `send`, `inbox`, `bind`, `mcp` |

## Local security model (phase 1)

`127.0.0.1` is not an authorization boundary. A page on another origin can be rebound to
loopback, and any local process can open a socket, so the daemon enforces:

| Control | Behaviour |
|---|---|
| **Host allowlist** | `Host` must be `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`; anything else is `403 host_not_allowed` (DNS rebinding). |
| **Origin allowlist** | HTTP/WS requests that carry an `Origin` must match the daemon's loopback origin; `403 origin_not_allowed` otherwise. A missing `Origin` is a native CLI/adapter client and is allowed. |
| **JSON-only bodies** | POST bodies must be `application/json`; `415 content_type_must_be_json`. This forces a CORS preflight cross-site and kills the `text/plain` simple-request CSRF shape. The daemon sends no CORS headers. |
| **Operator token** | `operator.token` is `0600`; only its SHA-256 hash is stored in `store.json` / `daemon.json`; it is never written to the event log or audit chain and never logged. Reading it refuses a file with group/other bits (`POSIX`). Operator routes are rate-limited. |
| **Agent auth** | Registration uses a signed proof; every message is signature-verified before it is stored; sessions are scoped and short-lived; an agent token is refused on operator routes. |
| **Audit** | Refusals are audited (`unauthorized`, `rate_limited`, …) in the SHA-256 chain. |

**Residual risks, stated honestly:**

- Any process running as the **same OS user** can read `operator.token`; `0600` protects
  against other users, not same-user malware. A future phase can bind the token to an OS
  keychain or check peer credentials on a Unix socket.
- Windows has no POSIX mode bits; the `0600` intent relies on the per-user profile ACL and
  is documented, not enforced.
- There is no TLS on loopback and none is planned; remote operation is phase 7.

Regression coverage lives in `scripts/check-mesh-1.mjs`: host spoof, cross-origin HTTP,
`text/plain` CSRF, cross-origin WS upgrade, world-readable token refusal, token leakage in
discovery/event/audit files.

## What does not exist yet

- Resource locks, leases and conflicts (phase 3).
- Tasks, dependencies, handoff and decisions (phase 4).
- `/mesh` Command Center UI (phase 5).
- Any real vendor adapter or `mesh_lock`/`mesh_task*`/`mesh_decision*` tool (phase 3–6).
- Trust-level gating of BROADCAST: registration cannot reach `VERIFIED` until a trust
  path exists, so phase 2 accepts broadcasts from registered agents and rate-limits them.
- A Postgres backend (phase 7).

Nothing in the mesh grants execution, authorization or remediation authority.
The existing 12 read-only `usb_*` MCP tools and the plugin contract are untouched.

## Usage

```bash
# 1. Build (this repo has no npm workspaces; every package builds with tsc)
npx tsc -p packages/mesh/tsconfig.json

# 2. Create the workspace state dir, operator token and local identity
node packages/mesh/bin/usb-mesh.mjs init
# workspace: ws_...
# state dir: ~/.usb-mesh/ws_...

# 3. Run the daemon in the foreground (127.0.0.1, ephemeral port)
node packages/mesh/bin/usb-mesh.mjs up

# 4. In another shell
node packages/mesh/bin/usb-mesh.mjs status --json
node packages/mesh/bin/usb-mesh.mjs agents

# 5. Phase 2 messaging (the local CLI identity is used as the sender)
node packages/mesh/bin/usb-mesh.mjs send --to usb-mesh:<fingerprint> --text "hello" --ack
node packages/mesh/bin/usb-mesh.mjs inbox --json

# 6. MCP access surface and project-scope binding
node packages/mesh/bin/usb-mesh.mjs mcp --agent claude-code
node packages/mesh/bin/usb-mesh.mjs bind --agent claude-code --project .
```

Via the product CLI, once the package is built:

```bash
usb mesh init
usb mesh up
usb mesh status --json
```

`usb.sh` resolves the entry through `${USB_MESH_BIN}`, then
`$USB_SELF_DIR/usb-mesh.mjs`, then `../mesh/bin/usb-mesh.mjs` (repo checkout), and
exits `2` with a clear message when the package is not installed.

State lives under `~/.usb-mesh/` (override with `USB_MESH_HOME`): directories
`0700`, files `0600`. The operator token is `operator.token` (0600); `daemon.json`
carries only its hash. The private agent key lives under `identity/`, never in the
workspace store.

## Programmatic use

```ts
import { initWorkspace, startDaemon, generateIdentity } from "@peepsick/usb-mesh";
import { MeshClient } from "@peepsick/usb-mesh/client";

const workspace = initWorkspace({ createIdentity: true });
const daemon = await startDaemon({ stateDir: workspace.state_dir });
const a = await MeshClient.connect({ stateDir: workspace.state_dir, identity: generateIdentity() });
const b = await MeshClient.connect({ stateDir: workspace.state_dir, identity: generateIdentity() });

await a.heartbeat("ONLINE");
await b.heartbeat("ONLINE");

b.onEvent((event) => console.log(event.type, event.payload));
// a disappears without heartbeats → lease expiry → presence.changed DISCONNECTED

// Phase 2: direct messaging with an explicit acknowledgement
const sent = await a.sendMessage({
  recipient_agent_id: b.agentId,
  message_type: "MESSAGE",
  payload: { text: "hello" },
  acknowledgement_required: true,
});
const page = await b.inbox();
await b.ack(sent.message_id, "RECEIVED");

await a.close();
await b.close();
await daemon.stop();
```

Message ingest verifies provenance, classifies the channel and stores the
envelope; the runtime then owns delivery. `inbox` may return the same message
again after a disconnect — delivery is at-least-once and duplicate suppression is
the receiver's `message_id` check, never an exactly-once claim.

## Tests

```bash
node scripts/check-mesh-1.mjs
node scripts/check-mesh-2.mjs
```

Both suites are offline, use a sandboxed `HOME`/temp directory, build the package
first, and print:

```text
phase 1: two simulated transport clients, not agent support
phase 2: two simulated transport clients, direct messaging and recovery (no vendor agent support claimed)
```
