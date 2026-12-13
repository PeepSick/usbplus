# @peepsick/usb-mesh

USB Agent Mesh core runtime. **Phases 1–3**: protocol envelopes, Ed25519 agent
identity, an append-only `FileStore`, a loopback daemon with presence/heartbeat,
a SHA-256 audit chain, the phase-2 communication engine (direct/team/task/
broadcast/supervisor messages, inboxes, acknowledgements, retry/backoff,
dead-lettering, history paging, the `mesh_*` MCP surface), and phase-3
coordination: confined per-agent workspaces, managed transfers, resource locks
with leases/fencing and operator-resolvable conflict records.

> **There is no agent support in phases 1–3.** The test suites connect
> *simulated transport clients* with real Ed25519 identities over the real local
> WebSocket/HTTP transport. They are not Claude Code, Codex or any vendor agent,
> and no output, README or suite may claim otherwise. Real adapters are phase 6.

## What exists

| Area | Phase 1–3 |
|---|---|
| Protocol | `usb-mesh-protocol/v1` envelope, 21 frozen message types, presence/task/lock/trust enums, validators, opaque cursors; channel kinds DIRECT/TEAM/TASK/BROADCAST/SUPERVISOR; canonical resource ids `<kind>:<value>` for the ten resource kinds |
| Identity | Ed25519 keypairs, `agent_id = usb-mesh:<base32 fingerprint>`, signed envelopes, signed adapter-manifest verification shape (no adapter implementations), operator-only trust changes |
| Store | `MeshStore` interface, `FileStore`: `events.jsonl` fsync per append, `snapshot-<seq>.json`, `indexes/`, `deadletters.jsonl`, `daemon.lock` via `O_EXCL`, torn-tail recovery, replay, event-id dedupe; phase-3 workspaces/resources/locks/conflicts/transfers projections |
| Delivery | per-recipient inbox, `POST /mesh/v1/messages/<id>/ack` + WS `ack`, at-least-once, retry/backoff, dead-letter after N attempts, `message_id` idempotency, ordering only inside `workspace+channel`/`task`, history paging |
| Workspace | `~/.usb-mesh/<ws>/agents/<agent-dir>/` (0700) + `shared/` (0700); path confinement (no absolute path, no `..`, no symlink component, no cross-agent root); `usb-mesh-transfer/v1` manifests, atomic copy into `incoming/<msg_id>/`, 25 MB limit, SHA-256, recipient accept |
| Resources | ten kinds (`file`, `directory`, `port`, `process`, `database`, `git-branch`, `worktree`, `test-environment`, `build-environment`, `custom`); SHARED/READ coexist, WRITE/EXCLUSIVE single-holder; leases with lazy expiry and no reaper race; per-resource fencing token; conflict records + `CONFLICT` message to the holder; operator `deny`/`revoke_holder`/`queue`; operator force-unlock; operator trust route |
| Audit | SHA-256 hash chain (`prev_hash`/`hash`), verification, tamper-detection test hook; lock/conflict/trust/workspace/transfer mutations audited |
| Runtime | HTTP + WebSocket daemon bound to `127.0.0.1`, ephemeral port, scoped session tokens, operator token for command routes, presence/heartbeat lease expiry, event replay, graceful start/stop, team channel registry, WS `lock`/`unlock`/`renew` frames and event subscriptions |
| MCP | `usb mesh mcp --agent <id>`: stdio JSON-RPC exposing only `mesh_register`, `mesh_heartbeat`, `mesh_send`, `mesh_inbox`, `mesh_ack`, `mesh_status`, `mesh_lock`, `mesh_unlock`, `mesh_renew`, `mesh_resources`, `mesh_transfer_send`, `mesh_transfer_list` (12 tools) |
| CLI | `usb mesh init`, `up`, `status`, `agents`, `send`, `inbox`, `bind`, `mcp`, `lock`, `unlock`, `renew`, `resources`, `conflicts`, `workspace`, `transfer send|list` |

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

- Tasks, dependencies, handoff and decisions (phase 4).
- `/mesh` Command Center UI (phase 5).
- Any real vendor adapter (phase 6).
- Trust-level gating of BROADCAST: registration cannot reach `VERIFIED` until the operator
  trust route is called (phase 3 adds that route, but phase-2 broadcast behaviour is unchanged).
- Process supervision, kill or remediation actions — locks are **advisory** and grant no
  execution authority.
- A Postgres backend (phase 7).

Phase-3 limits, stated so the lock model is not over-read: a lock cannot bind a tool that does
not speak the mesh; the `EXCLUSIVE` "heartbeat within 30 s" precondition is not enforced yet;
presence-tied early lease release is deferred; `queue` records the operator decision without a
waiter queue (phase 4). Lease expiry is lazy (no background reaper) so a restart may expire a
lease rather than resurrect ownership.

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

# 7. Phase 3: workspace, locks, conflicts, transfers
node packages/mesh/bin/usb-mesh.mjs workspace --json
node packages/mesh/bin/usb-mesh.mjs lock file:src/auth.ts --mode WRITE --lease-ms 120000
node packages/mesh/bin/usb-mesh.mjs renew file:src/auth.ts --lease-ms 120000
node packages/mesh/bin/usb-mesh.mjs unlock file:src/auth.ts
node packages/mesh/bin/usb-mesh.mjs resources --json
node packages/mesh/bin/usb-mesh.mjs conflicts --json      # operator token
node packages/mesh/bin/usb-mesh.mjs transfer send --to usb-mesh:<fingerprint> --path notes.txt
node packages/mesh/bin/usb-mesh.mjs transfer list --sent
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

Phase 3 coordination uses the same client:

```ts
// a and b are connected MeshClients (see above)
const grant = await a.lock("file:src/auth.ts", { mode: "WRITE", leaseMs: 120_000 });
await b.lock("file:src/auth.ts", { mode: "WRITE" }).catch((error) => {
  // 409 with body.holders[0].agent_id === a.agentId
});
await a.renew("file:src/auth.ts", { lockId: grant.lock.lock_id });
await a.unlock("file:src/auth.ts", { lockId: grant.lock.lock_id });

// Operator-only trust change (the operator token is read from the state dir)
await a.setTrust(b.agentId, "VERIFIED");

// Managed transfer: copy a file from a's workspace into b's incoming/<msg_id>/
const [manifest] = await a.transferSend({ recipients: [b.agentId], path: "notes.txt" });
await b.acceptTransfer(manifest.transfer_id);
```

Message ingest verifies provenance, classifies the channel and stores the
envelope; the runtime then owns delivery. `inbox` may return the same message
again after a disconnect — delivery is at-least-once and duplicate suppression is
the receiver's `message_id` check, never an exactly-once claim.

## Tests

```bash
node scripts/check-mesh-1.mjs
node scripts/check-mesh-2.mjs
node scripts/check-mesh-3.mjs
node scripts/run-mesh-adversarial.mjs
```

All suites are offline, use a sandboxed `HOME`/temp directory and build the package
first. The phase suites print:

```text
phase 1: two simulated transport clients, not agent support
phase 2: two simulated transport clients, direct messaging and recovery (no vendor agent support claimed)
phase 3: two simulated transport clients, real locks/leases/fencing/conflicts and workspace transfers (no vendor agent support claimed)
```

The adversarial runner covers eight suites (identity, authorization, audit-integrity,
event-replay, recovery, mcp-tools, resource-locks, workspace-isolation) and writes
`artifacts/security/agent-mesh-adversarial-report.json`; only `PASS` exits zero.
