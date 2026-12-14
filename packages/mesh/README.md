# @peepsick/usb-mesh

USB Agent Mesh core runtime. **Phases 1–4 core + phase 6 adapter contract**:
protocol envelopes, Ed25519 agent identity, an append-only `FileStore`, a loopback
daemon with presence/heartbeat, a SHA-256 audit chain, the phase-2 communication
engine (direct/team/task/broadcast/supervisor messages, inboxes,
acknowledgements, retry/backoff, dead-lettering, history paging, the `mesh_*`
MCP surface), phase-3 coordination (confined per-agent workspaces, managed
transfers, resource locks with leases/fencing and operator-resolvable conflict
records), phase-4 orchestration (task registry with a dependency DAG, audited
handoff, append-only decisions and operator-managed Councils) and phase-6
adapters: the three-state capability contract, signed `usb-mesh-adapter/v1`
manifests, handshake negotiation against the daemon/MCP surface, the honest
matrix and the evidence-bundle verifier. The phase-5 Command Center UI lives in
the app, not this package.

> **Families A, B, C and D each have one real-runtime bundle (4/4) — that is *not*
> capability parity.** `evidence/<adapter>/2026-12-14/` holds signed
> `runtime_observed` bundles for Claude Code 2.1.330, Codex CLI 0.171.0, OpenCode
> 2.1.4 (family A), the family-B `mesh-ws-adapter.mjs` WebSocket push process, the
> family-C `mesh-poll-adapter.mjs` HTTP poll process and the one-shot `usb mesh`
> CLI (family D). Each proves registration, heartbeat, a real DIRECT round trip
> with an ACK and a WRITE lock; they are verified with a pinned publisher key.
> `verify` without that pin reports `degraded: publisher_not_trusted` by design.
> Only `events.subscribe` on family B is `supported`, because only a real server
> push proves it. Mutation/task/observation cells stay `degraded`/`unsupported`
> with their reasons, and the fixture-labelled bundles the suites write are never
> evidence of agent support.

## What exists

| Area | Phase 1–4 core, phase 6 adapters |
|---|---|
| Protocol | `usb-mesh-protocol/v1` envelope, 21 frozen message types, presence/task/lock/trust enums, validators, opaque cursors; channel kinds DIRECT/TEAM/TASK/BROADCAST/SUPERVISOR; canonical resource ids `<kind>:<value>` for the ten resource kinds |
| Identity | Ed25519 keypairs, `agent_id = usb-mesh:<base32 fingerprint>`, signed envelopes, signed adapter-manifest verification shape, operator-only trust changes |
| Adapters | `usb-mesh-adapter/v1` manifest (canonical JSON, Ed25519 publisher signature, artifact `integrity_hash`, not-before/expiry, closed capability + permission vocabularies), families A/B/C/D, negotiation with unknown-capability refusal, honest registry (`ADAPTER_MATRIX`), evidence-bundle verifier and recorder; the transport-independent `TransportAdapter`/`AdapterCore` SDK with a WebSocket transport (`usb mesh ws-adapter`, family B) and an HTTP `PollTransport` (`usb mesh poll-adapter`, family C); unsigned local manifests are `UNVERIFIED` and never `supported` |
| Store | `MeshStore` interface, `FileStore`: `events.jsonl` fsync per append, `snapshot-<seq>.json`, `indexes/`, `deadletters.jsonl`, `daemon.lock` via `O_EXCL`, torn-tail recovery, replay, event-id dedupe; phase-3 workspaces/resources/locks/conflicts/transfers projections |
| Delivery | per-recipient inbox, `POST /mesh/v1/messages/<id>/ack` + WS `ack`, at-least-once, retry/backoff, dead-letter after N attempts, `message_id` idempotency, ordering only inside `workspace+channel`/`task`, history paging |
| Workspace | `~/.usb-mesh/<ws>/agents/<agent-dir>/` (0700) + `shared/` (0700); path confinement (no absolute path, no `..`, no symlink component, no cross-agent root); `usb-mesh-transfer/v1` manifests, atomic copy into `incoming/<msg_id>/`, 25 MB limit, SHA-256, recipient accept |
| Resources | ten kinds (`file`, `directory`, `port`, `process`, `database`, `git-branch`, `worktree`, `test-environment`, `build-environment`, `custom`); SHARED/READ coexist, WRITE/EXCLUSIVE single-holder; leases with lazy expiry and no reaper race; per-resource fencing token; conflict records + `CONFLICT` message to the holder; operator `deny`/`revoke_holder`/`queue`; operator force-unlock; operator trust route |
| Audit | SHA-256 hash chain (`prev_hash`/`hash`), verification, tamper-detection test hook; lock/conflict/trust/workspace/transfer/task/handoff/decision/council mutations audited |
| Runtime | HTTP + WebSocket daemon bound to `127.0.0.1`, ephemeral port, scoped session tokens, operator token for command routes, presence/heartbeat lease expiry, event replay, graceful start/stop, team channel registry, WS `lock`/`unlock`/`renew` frames and `TASK`/`DECISION`/`COUNCIL` event subscriptions |
| Tasks | task registry with the PRD fields; nine frozen states with validated transitions; dependency DAG that refuses cycles and self-edges; a dependency-blocked task is `BLOCKED`/`dependencies_unmet` and becomes `QUEUED` event-driven when the last dependency completes; one assignee (duplicate claim/assignment refused); owner-only status moves; false completion refused (owner, `IN_PROGRESS`, result required); operator-only create/assign/cancel/reassign; recorded `on_agent_lost: BLOCKED` policy (a lost owner is never silently reassigned); eight-part handoff packet, offer/accept/decline/expire, ownership moves with an audit entry and no trust/permission/resource transfer |
| Decisions | append-only versioned decisions (`statement`/`proposal`, `alternatives`, `owner`, `version`, `supersedes`, votes/acks, `objections`, `minority_opinions`, `passed`); one vote per member per version, duplicate/replay refused, identity from the session only; a supersede adds a version and keeps the history and minority opinions; operator-managed Councils with fixed members, `MAJORITY`/`UNANIMOUS` threshold and quorum; no agent route can add a member or change a threshold; every version stores `authority: {record_only, grants_trust:false, grants_resources:false, overrides_operator:false, executes_action:false}` and an authority-requesting payload is refused (`council_authority_denied`) |
| MCP | `usb mesh mcp --agent <id>`: stdio JSON-RPC exposing only `mesh_*` tools (23): `mesh_register`, `mesh_heartbeat`, `mesh_send`, `mesh_inbox`, `mesh_ack`, `mesh_status`, `mesh_lock`, `mesh_unlock`, `mesh_renew`, `mesh_resources`, `mesh_transfer_send`, `mesh_transfer_list`, `mesh_task_create`, `mesh_task_assign`, `mesh_task_update`, `mesh_task_list`, `mesh_task_handoff`, `mesh_task_handoff_accept`, `mesh_decision_propose`, `mesh_decision_vote`, `mesh_decision_list`, `mesh_council_create`, `mesh_council_list`; the operator-authority tools fail closed with `operator_authority_required` unless the operator token was delegated to the server's environment |
| CLI | `usb mesh init`, `up`, `status`, `agents`, `send`, `inbox`, `bind`, `mcp`, `lock`, `unlock`, `renew`, `resources`, `conflicts`, `workspace`, `transfer send|list`, `task create|list|show|assign|claim|status|handoff|accept|decline|cancel|depends`, `decision propose|vote|object|list|show|supersede`, `council create|list|show|join|leave`, `ws-adapter`, `poll-adapter`, `adapters list|show|verify|bind|record` (offline; `verify` exits 2 unless the bundle is supported or `--allow-degraded`) |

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

- `/mesh` Command Center UI, including the task board and decision registry screens (in the app, not this package).
- Vendor *model* integration inside the package: the family-A rows are config bindings plus an MCP server, and families B/C are generic adapter processes (`ws-adapter`, `poll-adapter`) — no vendor SDK is embedded and none is required.
- Push for family C: `poll-adapter` is HTTP polling only; it deliberately reports `events.subscribe` `unsupported`.
- Trust-level gating of BROADCAST: registration cannot reach `VERIFIED` until the operator
  trust route is called (phase 3 adds that route, but phase-2 broadcast behaviour is unchanged).
- Process supervision, kill or remediation actions — locks are **advisory** and grant no
  execution authority.
- A Postgres backend (phase 7).

Phase-3 limits, stated so the lock model is not over-read: a lock cannot bind a tool that does
not speak the mesh; the `EXCLUSIVE` "heartbeat within 30 s" precondition is not enforced yet;
presence-tied early lease release is deferred; `queue` records the operator decision without a
waiter queue. Lease expiry is lazy (no background reaper) so a restart may expire a
lease rather than resurrect ownership.

Phase-4 limits, stated so the Council is not over-read: a decision is a **record**, never an
execution — it cannot change a trust level, grant a resource, override an operator denial or a
Trust Security approval, add a Council member, change a threshold, or run an action; any
execution is a separate operator action audited on its own. A Council decision is gated on
membership (the operator's explicit delegation) while a non-Council decision still requires
`VERIFIED`+. `/mesh` project grouping is a reserved default project id in phase 4 (there is no
projects surface yet). Cancel does not cascade; dependents stay `BLOCKED`. There is no
auto-assignment: `required_capabilities` and `resources` are declarations that grant nothing.
The handoff supervisor path is the operator reassignment route; `HANDOFF` is not emitted as a
wire message in phase 4 (the frozen 21 message types are unchanged).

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

# 8. Phase 4: tasks, handoff, decisions, Council (operator token for operator verbs)
node packages/mesh/bin/usb-mesh.mjs task create --title "wire the reporter" --depends-on task_... --json
node packages/mesh/bin/usb-mesh.mjs task assign task_... --to usb-mesh:<fingerprint>
node packages/mesh/bin/usb-mesh.mjs task list --status BLOCKED --json
node packages/mesh/bin/usb-mesh.mjs task claim task_...                    # agent
node packages/mesh/bin/usb-mesh.mjs task status task_... IN_PROGRESS       # owner
node packages/mesh/bin/usb-mesh.mjs task status task_... COMPLETED --result "reporter landed"
node packages/mesh/bin/usb-mesh.mjs task handoff task_... --to usb-mesh:<fingerprint> \
  --context "..." --completed "..." --remaining "..." --files src/a.ts \
  --decisions dec_... --issues "none" --resources file:src/a.ts --next "..."
node packages/mesh/bin/usb-mesh.mjs council create --name design --members id1,id2 --threshold MAJORITY
node packages/mesh/bin/usb-mesh.mjs decision propose --title "error policy" --statement "retry once" \
  --alternative "retry once" --alternative "fail fast" --council council_...
node packages/mesh/bin/usb-mesh.mjs decision vote dec_... --vote ACKNOWLEDGE
node packages/mesh/bin/usb-mesh.mjs task cancel task_...                    # operator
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

Phase 4 coordination uses the same client:

```ts
// a and b are connected MeshClients (see above)
const taskA = await a.createTask({ title: "tokenize the input" });          // operator
const taskB = await a.createTask({ title: "build the reporter", dependencies: [taskA.task_id] });
// taskB is BLOCKED until taskA is COMPLETED, then becomes QUEUED on its own
await a.assignTask(taskA.task_id, a.agentId);
await a.setTaskStatus(taskA.task_id, "IN_PROGRESS");
await a.setTaskStatus(taskA.task_id, "COMPLETED", { result: { summary: "tokenizer landed" } });

await a.assignTask(taskB.task_id, a.agentId);
await a.setTaskStatus(taskB.task_id, "IN_PROGRESS");
const offer = await a.offerHandoff(taskB.task_id, b.agentId, {
  task_context: "reporter half written",
  completed_work: "tokenizer done",
  remaining_work: "reporter wiring",
  modified_files: ["src/parser.ts"],
  relevant_decisions: [],
  known_issues: [],
  required_resources: ["file:src/parser.ts"],
  next_recommended_action: "start at src/reporter.ts",
});
await b.acceptHandoff(taskB.task_id, offer.handoff_id); // ownership moves, nothing else

// Council: operator-managed, record-only
const council = await a.createCouncil({ name: "design", members: [a.agentId, b.agentId] });
const decision = await a.proposeDecision({
  title: "reporter error policy",
  statement: "retry once, then report a failure",
  alternatives: [{ option_id: "retry", description: "retry once" }],
  councilId: council.council_id,
});
await a.voteDecision(decision.decision_id, "ACKNOWLEDGE");
const passed = await b.voteDecision(decision.decision_id, "ACKNOWLEDGE");
// passed.passed === true and passed.authority.executes_action === false: a record, not an action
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
node scripts/check-mesh-4.mjs
node scripts/run-mesh-adversarial.mjs
```

All suites are offline, use a sandboxed `HOME`/temp directory and build the package
first. The phase suites print:

```text
phase 1: two simulated transport clients, not agent support
phase 2: two simulated transport clients, direct messaging and recovery (no vendor agent support claimed)
phase 3: two simulated transport clients, real locks/leases/fencing/conflicts and workspace transfers (no vendor agent support claimed)
phase 4: three simulated transport clients, a dependency DAG with event-driven unblocking, audited handoff, append-only decisions and a non-executing Council (no vendor agent support claimed)
```

The adversarial runner covers ten suites (identity, authorization, audit-integrity,
event-replay, recovery, mcp-tools, resource-locks, workspace-isolation, task-execution,
council) and writes `artifacts/security/agent-mesh-adversarial-report.json`; only `PASS`
exits zero.

## Phase 7.1 — federation (off by default)

The package now also exports `packages/mesh/src/federation/*`: a persistent
Ed25519 node identity (`node_id = usb-mesh-node:<base32>`), the node federation
state (`UNPAIRED/PAIRING/PAIRED/DEGRADED/REVOKED`), operator pairing with
one-time workspace/node-bound tokens, local revocation with a signed broadcast
and a relay-signed revocation-freshness gate, a WSS client to the self-hosted
relay (`packages/mesh-relay`) and a federation node daemon.

```bash
usb mesh federation init --relay wss://relay:8787 --relay-key usb-mesh-relay:... --workspace ws_...
usb mesh federation status --json
usb mesh federation pair --workspace ws_... --peer usb-mesh-node:...     # prints a one-time code
usb mesh federation approve --code CODE                                  # on the peer
usb mesh federation revoke --node usb-mesh-node:...                      # local + broadcast
usb mesh federation unpair --node usb-mesh-node:...
usb mesh federation health --json
usb mesh federation up                                                   # relay link daemon
```

Boundaries that are part of the contract, not implementation detail:

- **Off by default.** No key, state, socket or background process exists until
  `federation init`; the local daemon never imports federation at startup, and
  local-only phases 1–6 behavior is unchanged (D11).
- **The relay cannot authorize a node.** Membership comes only from pairing
  records created by the two operators (`pair` + `approve`). A relay message
  claiming authorization is refused and recorded.
- **Revocation is local first.** The signed record and local revocation set are
  written before any network I/O; if the relay is down the peer is still
  refused. Revoked node ids stay in the set so replay stays rejected.
- **No 7.2/7.3.** There is no batch replication, receive cursor, receipt, E2E
  DIRECT content, cross-node lock or task handoff. Those sections of the 7.0
  spec remain specification only.
- Keys/tokens never enter logs, status output or evidence; pairing state stores
  only the token hash.

The federation suite is `node scripts/check-federation-7.1.mjs` (offline, real
relay + real node daemons, 3 OS). Phase 7.1 evidence lives in
`evidence/federation/2026-12-14/` and is labelled same-host/loopback, **not**
physical multi-machine validation.
