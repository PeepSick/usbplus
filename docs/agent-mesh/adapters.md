# Agent adapters — contract, capability negotiation, trust and the compatibility matrix

Status: **phase 6 implemented (2026-12-14), family-B push adapter shipped and observed.** The
contract in §2–§5 is implemented in `packages/mesh/src/adapters/*` (capability types, signed
`usb-mesh-adapter/v1` manifest, negotiation against the daemon/MCP surface, honest registry,
evidence-bundle verifier), the transport-independent SDK in `packages/mesh/src/adapters/sdk/`
(`TransportAdapter` + `AdapterCore`), the real `packages/mesh/bin/mesh-ws-adapter.mjs` process, the
`usb mesh adapters list|show|verify|bind|record` CLI, and `scripts/check-mesh-6{,b}.mjs`.
**One capability cell is `supported`:** the family-B push adapter's `events.subscribe`, backed by the
signed `runtime_observed` bundle at `evidence/custom-ws/2026-12-14/`. Claude Code 2.1.330, Codex CLI
0.171.0, OpenCode 2.1.4 and the shipped one-shot CLI each have a signed `runtime_observed` bundle,
but their capability cells stay `degraded` because a pull/one-shot surface is not parity.
"unsupported" remains a valid, documented result.
Where this document and [design-brief.md](design-brief.md) disagree, the brief wins — including
its terminology: **adapter means agent connector**, `DEFAULT_ADAPTERS` entries are install
targets, mesh tools are `mesh_*`.

## 1. What an adapter is, and what it is not

| Kind | Who runs it | How it reaches the runtime | What it may honestly claim |
|---|---|---|---|
| **process adapter** | a connector process (shipped or third-party) | WebSocket (D3), HTTP for one-shot reads | push delivery, subscriptions, `healthCheck`, sub-second presence |
| **surface adapter** | nothing — a manifest plus the agent's own tool calls | `mesh_*` MCP tools, request/response only | pull delivery only; presence and delivery are `degraded` by construction |

An adapter is **not** an install target, a launcher, a permission grant, an execution path or a
remediation path: it never runs repository code (D6), never applies a fix, never holds
`execute` or `remediation` authority (D11).

**Additive by contract (D11).**

- **The existing surface is untouched.** The 12 read-only `usb_*` tools stay as they are,
  `scripts/check-mcp.py` keeps passing, and mesh tools are additive under `mesh_*` only.
- **Mesh adapters are not plugins.** Own schema (`usb-mesh-adapter/v1`), own registry, own review
  path; the permission vocabulary is *borrowed* from the plugin baseline, not its validator,
  artifacts or install path.
- **Gate A is unchanged.** The six shipped bindings (`packages/cli/bin/usb-agent-bind.mjs`) keep
  their scope, refusals and `usb-agent-binding/v1` output; an adapter adds a coordination identity
  and never rewrites, widens or replaces a binding.
- **Trust is extended, never bypassed.** Adapter identity, manifest signatures and message provenance
  use the same Ed25519 + SHA-256, fail-closed conventions as the trust bundle and signed installers;
  the mesh adds its own hash-chained audit and weakens nothing.
- **Removable.** Removing `@peepsick/usb-mesh` leaves USB+ fully working: nothing existing imports
  it, and no existing tool signature, plugin rule or trust decision may change to make an adapter
  work.

## 2. The `AgentAdapter` contract

17 PRD methods on the surfaces fixed in D3 and [protocol.md](protocol.md). Family names below
are descriptive; normative envelope type strings live in protocol.md.

| Method | Purpose | Surface | Required? | When absent |
|---|---|---|---|---|
| `initialize` | exchange manifest, protocol version, workspace binding; receive session token | WS `hello` / `mesh_register` | **required** | refused at manifest validation |
| `connect` | open the transport, attach the session | WS upgrade / `mesh_register` | **required** | refused; a surface adapter's `connect` is its first `mesh_register` |
| `disconnect` | release the session and its leases | WS close / `PRESENCE{LEAVE}` | **required** | runtime reclaims after lease TTL; `unclean-disconnect` |
| `getIdentity` | return `agent_id` + publisher key id | `mesh_register` response | **required** | refused; no anonymous participants |
| `getCapabilities` | return the declared set with states | manifest + `mesh_register` echo | **required** | refused; no declarations means rejection, not defaults |
| `getPresence` | read the roster (8 states) for self and peers | `mesh_state` / `mesh_heartbeat` | **required** | last-seen only, shown `DISCONNECTED`, never `ONLINE` |
| `sendMessage` | submit a signed envelope | `mesh_send` | **required** | refused at negotiation |
| `receiveMessage` | pull or receive pending messages | `mesh_inbox` / `mesh_read` | **required** | refused; a one-way adapter is `unsupported` for messaging |
| `publishEvent` | emit a machine event (`REPORT`, `ALERT`) | `mesh_send` | optional | messaging still works; no anomaly/progress events |
| `subscribeEvents` | register a push subscription with a cursor | WS `subscribe` frame only | optional | no push; surface adapters must poll (`mesh_read`) |
| `requestResource` | acquire a lock/lease on a file, port or process | `mesh_lock` | **required** | refused; the agent may work, but not as a mesh participant |
| `releaseResource` | release or downgrade a held lease | `mesh_unlock` | **required** | runtime reclaims at expiry; releases show as `implicit` |
| `reportActivity` | heartbeat with an activity kind (`editing`, `testing`, `idle`) | `mesh_heartbeat` | optional | liveness only; the UI activity column reads `unknown` |
| `assignTask` | accept or reject an offered task | `mesh_task_assign` / `mesh_task_update` | optional | the assignment is recorded; the agent shows `unclaimed` |
| `reportTaskStatus` | progress / blocked / done with evidence | `mesh_task_update` / `REPORT{TASK_STATUS}` | optional | `tasks.report` is `unsupported`; the task stays `IN_PROGRESS` |
| `handoffTask` | transfer ownership with a context note | `HANDOFF` via `mesh_send` | optional | runtime-mediated: old ownership closes, the target claims again |
| `healthCheck` | answer a liveness probe out of band | WS ping / `GET /health` | optional | health inferred from heartbeat, declared `degraded` with that reason |

- A missing optional method is **declared `unsupported` in the manifest**, with a reason — never an
  empty implementation that resolves successfully. A required method that resolves while doing
  nothing is a **defect**, not a degradation: indistinguishable from silent failure (D6).
- `receiveMessage` is pull for surface adapters and push for process adapters; the latency class is
  declared (`delivery: push | poll`). Mutating methods carry the session token and are idempotent
  under `message_id`/`request_id` replay (D7); adapters do not own ordering.

## 3. Capability negotiation

### 3.1 Three states, a reason, an evidence field

| State | Meaning | Required fields |
|---|---|---|
| `supported` | implemented and exercised against the real agent/runtime | `evidence`: what proved it (transcript id, date, environment) |
| `degraded` | works with a stated limitation | `reason` **and** `evidence` for the part that does work |
| `unsupported` | not available | `reason` |

States are lower-case in prose and manifest JSON; `schema.md` stores them upper-case with
`verification_method` (`RUNTIME_OBSERVED`|`FIXTURE`|`DECLARED`). `evidence` answers **how was this
verified?** — e.g. `runtime:claude-code/2.1.7 ws-session 2026-12-11` or `operator-attested`; `mock`,
`assumed` and `per upstream docs` are not evidence, so a capability resting on them is `unsupported`
(D10). Three defect classes block review: **silent failure** (call succeeds, effect missing, nothing
reported); **claimed-but-unimplemented** (`supported` with no evidence, or evidence from a fixture
that never crossed a process boundary); **downgrade drift** (`supported` at handshake, `degraded` in
practice, no event recorded when it changed).

### 3.2 Handshake flow

```
adapter process                    mesh daemon
  initialize(manifest) ───────────▶ verify signature · integrity · publisher key
                                    check protocol version range and capability vocabulary
  ◀──────────── session offer ───── issue short-lived scoped token (D4)
  connect(session) ───────────────▶ bind workspace + project + agent_id
  ◀──────── negotiated set ──────── record the negotiation in the audit chain, publish it to the UI
```

- **Manifest first, session second.** No session before the manifest verifies.
- **No implicit grants.** Session scopes are the intersection of what the manifest declares and
  what the operator approved; asking again cannot widen them. A failed handshake is a refusal:
  it writes an audit entry and surfaces as an explicit error, never as a partially connected agent.

### 3.3 Version negotiation

| Mismatch | Behaviour |
|---|---|
| adapter protocol version **below** the runtime minimum | refuse, name both versions and the minimum |
| adapter version **above** the runtime's known maximum | refuse, do not "try anyway" |
| ranges overlap | negotiate the highest common version and record it in the session |
| manifest `adapter_version` ≠ the running adapter | refuse — the artifact verified is not the artifact running |
| unknown protocol version string | refuse (a version we cannot parse is not one we support) |

### 3.4 Refusal paths

Every refusal is fail-closed, leaves mesh state untouched, returns a stable code and names the
next step. A refusal is **not** a degradation: "cannot verify" never reports as "connected with
limits".

| Code | Condition |
|---|---|
| `E_MANIFEST_SIGNATURE` | signature invalid, unknown publisher, or unsigned |
| `E_MANIFEST_INTEGRITY` | `integrity_hash` does not match the adapter artifact |
| `E_MANIFEST_SCHEMA` | missing/unknown field, or a permission above baseline |
| `E_PROTOCOL_VERSION` | no common version (§3.3) |
| `E_CAPABILITY_UNDECLARED` | a call for a capability the manifest did not declare |
| `E_TRUST_INSUFFICIENT` | operation above the trust level (EXCLUSIVE lock below VERIFIED) |
| `E_SCOPE_VIOLATION` | session bound elsewhere, or a path outside the session scope |
| `E_REPLAY` | stale nonce/timestamp, or a replayed `message_id` with a different body |

## 4. Adapter manifest (signed)

Schema id `usb-mesh-adapter/v1`; one JSON document, canonicalized (JCS/RFC 8785) before signing.
It is a mesh artifact — not a `usb-plugin/v1` manifest and not a trust-bundle entry; it
references the bundle for its publisher key and nothing else.

| Field | Type | Rule |
|---|---|---|
| `adapter_id` | string | `[a-z0-9][a-z0-9-]{0,63}`; stable across versions; not a path |
| `adapter_version` | semver | must equal the running artifact's version |
| `supported_agents` | string[] | agent ids served (`claude-code`, `codex`, …); `*` forbidden |
| `supported_protocol_versions` | string[] | explicit ranges; no `*` |
| `capabilities` | object | capability id → `{ state, reason?, evidence? }` (§3.1) |
| `required_permissions` | object | subset of the plugin baseline vocabulary; anything wider is an error |
| `entrypoint` | string | the adapter's launch command, **not** an agent command; no metacharacters, no absolute path |
| `integrity_hash` | string | SHA-256 over the adapter's files, sorted by path |
| `publisher_identity` | string | key id in the trust bundle (`ed25519:<base32>`); unknown key ids are refused |
| `signature` | string | base64url Ed25519 over the canonical document excluding `signature` |
| `not_before` | RFC 3339 (optional) | before this instant the manifest is refused (`E_MANIFEST_WINDOW`) |
| `expires_at` | RFC 3339 (optional) | at/after this instant the manifest is refused (`E_MANIFEST_WINDOW`) |
| id vocabulary (used by `capabilities`) | enum | closed dotted set: `presence`, `messaging.direct`, `events.publish`, `events.subscribe`, `resources.lock`, `tasks.claim`, `tasks.report`, `tasks.handoff`, `observation.file_write`, `observation.process`, `identity.attestation` |

```json
{ "schema": "usb-mesh-adapter/v1", "adapter_id": "claude-code-mcp", "adapter_version": "0.1.0",
  "supported_agents": ["claude-code"], "supported_protocol_versions": [">=1.0 <2.0"],
  "capabilities": {
    "presence": { "state": "degraded", "reason": "refreshed only when the agent calls a mesh tool" },
    "messaging.direct": { "state": "degraded", "reason": "pull delivery; latency = poll interval" } },
  "required_permissions": { "filesystem": "read-only", "network": false, "execute": false, "remediation": false },
  "entrypoint": "usb mesh adapter run claude-code-mcp", "integrity_hash": "<sha256>",
  "publisher_identity": "ed25519:<base32 key id>", "signature": "<base64url ed25519>",
  "expires_at": "2027-01-01T00:00:00.000Z" }
```

### 4.1 Validation rules

1. **Ed25519 only.** The signature verifies against an active key id in the pinned trust bundle
   (`../trust-operations.md` for rotation and revocation). **Unsigned means refused** — no
   `allowUnsignedAdapter` hatch; a local adapter is signed with a locally generated publisher key.
2. **Least privilege.** `required_permissions` is validated against the plugin baseline vocabulary
   — borrowed vocabulary, separate validator. `execute` and `remediation` are not merely defaulted
   false; `true` is an error, and a manifest carrying an engine or scanner is rejected the way
   `validatePluginManifest` rejects `engine`/`scanner`/`binary`.
3. **No execute, no remediation, ever.** Mesh authority excludes running repository code and
   applying fixes (D4, D6, D11); a capability id implying either is rejected as unknown.
4. **Entrypoint containment.** It launches the adapter, not the agent, and may not reference a
   path outside the adapter package.
5. **Closed capability vocabulary.** Unknown ids are errors, so a third-party adapter cannot
   invent a capability the runtime will never enforce.
6. **Integrity after signature.** A signed manifest describing different bytes than the ones
   running is the attack this field exists to catch.

## 5. Third-party adapter development

Adapters are written against `@peepsick/usb-mesh` (D1: ESM, TypeScript, no native deps, Node >= 18).

| Subpath | Contents |
|---|---|
| `/adapter` | `AgentAdapter` interface, base class with correct defaults, capability helpers |
| `/protocol` | envelope types, schema validation, version constants |
| `/manifest` | manifest schema, canonicalization, signing/verification helpers |
| `/testing` | offline conformance harness: a fake runtime that fails on undeclared calls |

The harness is a test double: it proves **contract** conformance only, never `supported` evidence (§3.1).

Phase 6 shipped the contract itself — capability types, manifest canonicalization/signing/verification,
negotiation against the real daemon/MCP surface, the honest registry and the evidence-bundle verifier
(`packages/mesh/src/adapters/*`, `usb mesh adapters`), plus the family-B transport-independent SDK
(`packages/mesh/src/adapters/sdk/`) and the real `mesh-ws-adapter.mjs` connector. The `/adapter`,
`/manifest` and `/testing` **subpath exports are still not published**; the SDK is exported from the
package index for this phase and a future release will add the subpaths.

### 5.1 ADK workflow

| Step | Command (proposed) | Gate |
|---|---|---|
| 1. create | `usb mesh adapter init <id>` | skeleton compiles on Node 18, no dependencies added |
| 2. declare | edit `capabilities` in `adapter.manifest.json` | every entry has a state; `supported` starts `unsupported` |
| 3. test | `usb mesh adapter test` | contract suite passes; undeclared calls fail |
| 4. verify | `usb mesh adapter verify --runtime` | a real session against the real agent; records evidence |
| 5. manifest + sign | `usb mesh adapter manifest --sign --key <path>` | capabilities frozen into the manifest, canonicalized, signed, `integrity_hash` recomputed |
| 6. review | PR against §5.3 | matrix row added or updated in §6 |

Only step 4 produces `supported`; skipping it leaves `degraded`/`unsupported`, and the manifest says why.
### 5.2 What an adapter may never do

- run repository code, tests or the agent's own toolchain;
- remediate, apply fixes, or approve anything on the operator's behalf;
- gain execution or remediation authority by any route (D11), or inherit it from another agent;
- read another workspace's store, event log or messages (session scopes are the boundary);
- self-approve its manifest, capabilities or trust level, hold the operator token (D5), or act
  as the UI;
- write an agent's permission/allowlist settings (`mcpAllowlist`, `mcp__` rules) — an operator
  grant, as [coding-agent-binding.md](../coding-agent-binding.md) already fixes;
- claim `supported` from a mock, a unit test or upstream documentation.

### 5.3 Review checklist

| # | Check |
|---|---|
| 1 | manifest validates; signature verifies against an active trust-bundle key |
| 2 | `required_permissions` is exactly the baseline; `execute`/`remediation` absent or false |
| 3 | every `supported` capability cites real-runtime evidence; none cites a mock |
| 4 | every `degraded` capability states the limitation and what still works |
| 5 | every required method is implemented; no method resolves to a no-op; undeclared capability calls are refused (`E_CAPABILITY_UNDECLARED`) |
| 6 | adapter never spawns the agent or repository code (review greps `spawn`/`exec`) |
| 7 | session token is in memory or an OS keychain, never in a repo file |
| 8 | disconnect **and crash** both release leases (test the crash path) |
| 9 | no `usb_*` tool, binding or plugin rule is modified to make the adapter work (D11) |
| 10 | the adapter is not installable through the plugin path; nothing imports the mesh |
| 11 | §6 matrix row updated; no cell improved without evidence |
| 12 | conformance suite added as `scripts/check-mesh-adapter-<id>.mjs` in the `cli` CI job |

## 6. Compatibility matrix — observed state (2026-12-14)

- "Mechanism available today" is a **repository fact**: which MCP config writer already ships
  (`packages/cli/bin/usb-agent-bind.mjs`, six agents) versus which have none. Those bindings are
  untouched here (D11) — a mesh adapter is a second, separate artifact.
- This is the **observed** state on the verification host, not a design ceiling. Every capability cell is
  `supported` (only with a verified runtime bundle), `degraded` (with its limitation) or `unsupported`
  (with the exact reason). Six rows now carry a signed `runtime_observed` bundle (three family-A
  members at `evidence/<adapter>/2026-12-14/`, the one-shot CLI at
  `evidence/usb-mesh-cli/2026-12-14/`, the family-B push adapter at
  `evidence/custom-ws/2026-12-14/`, and the family-C poll adapter at
  `evidence/custom-mcp/2026-12-14/`, verified by
  `usb mesh adapters verify <adapter> --publisher-key <key-id>=<base64url-public-key>`). Only the
  family-B row promotes one cell — `events.subscribe`, because a real server push was observed;
  its messaging cells stay `degraded` (at-least-once, bounded queue) and the pull/one-shot rows stay
  `degraded` because a real run confirms their surface and latency, not parity. The family-C row
  promotes **nothing**: polling proves the pull path, and a poll cannot make a live capability
  `supported` when its latency floor is one poll interval and `events.subscribe` has no push to
  subscribe to.
- Real installations, real sessions and the real one-shot CLI observed on the host: **Claude Code 2.1.330**,
  **Codex CLI 0.171.0**, **OpenCode 2.1.4**, **USB mesh CLI** (`@peepsick/usb-mesh` 0.4.0), the
  **family-B WebSocket adapter process** (`mesh-ws-adapter.mjs`) and the **family-C HTTP poll adapter
  process** (`mesh-poll-adapter.mjs`). Each family-A run registered, sent a heartbeat, completed one
  DIRECT message round trip with an ACK, and took and released a single-holder WRITE lock. OpenCode
  needed an explicitly selected NVIDIA model because the default OpenCode Go subscription is expired;
  that is recorded in its bundle notes. The family-D run used separate CLI processes against an
  isolated daemon, kept one identity across process *and* daemon restarts, and proved a dead one-shot
  holder is not double-granted before its lease expires. The family-B run kept one long-lived adapter
  process: it registered over HTTP, sent `hello`/`subscribe`/`resume`, received a pushed DIRECT message
  and ACKed it, and took and released a WRITE lock. The family-C run kept one long-lived **poll-only**
  process: it registered over HTTP, polled `GET /mesh/v1/messages?box=inbox&limit=2` with an opaque
  cursor, replayed three DIRECT messages into `AdapterCore` (`delivery=replay`), ACKed each with a
  real `POST`, resumed from its persisted cursor after a process restart, and took and released a
  WRITE lock (details in §7).
- Gemini CLI and Cursor are **not installed** on the host; GitHub Copilot has **no USB writer for
  the agent** (the editor MCP client is not the agent identity); Aider has **no MCP client surface
  USB targets**; Continue has **no USB writer and no fixture**. Those rows are `unsupported`.
- `verification status` separates the **binding** (verified by `scripts/check-agent-bind.mjs`)
  from the **mesh adapter** (now backed by a signed runtime-observed bundle for the three family-A
  members, the family-B push adapter, the family-C poll adapter and the one-shot CLI). Trust is a
  ceiling: `RESTRICTED` until an operator approves, and no agent identity reaches `TRUSTED`, because
  USB cannot attest the process holding the key (ADR-0005).
- `scripts/check-mesh-6.mjs` fails the build if a row below (or a row in the code matrix in
  `packages/mesh/src/adapters/registry.ts`) claims `supported` without a matching verified bundle.
  `scripts/check-mesh-6d.mjs` adds the family-D behaviour tests (one-shot exit codes, identity
  continuity, daemon restart, lock reclaim after holder death, bundle verify) and
  `scripts/check-mesh-6b.mjs` the family-B behaviour tests (real push + ACK, ordering, duplicate
  suppression, cursor reconnect, bounded-queue backpressure, session expiry, adversarial
  isolation) and `scripts/check-mesh-6c.mjs` the family-C behaviour tests (multi-page catch-up,
  duplicate suppression across overlapping pages, downtime resume, reconnect/backoff, session
  expiry, ACK ownership, cross-agent isolation) on all three CI OSes.

| Agent | Family | Integration mechanism available today | Presence | Direct messaging | Task claim/report | Resource locks | File-write interception | Process/port observation | Handoff | Trust level | Verification status |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Claude Code** | A | shipped writer, project `.mcp.json` (`mcpServers`); no hook writer, no socket | `degraded` — heartbeat only while a mesh tool is called | `degraded` — pull via `mesh_inbox`; latency ≥ poll interval | `degraded` — explicit `mesh_task_*` calls only | `degraded` (advisory) — only mesh-aware clients are refused | `unsupported` — the agent's own writes are never seen (D6) | `unsupported` — no observation surface | `degraded` — message + reassignment, no context transfer | `RESTRICTED` | binding verified; runtime-observed bundle `evidence/claude-code/2026-12-14` verifies (Claude Code 2.1.330; register, heartbeat, DIRECT round trip + ACK, WRITE lock + release) |
| **OpenAI Codex CLI** | A | shipped writer, project `.codex/config.toml` (TOML, trust-gated) | `degraded` — heartbeat only on a tool call; inert unless the project is Codex-trusted | `degraded` — pull | `degraded` — explicit calls only | `degraded` (advisory) | `unsupported` | `unsupported` | `degraded` | `RESTRICTED` | binding verified; runtime-observed bundle `evidence/codex/2026-12-14` verifies (Codex CLI 0.171.0; register, heartbeat, DIRECT round trip + ACK, WRITE lock + release) |
| **OpenCode** | A | shipped writer, `opencode.json` (`mcp`, local argv) | `degraded` — heartbeat only on a tool call | `degraded` — pull | `degraded` | `degraded` (advisory) | `unsupported` | `unsupported` | `degraded` | `RESTRICTED` | binding verified; runtime-observed bundle `evidence/opencode/2026-12-14` verifies (OpenCode 2.1.4; register, heartbeat, DIRECT round trip + ACK, WRITE lock + release) |
| **Gemini CLI** | A | shipped writer, `.gemini/settings.json` (`mcpServers`) | `unsupported` — not installed on the verification host | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `RESTRICTED` | binding verified; mesh adapter unsupported: `agent_not_installed` |
| **Cursor** | A | shipped writer, `.cursor/mcp.json` (`mcpServers`) | `unsupported` — not installed on the verification host | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `RESTRICTED` | binding verified; mesh adapter unsupported: `agent_not_installed` |
| **GitHub Copilot** | A | only the editor surface is writable (`.vscode/mcp.json`, `servers`); no writer for the Copilot CLI or cloud agent | `unsupported` — the editor MCP client is not the agent identity | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `RESTRICTED` | unsupported: no writer for the agent, no fixture |
| **Aider** | D | none — no MCP client USB targets, no writer; instructions-only integration is documentation, not binding | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `UNTRUSTED` | unsupported: no integration surface, nothing to verify |
| **Continue** | D | upstream MCP support exists, but USB ships no writer and no fixture | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `unsupported` | `UNTRUSTED` | unsupported: writer gap, not a protocol limit |
| **Custom MCP agents** | C | HTTP poll-only adapter process (`mesh-poll-adapter.mjs`, `PollTransport` + `AdapterCore`) over `GET /mesh/v1/messages?box=inbox&cursor=` + HTTP ACK; no WebSocket, no push | `degraded` — HTTP heartbeat every 15 s only while the adapter process lives | `degraded` — polled DIRECT message + HTTP ACK proved (delivery=replay, latency ≥ one poll interval: median 146 ms at 300 ms) and delivery is at-least-once | `unsupported` — not implemented by the poll adapter | `degraded` (advisory) — WRITE lock taken and released over the poll session | `unsupported` — no write interception (D6) | `unsupported` — no process observation surface | `degraded` — ownership only; not implemented | `RESTRICTED` | runtime-observed bundle `evidence/custom-mcp/2026-12-14` verifies supported with `--publisher-key` (real `mesh-poll-adapter.mjs` process, `@peepsick/usb-mesh` 0.4.0: register, heartbeat, three polled DIRECT messages + ACK, signed reply + peer ACK, cursor resume across a process restart, WRITE lock + release). **No cell is promoted**: `events.subscribe` stays `unsupported` (poll-only means there is no push to subscribe to) and messaging stays `degraded` for latency and at-least-once |
| **Custom CLI agents (family B)** | B | `TransportAdapter` + `AdapterCore` SDK (`packages/mesh/src/adapters/sdk/`) and the shipped `mesh-ws-adapter.mjs` process over the daemon WebSocket — the push-capable family | `degraded` — heartbeat every 15 s only while the adapter process lives; a dead process is detected at the presence TTL | `degraded` — real server push observed, but at-least-once and a bounded queue can drop the oldest message on overflow (no exactly-once claim) | `degraded` — not implemented in the adapter; no task calls in the bundle | `degraded` (advisory) — WRITE lock taken and released over the session | `unsupported` — no interception (D6) | `unsupported` — no process observation surface | `degraded` — ownership only; not implemented in the adapter | `VERIFIED` ceiling after operator approval | runtime-observed bundle `evidence/custom-ws/2026-12-14` verifies supported with `--publisher-key` (real `mesh-ws-adapter.mjs` process, `@peepsick/usb-mesh` 0.4.0: HTTP Ed25519 register, heartbeat, pushed DIRECT message + ACK, cursor resume, WRITE lock + release). **`events.subscribe` is `supported`** — the real push proves it. Every other cell stays `degraded`/`unsupported` with its reason |
| **USB mesh CLI (family D)** | D | `usb mesh send` / `heartbeat` / `inbox` / `lock` / `task` (one-shot commands, no background process) | `degraded` — fresh only while a command runs; no background heartbeat | `degraded` — one signed message per command; the peer must poll `usb mesh inbox` | `degraded` — explicit `usb mesh task` calls only | `degraded` (advisory) — a one-shot holder keeps the lease until expiry or explicit release | `unsupported` | `unsupported` | `degraded` — ownership only | `RESTRICTED` | runtime-observed bundle `evidence/usb-mesh-cli/2026-12-14` verifies with `--publisher-key` (one-shot CLI, `@peepsick/usb-mesh` 0.4.0: registration, heartbeat, DIRECT round trip + ACK, WRITE lock, no double-grant after holder exit, lease-expiry reclaim, explicit release; same identity across process and daemon restarts). Cells stay degraded: command-per-call has no push or subscription |

- **MCP is a degraded mode, not parity.** A surface adapter pulls; delivery, ordering, ack and
  replay guarantees still hold, but the agent learns about them late.
- **No agent can be stopped from editing a file.** Locks are advisory against non-mesh-aware
  tooling; only a mesh-aware client is refused at `mesh_lock`. And **"cannot call a tool" means
  "cannot report anything"**: an agent with no tool surface cannot report presence by itself, and
  a config-file heuristic is not presence.

## 7. Verification plan per adapter family

Phase 6's gate is "four agent families connect and communicate in real runtimes" ([plan.md](plan.md)).

**Phase-6 observation (2026-12-14):** the gate is **met on families — 4 of 4 (A, B, C, D) have a real
runtime bundle — and 4/4 is explicitly *not* capability parity.** Claude Code 2.1.330, Codex CLI 0.171.0
and OpenCode 2.1.4 each ran an authenticated session against a real local daemon (loopback port 47834,
isolated state root) and produced a signed `runtime_observed` bundle at
`evidence/<adapter>/2026-12-14/`. Each run performed `mesh_register`, `mesh_heartbeat`, one DIRECT
message round trip with an ACK from a second real client, and a WRITE lock taken and released. The
shipped one-shot CLI produced `evidence/usb-mesh-cli/2026-12-14/` the same way from a different
isolated daemon (ephemeral loopback ports): every operation was a separate
`node packages/mesh/bin/usb-mesh.mjs` process that exited, the same `agent_id` was reused by every
process and survived a daemon restart, one DIRECT message round trip completed with a peer ACK, and a
WRITE lock taken by an exited one-shot holder was refused to a second process (no double grant) until
the lease expired, then reclaimed with a higher fence and explicitly released.

The family-B run is a **real process**, not a client helper: `packages/mesh/bin/mesh-ws-adapter.mjs`
registered its Ed25519 identity over HTTP, opened `/mesh/v1/socket` with the session token, sent
`hello`, `subscribe` and `resume`, received a pushed DIRECT message and ACKed it, sent a signed reply
which the peer ACKed, and took and released a WRITE lock over its session. It produced
`evidence/custom-ws/2026-12-14/`; the adapter also survives a socket drop with cursor resume and a
session expiry with re-registration, which `scripts/check-mesh-6b.mjs` proves offline on all three
CI OSes (real daemon + real adapter processes, plus adversarial unauthorized-subscription,
identity-spoofing, foreign-ACK and cross-agent-isolation cases; the SDK-core in-memory section of that
suite is contract-only and never evidence).

The family-C run is also a **real process**, and it never opens a socket:
`packages/mesh/bin/mesh-poll-adapter.mjs` registered its Ed25519 identity over HTTP, polled
`GET /mesh/v1/messages?box=inbox&limit=2&cursor=<opaque>` (following `has_more` until caught up) and
replayed each stored message into `AdapterCore` as `delivery=replay`, ACKed every message with a real
`POST /mesh/v1/messages/<id>/ack` (median send→ACK latency 146 ms at a 300 ms poll interval), sent a
signed reply the peer ACKed, was stopped and restarted so a **new process resumed from the persisted
cursor** `djE6MTk` and kept polling, and took and released a WRITE lock over its HTTP session. It
produced `evidence/custom-mcp/2026-12-14/`; `scripts/check-mesh-6c.mjs` proves offline on all three CI
OSes the properties the run depends on: multi-page catch-up, duplicate suppression across overlapping
and duplicate pages (a real unacknowledged inbox page is served again; the exact page is also replayed
verbatim), downtime resume, reconnect with growing backoff against a restarted daemon, session expiry
→ re-register → resume, ACK ownership (own only; local guard and daemon `not_member` refusal),
cross-agent DIRECT isolation, an unauthenticated inbox read, a foreign-workspace adapter refusal and
send-side identity spoofing.

`usb mesh adapters verify <adapter> --evidence evidence/<adapter>/2026-12-14
--publisher-key <key-id>=<base64url-public-key>` reports `supported` for all six bundles (without the
pinned publisher key the verifier reports `degraded: publisher_not_trusted`, by design). That is
**4 of the 4 families** the gate requires (A, B, C, D). **4/4 is not capability parity:** the gate is
"four agent families connect and communicate", and every family-C cell stays `degraded`/`unsupported`
with its reason (no push, latency ≥ one poll interval, at-least-once delivery, presence dies with the
process, advisory locks, no file-write or process observation). The adapter contract, negotiation,
verification and CLI remain covered by `scripts/check-mesh-6.mjs`; its fixture-labelled bundles prove
contract conformance and are never evidence of agent support. `scripts/check-mesh-6d.mjs` covers the
family-D behaviour offline (sandboxed HOME, no network, three OSes).

The family-B bundle's public publisher pin is stored at
`evidence/custom-ws/2026-12-14/publisher-key.json` (`ed25519:LHDESFEVLG43M5AMQDGOGOGPTBN2ACCILQ657XJRFXRPDNVNWGCQ`,
public key `rgUcXRLKqNiXb-gO4jxjzTG-D30tXLMroa2PL_BDHiU`); the private half was a temporary key and is
not in the repository. The family-C pin is at `evidence/custom-mcp/2026-12-14/publisher-key.json`
(`ed25519:4B67JNFWNCCGKL6TU65FGDGRE5MUAUTGUCVWOCWX5INFNMO6SF6A`, public key
`mttBFR9KYH93XzmrlvCCX6gV7iZb6bNhE7tpTcm08TA`), also a temporary key with only its public half stored.

Recorded runs (bundle notes carry the exact ids):

- Claude Code: session `ses_01M9RYBP8WRDF5B1F26J7NPDC7` (register/heartbeat/send), lock session
  `ses_01M9RYC884RZ73Y19E7M0VQA57`, unlock/inbox/ack session `ses_01M9RYCKZGRD16WTNCGV0QDX2C`;
  message `msg_01M9RYBRFEHAF7NZH19VK2BTXD`, reply `msg_01M9RYBS9B9VRYD302HX6W5Q0M`, lock
  `lck_01M9RYC88N3SHNHKZ31WD3VK7X`.
- Codex CLI: one session `ses_01M9RYEJR514SNA65SVQ8AH4H1`; message
  `msg_01M9RYEJSENT92WZ8A5MGK0QH8`, reply `msg_01M9RYEK9RV453P08E5S893EKD`, lock
  `lck_01M9RYEJT39MMHKV4S965YKQ8Q`. Model `gpt-6.2-astra` (the configured `gpt-6.3-astra` is not
  supported with this ChatGPT account).
- OpenCode: one session `ses_01M9RYG1XEAYMSC7DA4QD6CA9H`; message
  `msg_01M9RYG4JAQBAWJ8KP4EBQ5S95`, reply `msg_01M9RYG5EJX2JVNFD0GJ3FJN9C`, lock
  `lck_01M9RYG5Q2EYD16AE75M3561JT`. Model `nvidia/nvidia/nemotron-3.5-lightning-30b-a3b`; the
  default OpenCode Go subscription is expired, so the run is recorded with that exact limitation.
- USB mesh CLI (one-shot): first session `ses_01M9S05HYG5YJR47EB5SK9AV3N`, identity
  `usb-mesh:4PXF53VCOFTOT5KRVL6MGW52CGS56YRZMPDU422L2DGVLKZ24K5A`; message
  `msg_01M9S05JF36WK60CGCV45PBM68`, reply `msg_01M9S05JM0422WHC1RJ6T98NPT`; the first one-shot WRITE
  holder `lck_01M9S05NQFQ0YKPENRDZ8T2Q7D` expired unreleased (the double-grant attempt exited 1), the
  reclaimed lock `lck_01M9S05Y56TR7SVRB8BN0YD7A3` (fence 2) was explicitly released; daemon restart on
  the same state root kept the same identity. The peer is a second real Ed25519 mesh client, not a
  fixture transport.
- Custom CLI agents (family B): one long-lived `mesh-ws-adapter.mjs` process, session
  `ses_01M9S1GECVGEP5ZXSG2CHR4X1J`, identity
  `usb-mesh:6AHLENF2KBR2CK5ZKGZ3VWHJGLL7RQL4VPCI2LBPX6POG6ZVMOJQ`; pushed message
  `msg_01M9S1GEG7KG7BFSR1BQ7XS5C0` (ACKed by the adapter), adapter reply
  `msg_01M9S1GEJDF16ZNBS11PXXGJ7D` (ACKed by the peer), WRITE lock
  `lck_01M9S1GEJZ1Y2SCF9CSWMB3QSQ` granted then released. The peer is a second real Ed25519 mesh
  client. The behaviour suite additionally proves cursor resume, duplicate suppression, bounded-queue
  overflow and the adversarial cases offline.
- Custom MCP agents (family C, poll-only): one long-lived `mesh-poll-adapter.mjs` process, session
  `ses_01M9S35ASWGHZ3GRQVKZ698PW8`, identity
  `usb-mesh:EYRUKTZDRRFPOHNDQUWGVFVMDLORTXXNNTOJU6RFZCFWLNMEDMMA`; polled DIRECT messages
  `msg_01M9S35BBBPY3YAX9FW0B4G25E`, `msg_01M9S35BK6YW322G12TZX0ZZVD`,
  `msg_01M9S35BWXK63MRRHFYSKK5GCY` (all ACKed by the adapter, send→ACK latencies 85/146/146 ms at a
  300 ms poll interval), adapter reply `msg_01M9S35C6QAZEFZBSC1X96C2HD` (ACKed by the peer),
  persisted cursor `djE6MTk` resumed by a second process (session
  `ses_01M9S35CC06H0H9VXXRZQ78848`, message `msg_01M9S35CC7YBZ3B5PVT4HREXPK`), WRITE lock
  `lck_01M9S35CE6BMMH6FZE7TPRRNAP` granted then released. The peer is a second real Ed25519 mesh
  client; no WebSocket connection exists anywhere in the adapter.

| Family | Members | What proves it | Evidence recorded |
|---|---|---|---|
| **A — config-bound MCP** | Claude Code, Codex, OpenCode, Gemini CLI, Cursor | real session in a throwaway repo: register, send, receive, claim a task, take and release an `EXCLUSIVE` lock | `evidence/<adapter>/<date>/`: session id, event-log excerpt, audit-chain segment, manifest hash, adapter and agent version, OS |
| **B — SDK/socket** | custom CLI agents on the `AdapterCore` SDK / `mesh-ws-adapter.mjs` | a real long-lived adapter process receives a pushed message, ACKs it, resumes from a cursor after a drop, and takes/releases a WRITE lock | `evidence/custom-ws/2026-12-14/`: session id, event-log excerpt, audit-chain segment, manifest hash, adapter/agent version, OS, pushed message + ACK, reply + ACK, lock id; plus the conformance/behaviour suite |
| **C — MCP-polling-only** | custom MCP agents on the poll adapter, and any family-A member with polling forced | a message is delivered within N poll intervals and acked exactly once | `evidence/custom-mcp/2026-12-14/`: session id, event-log excerpt, audit-chain segment, manifest hash, adapter/agent version, OS, polled message + ACK, measured send→ACK latency distribution (85/146/146 ms at a 300 ms interval), reply + peer ACK, cursor resume across a process restart, lock id; plus the conformance/behaviour suite |
| **D — one-shot CLI** | `usb mesh` as the agent's only integration | a send/receive round trip from shell, then the row downgraded to what it can actually do | same, plus the capabilities this family does not get |

Evidence rules: a run using a fake runtime, fixture transport or stub agent proves **contract**
conformance only, is filed separately, and can never be cited as `supported`. Every `supported`
cell names its evidence directory in the manifest. A member that fails is marked `unsupported`
(or `degraded` with the exact failing operation) — never quietly dropped. The gate is met when A,
B, C and D each have one member with a recorded real-runtime run; if a family cannot produce one,
the gate is **not** met and the plan is amended, not the evidence. A met gate is a statement about
*connection and communication* only: it says nothing about capability parity, which is why the
family-C row still promotes nothing.

Explicitly out of reach: proving the agent *chose* to call a mesh tool; proving an agent refrained
from a direct file write after a lock conflict; proving attendance while an agent sits idle at a
prompt with no tool calls; proving any behaviour of a vendor's cloud-side agent from a local run.

## 8. Degradations and limits

| Limit | Consequence | How it is surfaced |
|---|---|---|
| No file-write interception | the mesh never learns that an agent edited a locked file | conflict is caught only when another mesh client tries the lock; UI says "advisory" |
| Locks are cooperative | non-mesh-aware tools (editors, `git`, test runners) ignore them | labelled `advisory`; `EXCLUSIVE` needs VERIFIED+ and stays advisory to third parties |
| One-shot registration budget | every `usb mesh` command opens its own session, and the daemon allows `registration_per_minute: 10` per agent; a tight shell loop can be refused `429 registration_rate_limited` (observed while building the phase-6d suite) | the CLI prints the daemon error and exits 2; the evidence run and the suite keep each daemon window under budget (a restart resets the in-memory bucket) |
| MCP polling tail, heartbeat while idle | an agent that is alive but has not called a tool for 45 s (3 missed heartbeats) reads `DISCONNECTED`; detection latency is one poll interval (default 5 s, minimum 2 s) | the roster keeps `DISCONNECTED` for a live process; the UI must not render a silent-but-live agent as stopped (wording owned by [ui.md](ui.md)) |
| Poll-only transport (family C) | no server push: a message waits up to one poll interval plus one page round trip (146 ms median at a 300 ms interval in the bundle), delivery is at-least-once (an unacknowledged inbox item is redelivered), and `events.subscribe` cannot be offered at all | the adapter reports `events.subscribe` `unsupported` and messaging `degraded` with the measured latency; polling is never described as real-time |
| Local transport only | no multi-machine coordination in v1 (D8) | a remote attempt is refused at version/scope check |
| No attestation of the agent process | `TRUSTED` is unreachable for agent identities | trust ceilings in §6 are explicit; `TRUSTED` is for operator-owned components |
| Nothing existing depends on the mesh | removing the package leaves the six bindings and 12 `usb_*` tools working | asserted by a removal test in the phase gate (D11) |

Open items owned elsewhere: plugin trust-bundle reuse vs a mesh-scoped root (architect — ADR-0005
assumes reuse); the UI label for a silent-but-live agent (plan-ui, [ui.md](ui.md)); whether a
hook-based presence probe for Claude Code is admissible under "no execution" (lead + adapters).