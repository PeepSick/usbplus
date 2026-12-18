# USB Agent Mesh — Command Center UI

Status: **design only.** No route, component or handler exists yet. This document fixes the
information architecture, the data contract the UI renders, and the honesty rules it holds.
Runtime semantics: [protocol.md](protocol.md); entities: [schema.md](schema.md); capabilities:
[adapters.md](adapters.md); decisions D5/D9: [design-brief.md](design-brief.md).

**D11:** `/mesh` is a **new section of the app, never a rewrite of it**. Existing routes, the
landing page, `Footer`, `/api/*` catalog handlers and the 12 read-only `usb_*` MCP tools stay
untouched. `/mesh` and `/api/mesh/*` are additive: delete them and the rest of USB+ must still
build and serve. One job — **show what the local daemon actually recorded and let the operator act
on it**. No seed data, no demo mode, no screenshot mode, no cached rendering of a daemon that is
not answering.

## 1. Route map

The shell mounts at `src/app/mesh/layout.tsx` and leaves `src/app/layout.tsx` unchanged; phase 5
adds at most one `Footer` link.

| Route | Screen | Primary objects | Mutating |
|---|---|---|---|
| `/mesh` | Dashboard: overview cards, graph, live feed, conflict summary | agents, presence, events, conflicts | no |
| `/mesh/messages` | Messenger | messages, channels, acks | send |
| `/mesh/resources` | Resource manager + detail drawer | resources, locks, leases | unlock |
| `/mesh/tasks` | Task board, task detail | tasks, assignments, dependencies | assign, reassign, cancel |
| `/mesh/decisions` | Decision log | decisions, votes/acks, provenance | approve |
| `/mesh/settings` | Workspace, bind address, operator authority, audit chain | config (read) | token rotate (daemon-side) |

Navigation is a persistent left rail (top bar under 1024px): daemon-status chip plus four snapshot
counters — online agents, open conflicts, blocked tasks, held exclusive locks. Nothing renders that
the snapshot does not carry; deep links are stable and carry no secret.

## 2. Server route handlers

Handlers are **thin proxies over the daemon's local HTTP surface**: no spawning `usb-mesh`, no
reading `~/.usb-mesh/` directly, no state between requests.

| Handler | Method | Returns | Notes |
|---|---|---|---|
| `/api/mesh/state` | GET | `usb-mesh-state/v1` snapshot | proxies `GET /mesh/v1/state`; `?cursor=`, `?include=`; `Cache-Control: no-store` |
| `/api/mesh/stream` | GET | `text/event-stream` | proxies `GET /mesh/v1/events`; `id:` = cursor, `retry: 3000`, honours `Last-Event-ID`, `X-Accel-Buffering: no` |
| `/api/mesh/command` | POST | `usb-mesh-command-result/v1` | operator authority; `application/json` only |

1. `dynamic = "force-dynamic"`, `runtime = "nodejs"` on all three; statically optimizing an SSE
   route is a silent bug. [architecture.md](architecture.md) names this handler `events`; route and
   wire contract are identical, the plan uses `stream`.
2. A down daemon returns **`503 {"state":"offline","reason":…}`** from `/state` (the client renders
   the offline screen, not an error boundary), `502 {"error":"daemon_unreachable"}` from `/command`,
   and one `daemon` event then close from `/stream`.
3. Timeouts 3s `/state`, 2s `/command`; no retry in the handler — the browser owns retry, and a
   retrying handler hides an outage. Errors are shaped `{error, message, request_id}`, never stack
   traces or file paths.
4. The existing CSP in [`src/proxy.ts`](../../src/proxy.ts) already permits same-origin SSE
   (`connect-src 'self'`); phase 5 needs no CSP change.

## 3. Screens

### 3.1 Dashboard — Agent Overview

One card per registered agent, ordered online → idle → degraded → offline, then by id.

| Field | Source | Display |
|---|---|---|
| `agent_id` (`usb-mesh:<b32>`), display name | identity, registration | mono id, middle-truncated; name as label |
| adapter id + version, publisher fingerprint | signed manifest | `claude-code@0.1.0`, short fingerprint on tooltip |
| `trust` `TRUSTED\|VERIFIED\|RESTRICTED\|UNTRUSTED` | identity | badge |
| presence + last heartbeat age | presence | dot + `12s ago`; `offline` after a missed lease |
| capabilities | negotiated | **supported** neutral, **degraded** amber with the reason in the card body, **unsupported** muted with reason; the negotiated value, never the manifest's claim |
| current task, held locks | tasks, resources | two linked lines |

No card for an unreported agent; an offline agent keeps its card until `PRESENCE{LEAVE}` or a
removal in `snapshot`.

### 3.2 Dashboard — Agent Network Graph

Nodes are agents. **An edge exists only if the event log holds a real link in the selected window**
(5/15/60 min, default 15):

| Edge | Built from | Label |
|---|---|---|
| message | `MESSAGE` envelopes, sender → resolved recipients | `n msgs` |
| lock contention | two agents filtered on the same `resource_id` in the window | `waits on <res_id>` |
| task handoff | `TASK_ASSIGNED` / `HANDOFF` previous → next holder | `handoff` |
| supervisor | operator → agent from an operator command | `supervised` |

**No decorative edges**: no "both online" line, no layout-only links, no implied vendor hierarchy.
Legend names the four kinds and the window; offline nodes are desaturated with a dashed border.
Sampling is printed on the canvas: above **60 nodes** the 60 by event volume (`showing 60 of 148
agents (by activity)`), above **200 edges** the highest-count 200 (`showing 200 of 512 links`). The
table view is always complete and the graph is never the only path to an agent.

### 3.3 Dashboard — Live Activity Feed

Rows from `snapshot`, then SSE: `HH:mm:ss` local, event family, actor (`human` / agent id /
`system`), target, one-line summary from `message_type`, severity chip for `CONFLICT` / `ALERT` /
`TASK_FAILED`. Newest first, 500 rows in memory; older rows come from `/api/mesh/state?cursor=`.
Pause buffers (`N new events — resume`); filters cover family and actor; search runs server-side.
`role="log"` with `aria-live="polite"`; pausing stops announcements too.

### 3.4 Dashboard — Conflict Center

A conflict is an open runtime record built from `CONFLICT` messages plus lock state, not a UI
inference. Rows: resource/task, `conflict_kind` (`LOCK` | `DEPENDENCY` | `SCHEDULE`),
`requested_mode`, holders (`agent_id`, `lock_id`, `expires_at`), `resolution` (`REFUSED` |
`QUEUED` | `PREEMPTED`), age. Only daemon actions are offered: `unlock_resource` (operator
`UNLOCK`) and `cancel` (`CANCEL` + `target_kind`). The UI never marks a conflict resolved locally;
the row clears when `RESOURCE_RELEASED` or a later `RESOURCE_GRANTED` accounts for it.

### 3.5 Task board `/mesh/tasks`

Columns map **1:1 to `task.state`** in [protocol.md](protocol.md) §6.2; the board adds no state.
`QUEUED → ASSIGNED → IN_PROGRESS → BLOCKED → REVIEW → COMPLETED`, `CREATED` in the backlog lane,
`FAILED` / `CANCELLED` behind a terminal toggle. An unmet dependency shows a lock icon and the
blocking task id; `QUEUED` is only ever set by the runtime. Drag-and-drop is an **assignment command
with confirmation**, not an edit: the dialog names task, agent and the exact command, then POSTs
`assign_task` / `reassign_task` (recorded as `TASK_ASSIGNED` / `HANDOFF`). The card moves
optimistically (dimmed, `awaiting daemon`) and settles on the daemon's `task` event; a refusal
restores the previous column with the reason. Keyboard path: card → `Move to…`, same confirmation.
Drag is never the only path.

### 3.6 Messenger `/mesh/messages`

Channels: **direct** (agent ↔ agent), **team**, **task** (bound to `task_…`), **supervisor**
(human ↔ agent, always operator-visible). The channel list carries unread counts and last preview;
the transcript is cursor-paged.

| Kind | Marking | Notes |
|---|---|---|
| human | `HUMAN · <local user>` + cyan left rule | cannot be signed by an agent |
| agent | display name + agent id + provenance chip | verified signature solid; `unverified` outlined and not actionable |
| system | `SYSTEM · <message_type>` | muted mono, no reply affordance |

Distinct by label, icon and rule — never colour alone. Search filters sender, channel, kind, time
range and text. Sending is optimistic (`sending…`), settles on the stored `MESSAGE` with its
`log_seq`; a refusal (`payload_too_large`, signature failure, untrusted scope) is inline and the
message is retained for editing.

### 3.7 Resource manager `/mesh/resources`

Table: resource id (`res_…`), kind (`FILE|DIRECTORY|PORT|PROCESS|DATABASE|GIT_BRANCH|WORKTREE|TEST_ENVIRONMENT|BUILD_ENVIRONMENT|CUSTOM_RESOURCE`, lowercase in the UI), identifier
(path, `127.0.0.1:5432`, pid+name), holder, mode (`SHARED`/`EXCLUSIVE`), lease expiry countdown,
task, status (`free|held|expiring|conflicted`), holder trust; filters on kind, status, agent, task.
The detail drawer carries `lock_reason`, lease start/expiry/renewal count, fencing token, task link,
holder history `{agent, acquired_at, released_at, release_reason}` and the conflict record.
`unlock_resource` exists only here, needs a reason, is audited.

### 3.8 Human Supervisor Panel

Persistent right rail; reachable from every agent, task, resource and conflict row.

| Action | Command | Authorization | Confirmation | Audit note |
|---|---|---|---|---|
| pause agent | `pause_agent` | operator authority | none | `paused by operator` |
| resume agent | `resume_agent` | operator authority | none | `resumed by operator` |
| disconnect agent | `disconnect_agent` | token + typed agent id | modal | `session revoked` |
| assign task | `assign_task` | operator authority | dialog (agent + task) | assignment + previous state |
| reassign task | `reassign_task` | operator authority | dialog, reason required | reason recorded |
| cancel task | `cancel_task` | operator authority | modal, reason required | reason recorded |
| unlock resource | `unlock_resource` | token + typed `res_…` | modal, reason required | holder + fencing token |
| resolve conflict | `resolve_conflict` | operator authority | dialog, note required | note + claimants |
| manual message | `send_message` | operator authority | none (renders as HUMAN) | channel + length, not body |
| approve decision | `approve_decision` | operator authority | dialog with decision text | decision id + version |
| emergency stop | `emergency_stop` | token + typed `STOP` | double confirm, 5s hold | scope + timestamp |

`resolve_conflict` composes `UNLOCK` and `CANCEL`; it is never a new message type. Each action
returns its audit hash (`recorded in audit chain #<16 hex>`); a refused action is reported, never
retried silently. Emergency stop pauses every agent and freezes writes; it does not kill processes,
and the UI says so.

## 4. Data contracts

**Snapshot (`usb-mesh-state/v1`).** `counts` is authoritative for every badge; arrays may be trimmed
and say so via `truncated`. The UI never derives a count by counting a trimmed array.

```json
{"schema":"usb-mesh-state/v1","workspace":"ws_…","cursor":"djE6NDEyNw",
 "daemon":{"status":"online","version":"0.1.0","started_at":"…","bind":"127.0.0.1","uptime_ms":0},
 "counts":{"agents":4,"online":3,"degraded":1,"messages":812,"resources":6,"locks":3,
           "tasks":9,"blocked_tasks":1,"conflicts":1,"decisions":4},
 "agents":[],"resources":[],"locks":[],"tasks":[],"conflicts":[],"decisions":[],
 "recent_events":[],"truncated":{"agents":false,"messages":true},
 "page":{"message_cursor":"djE6NDEwMA","has_more":true},"generated_at":"…"}
```

**SSE envelope.** `id:` carries the opaque `cursor` (base64url over `log_seq`, protocol §7); the
client sends `Last-Event-ID` and the proxy resumes from it. `event:` is the family; `data:` is the
stored envelope plus `log_seq`, `scope_seq`, `received_at`, `delivery_status`.

```
id: djE6NDEyNw
event: message
data: {"log_seq":4127,"scope_seq":88,"envelope":{"message_id":"msg_…","message_type":"TASK_STARTED",…}}
```

Closed family set: `snapshot` (first frame after connect) · `presence` · `message` · `lock` ·
`task` · `decision` · `alert` · `daemon` · `reset` · `error`. A cursor older than the last
compaction is answered with `reset` and the client refetches; a new family name is a contract change.

**Optimistic vs confirmed.** Only message send, task assign/reassign and conflict resolve render
pending state, marked and timing out at 10s; everything else is confirmed-only. A refusal, `reset`,
SSE reconnect or timeout discards pending state and the snapshot wins.

**Polling fallback.** If `EventSource` errors or is unavailable, poll `/api/mesh/state` every **5s**,
back off 5 → 10 → 30s, show `Live updates paused — polling every 5s`, and return to SSE on the next
`snapshot`.

**Paging.** Both directions use the opaque cursor, never offsets: messages newest-first
`?cursor=djE6…&limit=50` (default 50, max 500, matching `GET /mesh/v1/messages`); historical events
the same way. A cursor is echoed back, never parsed by the UI.

## 5. States and exact copy

| State | Heading | Body | CTA |
|---|---|---|---|
| daemon offline | `Mesh daemon is not running.` | `The Command Center reads only from the local daemon on 127.0.0.1. Nothing is simulated while it is down.` | `Start the daemon` (copies `usb mesh up`) · `Retry connection` |
| empty workspace | `No workspace initialized.` | `Run usb mesh init in the project you want to coordinate. This screen stays empty until there is a log to read.` | `Copy command` · `Retry connection` |
| no agents | `No agents connected.` | `Agents appear here after they register with a signed manifest. Use usb agent bind to connect one.` | `Copy bind command` · `Open settings` |
| degraded capability | `<Agent> reports <capability> as degraded.` | `<reason from the adapter> — behaviour that depends on it is not guaranteed.` | `View agent` |
| conflict | `<n> agents want an exclusive lock on <res_id>.` | `Holder: <agent>. The daemon recorded the conflict; nothing has been reassigned.` | `Review conflict` |
| error | `The Command Center could not read mesh state.` | `Request <request_id>. The daemon may be restarting; values are not cached from an earlier read.` | `Retry` · `Open settings` |
| authority missing | `Operator authority unavailable.` | `The app could not read the operator token from the daemon file. Controls are disabled until it can; nothing is queued.` | `Retry` · `Open settings` |

Forbidden everywhere: placeholder cards, `example-agent`, lorem messages, fake metrics, `0` for an
unknown count, "last known state" after a failed read. An unknown value renders `unknown`, never a
plausible number.

## 6. Visual, responsive, accessibility, performance

No new design language: Tailwind v4, `bg-slate-950`, `text-slate-100`, `border-white/10`,
`bg-white/5`, cyan-300 / violet-400 accents, `font-mono` ids, 7xl max width, the landing page's
`rounded-lg` cards. Dense operational UI: 13px table body, 12px metadata, no hero sections.

| Breakpoint | Layout |
|---|---|
| `< 640` | single column, rail collapses to a top bar, graph 280px, supervisor actions in a sheet |
| `640–1023` | two columns: content + feed, graph 360px, supervisor drawer |
| `≥ 1024` | three regions: rail, content, persistent right rail (supervisor + conflicts), graph 480px |

Keyboard-reachable throughout, tab order matching visual order, `:focus-visible` ring in cyan-400,
`/` search, `j`/`k` feed, `Esc` closes drawers, every drag has a menu equivalent,
`aria-live="polite"` on the feed and `assertive` only for emergency stop and conflict-opened, status
never by colour alone, `prefers-reduced-motion` disables transitions. Tables are real `<table>` with
`<caption>`/`scope`; the graph's accessible equivalent is the agent table.

Performance: virtualized feed (100 rows mounted, `content-visibility: auto` fallback); reducer
batches on `requestAnimationFrame` so a 200-event burst is one paint; graph caps 60 nodes / 200 edges
with the sampling sentence visible; snapshot fetch debounced 250ms; polling paused while the tab is
hidden, refetched on `visibilitychange`. Budgets measured, not assumed: SSE event → visible row
**p95 < 250ms** at 50 events/s (PRD §14), `/mesh` interactive < 1.5s, 10k-event snapshot parsed
< 100ms.

## 7. UI security

- **Operator-only, local bind.** The daemon binds `127.0.0.1`; every mutating route needs operator
  authority. No agent key, session token or adapter credential is accepted by any UI route.
- **The token stays server-side.** `/api/mesh/*` reads the operator token from `daemon.json`
  (`0600`) or the environment and adds it to the loopback call; it never reaches the browser, a URL,
  a log line or the client bundle, so XSS has nothing to steal. **`localStorage` is rejected
  outright**; if a remote browser ever needs a credential (phase 7, not v1), the only allowed form
  is an `HttpOnly; SameSite=Strict; Path=/api/mesh; Secure` session cookie holding a session id,
  never the operator token.
- **CSRF/origin.** `POST /api/mesh/command` requires `Content-Type: application/json`, an `Origin`
  equal to the app origin (or absent with `Sec-Fetch-Site: same-origin`), and the header
  `x-usb-mesh-command: 1`; a cross-origin form post can set neither. GETs are read-only.
- **Rate limits.** 30 commands/min and 5 destructive commands (unlock, emergency stop, disconnect,
  cancel, approve) per 10s; `429` with `Retry-After`. The daemon enforces independently — the UI
  limit is courtesy, the daemon limit is the control.
- **Audit.** Every operator action writes an audit entry (actor `human:<user>`, action, target,
  reason, request id, result) before dispatch and updates it with the result; the UI shows the hash.
  A broken chain is reported, not repaired. The token is scoped to one workspace; `/api/mesh/*`
  returns `403 workspace_mismatch`, never an empty snapshot.

## 8. Non-goals

Native app, public workspace sharing, an agent-facing view, screenshot/demo mode, charts over
synthetic history, and any control the daemon does not expose. If a control is not in the command
set, the UI does not draw it. Mesh never replaces an existing screen, route or MCP tool, and
removing it must leave the rest of USB+ working (D11).

## 9. Implementation notes (phase 5, 2026-12-14)

**Status: implemented.** Phase 5 ships `src/app/mesh/**` (six screens plus the existing messages
screen), `src/app/api/mesh/{state,stream,command,audit}/route.ts`, `src/lib/mesh-proxy.ts` (pure
handler logic), `src/lib/mesh-daemon.ts` extensions (server-side discovery, operator token, GET and
operator POST, status summary) and one `Footer` link. The daemon, CLI, `usb.sh`, MCP surface and
plugin contract are unchanged. Evidence: `node scripts/check-mesh-5.mjs` (16 checks: real daemon +
real Next.js dev server) and the D11 removal assertion in the CI `build` job.

### 9.1 Routes and screens as built

| Route | Status | Notes |
|---|---|---|
| `/mesh` | implemented | Agent cards, 12 count tiles, activity feed, agent-network graph, conflict center, operator command summary. |
| `/mesh/messages` | existing screen, kept | Now receives a server-rendered first paint and renders the `empty` workspace state. Contract and behaviour otherwise unchanged. |
| `/mesh/resources` | implemented | Resource table, filters, detail drawer (lease/fencing/history/conflict records), conflict resolution and force-unlock. |
| `/mesh/tasks` | implemented | One column per daemon state, backlog lane, terminal toggle, dependency hints, detail drawer, assign/reassign/cancel. |
| `/mesh/decisions` | implemented | Version history, votes/acks/objections/minority opinions, Councils with members and threshold, operator-create Council. No execution affordance. |
| `/mesh/settings` | implemented | Workspace/daemon facts, trust elevation, audit summary + verify, documentation links. The token is never rendered. |
| `/mesh/approvals` | not built | The daemon has no approvals store or approval route; drawing one would be a control it does not expose. |
| `/mesh/audit` | merged into settings | The daemon has no audit browser route; the settings screen shows the live chain summary and verification result. |

Shared navigation lives in `src/app/mesh/layout.tsx` + `components/MeshNav.tsx` and exists only
inside `/mesh`. The landing page is untouched except one Footer link to `/mesh`.

### 9.2 Data-contract deviations (documented, not silent)

1. **Maps instead of arrays.** The daemon's frozen `usb-mesh-state/v1` carries
   `agents`/`messages`/`resources`/`locks`/`conflicts`/`tasks`/`councils`/`transfers` as objects
   keyed by id (and `decisions` as `id → versions[]`), not the illustrative arrays in §4. The UI
   renders the real maps; `counts` remains authoritative for every badge and no count is derived
   from a trimmed array.
2. **Enriched snapshot.** `/api/mesh/state` adds `daemon` (status/version/bind/pid/uptime) and
   `audit` (the live `audit.ok`/`entries`/`last_hash` from `GET /mesh/v1/status`) beside the daemon
   body. Missing status data is `null`, never a fabricated value. The status summary is cached
   server-side for at most 5 s so the 2 s SSE bridge stays within the daemon's 60/min operator read
   limit; the state snapshot itself is never cached and a failed state read is still returned as a
   failure.
3. **SSE frame family.** Phase 1 has no `/mesh/v1/events`; `/api/mesh/stream` is a server-side
   polling bridge (2 s) that emits a full enriched snapshot as `event: state` with the daemon cursor
   in `id:`. `Last-Event-ID` is honoured: a reconnect at the cursor the browser already has does
   not replay that frame. The closed family set in §4 remains the target contract for a future
   daemon SSE endpoint.
4. **Empty vs offline.** A missing workspace now answers `503 {state:"empty"}` (distinct from
   `offline` and `authority_missing`) so the exact §5 copy can be rendered. The messages screen was
   updated only to render that state.
5. **`/api/mesh/audit`.** Added as a read-only GET for the settings verify action; it proxies
   `GET /mesh/v1/status`, whose `audit` field is recomputed by the daemon from disk on every read.
   There is no repair path.
6. **Command-set closure.** The proxy exposes exactly six daemon operator routes:
   `force_unlock`, `resolve_conflict`, `assign_task` (with `reassign`), `cancel_task`, `set_trust`,
   `create_council`. `approve_decision`, `pause_agent`, `resume_agent`, `disconnect_agent`,
   `assign`/`reassign` as separate wire commands and `emergency_stop` are **not** drawn because the
   daemon exposes no such operator route in phases 1–4; §3.8's table is therefore a superset of what
   exists. `resolve_conflict` is a proxy over the daemon's own conflict route, not a UI composition
   of `UNLOCK` + `CANCEL`.
7. **CSRF gate.** `POST /api/mesh/command` requires `content-type: application/json`, a non-empty
   `x-usb-mesh-command` header and, when `Origin` is present, equality with the request's own
   `Host`-derived origin. An absent `Origin` is accepted, matching the phase-5 plan wording; the
   custom header plus JSON preflight still block a cross-site form post. The route keeps a
   per-process courtesy limit of 30 commands/minute with `429` + `Retry-After`; the daemon's own
   operator limiter remains the control. The planned separate destructive-command limiter was not
   added in v1.
8. **No drag-and-drop.** The task board uses explicit confirmed dialogs; keyboard and pointer use
   the same path.
9. **No optimistic write state.** Commands report the daemon result and audit-chain head inline; the
   board/snapshot is never edited locally, so there is no optimistic state that could disagree with
   the log. The live SSE/polling snapshot settles the row.
10. **Static first paint.** Every `/mesh` page is a `force-dynamic` server component that calls the
    same server-side bridge (`readMeshState`) before rendering, so offline/empty/authority/error
    copy and the absence of agent cards are provable from the HTML response without a browser. The
    client feed then takes over over SSE, with the §4 5 s/10 s/30 s polling fallback.

### 9.3 No-fake-data rules as enforced

`check-mesh-5.mjs` renders all six screens in empty, no-agents, authority-missing, read-error and
offline states and asserts none contains `example-agent`, `sample-agent`, `demo-agent`,
`lorem ipsum`, `fake metrics`, `last known state`, `screenshot mode` or `demo mode`. The offline
overview additionally asserts that no `data-mesh-agent-card` element and no registered agent id
appear. Counts render `unknown` for a `null`; the daemon's zero is rendered as a real zero.
