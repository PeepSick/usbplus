# Protocol — USB Agent Mesh

Status: **design only.** Normative for `@peepsick/usb-mesh` and every adapter. Implements D3, D4, D7, D9 and D11 of [design-brief.md](./design-brief.md); the runtime topology is in [architecture.md](./architecture.md), the adapter contract in [adapters.md](./adapters.md). RFC 2119 keywords apply. Message type names, lock modes, resource types, presence states and task states below are **frozen PRD spellings**: they are wire values and may not be renamed inside v1.

## 1. Scope

The protocol moves **coordination facts** between agents in one workspace: presence, short messages, resource claims and locks, task state, decisions, alerts and cancellation. It carries no execution authority, no repository code, no remediation instruction and no agent-to-agent permission inheritance (D4): receiving a message never grants a capability the recipient did not already hold. It is defined independently of its bindings: WebSocket is the real-time binding, HTTP the one-shot binding, MCP a **degraded access surface**, and none of them may redefine delivery, ordering, acknowledgement or replay, which belong to the runtime (D3, D7).

## 2. Versioning and negotiation

- Version string `usb-mesh-protocol/v1`; v1 is the only version that exists. Every envelope carries `protocol_version`; every registration and `hello` frame carries `min_protocol_version` and `max_protocol_version`. Disjoint ranges are refused with `version_unsupported`; a peer MUST NOT downgrade silently.
- **v1 evolves additively only.** Unknown envelope and payload fields are ignored on read and MUST NOT be echoed. Unknown *message types* are refused with `unknown_type` (semantic, not cosmetic). Unknown values in a required enum are refused with `invalid_envelope`.
- Removing a field, changing a type, renaming a state or changing a type's meaning requires `usb-mesh-protocol/v2` plus a parallel-support window.
- A deprecated type is announced in `welcome.deprecated_types`, accepted for one minor cycle, then refused; `daemon_version` (runtime semver) is informational and MUST NOT drive feature detection — `limits` and `deprecated_types` in `welcome` are the negotiation surface.

## 3. Envelope

One JSON object per message. Wire form is UTF-8 JSON; stored form is the same object plus runtime fields (`log_seq`, `scope_seq`, `received_at`, `delivery_status`). The first fourteen fields are the PRD's required core and keep their PRD names; `channel_id`, `signature` and `nonce` are protocol additions for team addressing and D4, and rename nothing.

| Field | Type | Req | Limits and semantics |
|---|---|---|---|
| `message_id` | string | yes | `msg_` + 26-char Crockford ULID; idempotency key, unique per workspace |
| `protocol_version` | string | yes | Literal `usb-mesh-protocol/v1` |
| `sender_agent_id` | string | yes | `usb-mesh:<52-char base32 Ed25519 fingerprint>`, or reserved `usb-mesh:daemon` / `usb-mesh:operator` |
| `recipient_agent_id` | string | yes | Addressed peer or scope sentinel (§5); one recipient per envelope |
| `workspace_id` | string | yes | `ws_` + ULID; MUST equal the session's workspace |
| `project_id` | string \| null | no | `prj_` + ULID; required for project-scoped task and decision messages |
| `task_id` | string \| null | no | `task_` + ULID; required for TASK CHANNEL and every `TASK_*`/`HANDOFF` except creation |
| `channel_id` | string \| null | no | `ch_` + ULID; required for TEAM CHANNEL, forbidden otherwise |
| `message_type` | string | yes | One of the 21 types in §4 |
| `priority` | string | no | `LOW` \| `NORMAL` \| `HIGH` \| `CRITICAL`; default `NORMAL` |
| `timestamp` | string | yes | RFC 3339 UTC, millisecond precision, `Z` suffix; sender clock |
| `correlation_id` | string \| null | no | `msg_`, `task_`, `dec_`, `res_` or `ho_` id being answered |
| `payload` | object | yes | Type-specific (§4); `{}` allowed; ≤ 8192 bytes canonical JSON |
| `acknowledgement_required` | boolean | no | Default `false`; `true` requires a matching `ACKNOWLEDGEMENT` |
| `expiry` | string \| null | no | RFC 3339 UTC; null means the per-type default TTL |
| `signature` | object | conditional | `{alg:"Ed25519", key_id, value}` base64url; required for agent senders, absent for `usb-mesh:daemon` |
| `nonce` | string | yes | 22–64 chars base64url, ≥128 bits random; unique per sender per replay window |

Size limits: envelope ≤ 16 KiB, all fields except `payload` ≤ 4 KiB, `payload` ≤ 8 KiB, `payload.text`/`payload.statement` ≤ 2000 characters. Oversized input is refused with `payload_too_large` and never truncated. `recipient_agent_id` carries the address, not always an agent: DIRECT messages carry a real `agent_id`, TEAM/TASK/BROADCAST carry a scope sentinel (§5), which keeps the fourteen-field core intact and avoids a second target field.

## 4. Message types

21 types in six groups. Payload fields are required unless marked `?`. Every type also accepts `payload.note` (≤200 chars) and `payload.refs` (≤8 related ids).

### 4.1 Presence (1)

| Type | Payload | Sender → recipient |
|---|---|---|
| `PRESENCE` | `action` (`REGISTER`\|`HEARTBEAT`\|`UPDATE`\|`LEAVE`), `state`, `from_state?`, `adapter_id?`, `adapter_manifest_hash?`, `capabilities?` (`{name,status,reason?}`), `active_task_id?`, `load?` (0–100), `reason?`, `ttl_s?` | agent → daemon; daemon → workspace members on state change |

`REGISTER` carries the adapter manifest hash and capabilities and establishes the session; `HEARTBEAT` carries only `state` and `ttl_s`; `UPDATE` announces a transition; `LEAVE` ends the session. The registration *result* (token, limits, reserved ids) is returned by the binding as `welcome` / HTTP 201, not as a message.

### 4.2 Messaging (6)

| Type | Payload | Sender → recipient |
|---|---|---|
| `MESSAGE` | `text`, `format` (`text`\|`markdown`), `artifacts?` (`{kind,locator,sha256?}`) | member → AGENT, TEAM, TASK |
| `REQUEST` | `request_kind` (`INFO`\|`ACTION`\|`REVIEW`\|`DECISION_INPUT`), `subject`, `detail?`, `deadline?`, `expected_response?` | member → member or team |
| `QUESTION` | `question`, `context?`, `options?` (≤8) | member → member or team |
| `RESPONSE` | `in_reply_to` (`msg_`), `answer`, `confidence?` (`LOW`\|`MEDIUM`\|`HIGH`), `refs?` | thread member → original sender |
| `ACKNOWLEDGEMENT` | `acknowledges` (`msg_`), `status` (`RECEIVED`\|`ACCEPTED`\|`REJECTED`), `code?`, `note?` | recipient of an ack-required message → sender |
| `REPORT` | `report_type` (`PROGRESS`\|`TASK_STATUS`\|`SUMMARY`\|`INCIDENT`), `summary`, `task_id?`, `state?` (a task state), `artifacts?`, `metrics?` | assignee → daemon/supervisor; supervisor → team |

`REPORT` with `report_type = TASK_STATUS` is how `BLOCKED` and `REVIEW` are announced: the 21-type list has no dedicated blocked/review type, and adding one would mutate the frozen list (§6.2 makes the mapping explicit).

### 4.3 Resources and locks (6)

| Type | Payload | Sender → recipient |
|---|---|---|
| `RESOURCE_REQUEST` | `resource_type`, `locator`, `mode`, `lease_duration`, `lock_reason`, `metadata?` | member → daemon |
| `RESOURCE_GRANTED` | `resource_id`, `lock_id`, `lock_mode`, `expires_at`, `lease_duration`, `conditions?` | daemon → requester and holders |
| `RESOURCE_RELEASED` | `resource_id`, `lock_id`, `release_reason` (`RELEASED`\|`EXPIRED`\|`REVOKED`\|`TASK_END`) | holder, daemon or operator → members |
| `LOCK` | `resource_id`, `lock_mode`, `lease_duration`, `lock_reason`, `renew?`, `upgrade?` | member → daemon |
| `UNLOCK` | `resource_id`, `lock_id`, `lock_reason` | holder, supervisor or operator → daemon |
| `CONFLICT` | `resource_id`, `requested_mode`, `holders` (`{agent_id,lock_id,lock_mode,expires_at}`), `resolution` (`REFUSED`\|`QUEUED`\|`PREEMPTED`), `conflict_kind` (`LOCK`\|`DEPENDENCY`\|`SCHEDULE`) | daemon → requester and holders |

`RESOURCE_REQUEST` is the first touch (declare and claim a possibly unknown resource); `LOCK` acquires, renews or upgrades a lock on a registered resource; both are answered by `RESOURCE_GRANTED` or `CONFLICT`. `UNLOCK` is the command, `RESOURCE_RELEASED` the resulting announcement including expiry and revocation. Resource types: `FILE`, `DIRECTORY`, `PORT`, `PROCESS`, `DATABASE`, `GIT_BRANCH`, `WORKTREE`, `TEST_ENVIRONMENT`, `BUILD_ENVIRONMENT`, `CUSTOM_RESOURCE`.

### 4.4 Tasks and handoff (5)

| Type | Payload | Sender → recipient |
|---|---|---|
| `TASK_ASSIGNED` | `task_id`, `assignee_agent_id`, `title`, `priority`, `dependencies?`, `required_capabilities?`, `resources?`, `reason?` | supervisor, operator or daemon → AGENT; assignee → daemon on creation |
| `TASK_STARTED` | `task_id`, `started_at`, `note?` | assignee → daemon; daemon → members |
| `TASK_COMPLETED` | `task_id`, `result`, `artifacts?`, `completed_at` | assignee → daemon; daemon → supervisor |
| `TASK_FAILED` | `task_id`, `failure_reason`, `code?`, `artifacts?` | assignee, supervisor or daemon → assignee/supervisor |
| `HANDOFF` | `task_id`, `to_agent_id`, `phase` (`OFFERED`\|`ACCEPTED`\|`DECLINED`\|`EXPIRED`), `packet` (§6.4), `reason?` | current assignee or supervisor → daemon → target |

### 4.5 Decisions (1)

| Type | Payload | Sender → recipient |
|---|---|---|
| `DECISION` | `decision_id?`, `action` (`PROPOSE`\|`ACKNOWLEDGE`\|`OBJECT`\|`SUPERSEDE`), `title`, `statement`, `alternatives?` (`{option_id,description,tradeoffs?}`), `recommendation?`, `decision_owner`, `required_acknowledgers?`, `approvals?`, `objections?`, `fresh_until?`, `stale_after_days?`, `supersedes?`, `version?` | `VERIFIED`+ member → team/workspace; operator → workspace |

The registry is append-only and versioned: `ACKNOWLEDGE`, `OBJECT` and `SUPERSEDE` write new versions naming their predecessor; no action rewrites a stored decision in place (§6.5).

### 4.6 Alerts and control (2)

| Type | Payload | Sender → recipient |
|---|---|---|
| `ALERT` | `severity` (`INFO`\|`WARNING`\|`CRITICAL`), `code`, `summary`, `resource_id?`, `task_id?`, `agent_id?`, `suggested_action?` | any member → supervisor/daemon; daemon → workspace |
| `CANCEL` | `target_kind` (`TASK`\|`HANDOFF`\|`LOCK`\|`REQUEST`), `target_id`, `reason`, `cascade?` | supervisor or operator → daemon → affected agents |

Ack frames, transport heartbeats, subscriptions and operator commands are frames or HTTP calls, **not message types**. Operator control (pause, drain, stop) requires the local operator token (D5) and is never expressible as a mesh message, so an agent cannot obtain control authority by sending one.

## 5. Communication modes

The mode is derived from the `recipient_agent_id` form; it is not a separate field.

| Mode | `recipient_agent_id` | Other required fields | Who may send | Retention |
|---|---|---|---|---|
| `DIRECT MESSAGE` | `usb-mesh:<fingerprint>` or `agt_` id | none | any two workspace members; `UNTRUSTED` only to supervisor or daemon | 30 days |
| `TEAM CHANNEL` | `team:<channel_id>` | `channel_id` | channel members only, checked per send | 30 days |
| `BROADCAST` | `workspace:<workspace_id>` | none | `VERIFIED`+ only, ≤5/min per agent | 7 days |
| `TASK CHANNEL` | `task:<task_id>` | `task_id` | creator, current assignee, supervisor, operator | task lifetime + 90 days |
| `SUPERVISOR CHANNEL` | `supervisor` or the supervisor's `agent_id` | none | supervisor ↔ member; member → daemon always allowed | 180 days |

`RESTRICTED` agents cannot `BROADCAST`, cannot propose `DECISION`s, cannot take `EXCLUSIVE` or `WRITE` locks, and cannot address AGENT recipients other than the supervisor. `UNTRUSTED` agents may only register, heartbeat, read their own inbox and address the daemon. Members of different workspaces are never addressable, and ids from another workspace are never resolved: no cross-workspace delivery, no cross-workspace FK.

## 6. State machines

### 6.1 Presence

Eight states: `ONLINE`, `IDLE`, `WORKING`, `WAITING`, `BLOCKED`, `DISCONNECTED`, `ERROR`, `STOPPED`. Presence is per session: one agent with two adapters has two records and the roster shows the most advanced state.

| From | To | Trigger | Actor |
|---|---|---|---|
| (none) | `ONLINE` | `PRESENCE{REGISTER}` + first heartbeat | agent |
| `ONLINE` | `IDLE` | 60 s with no active task and no message activity | daemon |
| `IDLE` | `WORKING` | task assigned/started, or `PRESENCE{UPDATE,WORKING}` | agent/daemon |
| `WORKING` | `WAITING` | blocked on dependency or peer input | agent |
| `WAITING` | `WORKING` | dependency satisfied | daemon |
| `WORKING`/`IDLE` | `BLOCKED` | declared block: lock conflict, missing input, failure | agent |
| `BLOCKED` | `WORKING` | block resolved | agent/daemon |
| any | `DISCONNECTED` | 3 missed heartbeats (45 s) | daemon |
| `DISCONNECTED` | `ONLINE` | new session + `PRESENCE{REGISTER}` | agent |
| any | `ERROR` | adapter error, signature or replay rejection | agent/daemon |
| `ERROR` | `IDLE` | manual reset or re-register | agent/operator |
| any | `STOPPED` | `PRESENCE{LEAVE}` or operator stop | agent/operator |
| `STOPPED` | `ONLINE` | only a new registration | agent |

Heartbeat every 15 s (±3 s jitter), TTL 45 s. `WAITING` and `BLOCKED` keep the same TTL: a blocked agent still heartbeats, silence is not a block. At 45 s the daemon writes `DISCONNECTED`; at 15 min without a new session the session closes and its locks release. `STOPPED` is terminal for that session; an agent holding a lease that reaches `STOPPED` releases it immediately.

### 6.2 Task

`CREATED → QUEUED → ASSIGNED → IN_PROGRESS → BLOCKED → REVIEW → COMPLETED | FAILED | CANCELLED`

| From | To | Trigger | Actor |
|---|---|---|---|
| (none) | `CREATED` | task record persisted | daemon |
| `CREATED` | `QUEUED` | dependencies not all `COMPLETED` | daemon |
| `CREATED`/`QUEUED` | `ASSIGNED` | `TASK_ASSIGNED` accepted and dependencies satisfied | supervisor/daemon |
| `ASSIGNED` | `IN_PROGRESS` | `TASK_STARTED` | assignee |
| `IN_PROGRESS` | `BLOCKED` | `REPORT{TASK_STATUS,state:BLOCKED}` | assignee |
| `BLOCKED` | `IN_PROGRESS` | `TASK_STARTED` (resume) | assignee |
| `IN_PROGRESS` | `REVIEW` | `REPORT{TASK_STATUS,state:REVIEW}` | assignee |
| `REVIEW` | `IN_PROGRESS` | rejection via `REPORT{TASK_STATUS,state:IN_PROGRESS}` | reviewer/supervisor |
| `REVIEW` | `COMPLETED` | `TASK_COMPLETED` | reviewer/supervisor |
| `IN_PROGRESS`/`BLOCKED` | `FAILED` | `TASK_FAILED` | assignee/supervisor |
| any non-terminal | `CANCELLED` | `CANCEL{target_kind:TASK}` | supervisor/operator |

Only the current assignee may move a task into `IN_PROGRESS`, `BLOCKED` or `REVIEW`. A task whose dependencies are not all `COMPLETED` stays `QUEUED`. A dependency edge that would create a cycle is refused with `conflict`. `COMPLETED`, `FAILED` and `CANCELLED` are terminal and immutable. An assignee cannot reassign itself to another agent; that is a `HANDOFF`. `TASK_COMPLETED` releases `WRITE` locks held for that task and leaves `EXCLUSIVE` locks in place (operator release only).

### 6.3 Lock lease

`REQUESTED → GRANTED → (RENEWED) → RELEASED | EXPIRED | REVOKED | DENIED`

| From | To | Trigger |
|---|---|---|
| (none) | `REQUESTED` | `RESOURCE_REQUEST` or `LOCK` passes envelope validation |
| `REQUESTED` | `GRANTED` | compatibility passes, trust level sufficient, TTL valid |
| `REQUESTED` | `DENIED` | incompatible holder exists and the request is not queueable |
| `REQUESTED` | `QUEUED` | incompatible holder exists and wait semantics apply |
| `GRANTED` | `RENEWED` | `LOCK{renew:true}` before `expires_at` |
| `GRANTED` | `GRANTED` | `LOCK{upgrade:true}` if the new mode is compatible |
| `GRANTED`/`RENEWED`/`QUEUED` | `RELEASED` | `UNLOCK` by holder, supervisor or operator |
| `GRANTED`/`RENEWED` | `EXPIRED` | `now > expires_at` |
| any active | `REVOKED` | operator revoke, trust downgrade, presence `ERROR` |

`EXCLUSIVE` conflicts with everything, so a resource has at most one `EXCLUSIVE` holder. `READ` and `SHARED` are mutually compatible by design.

| Requested ↓ / held → | `READ` | `SHARED` | `WRITE` | `EXCLUSIVE` |
|---|---|---|---|---|
| `READ` | ✓ | ✓ | ✗ | ✗ |
| `SHARED` | ✓ | ✓ | ✗ | ✗ |
| `WRITE` | ✗ | ✗ | ✗ | ✗ |
| `EXCLUSIVE` | ✗ | ✗ | ✗ | ✗ |

`WRITE` and `EXCLUSIVE` are both single-holder but differ in lifecycle: `WRITE` TTL ≤ 600 s, auto-releases when its task completes, requires `VERIFIED`+; `EXCLUSIVE` needs an explicit `UNLOCK` or expiry, is never auto-released by task completion, and requires a heartbeat within the last 30 s — "lease expiry requires heartbeat". Lease math: `expires_at = acquired_at + lease_duration`, default 120 s, allowed 60–3600 s. Renewal is explicit and resets `expires_at`; there is **no auto-renew**. A lease never outlives its holder's presence: on `DISCONNECTED` the effective expiry is `min(expires_at, presence_lost_at + 45 s)`. Expiry is decided by the runtime's clock, never by the client's claim.

### 6.4 Handoff

`OFFERED → ACCEPTED | DECLINED | EXPIRED`, TTL 60 s.

| From | To | Trigger |
|---|---|---|
| (none) | `OFFERED` | `HANDOFF{phase:OFFERED}` from current assignee or supervisor |
| `OFFERED` | `ACCEPTED` | target sends `HANDOFF{phase:ACCEPTED}`; assignee changes at that point |
| `OFFERED` | `DECLINED` | target sends `HANDOFF{phase:DECLINED}`; task keeps its assignee |
| `OFFERED` | `EXPIRED` | no response within 60 s |

The handoff packet is the PRD's eight-part packet and MUST be complete before `OFFERED` is valid: `task_context`, `completed_work`, `remaining_work`, `modified_files`, `relevant_decisions`, `known_issues`, `required_resources`, `next_recommended_action`. The packet is stored with the handoff and is only final when the receiver `ACCEPTED`; a declined handoff keeps the packet as an audit record and transfers nothing. A task has at most one open handoff; a second offer is refused with `conflict`. Accepting transfers no locks: the new assignee claims what it needs.

### 6.5 Decision

`PROPOSED → ACKNOWLEDGED | DISPUTED → SUPERSEDED`

| From | To | Trigger |
|---|---|---|
| (none) | `PROPOSED` | `DECISION{action:PROPOSE}`, version 1 |
| `PROPOSED` | `ACKNOWLEDGED` | every `required_acknowledger` sent `ACKNOWLEDGE` |
| `PROPOSED` | `DISPUTED` | any required acknowledger sent `OBJECT` |
| `ACKNOWLEDGED`/`DISPUTED` | `SUPERSEDED` | `DECISION{action:SUPERSEDE}` names a successor |
| any | (freshness flag) | `now > fresh_until`; the record is marked stale, not changed |

Records are append-only and versioned: responses and objections never rewrite the proposal, and a supersede writes a new version naming its predecessor. A `DISPUTED` decision stays usable for coordination but MUST be rendered as disputed, never silently reopened. Freshness is a derived flag (`fresh`, `stale`) from `fresh_until` or `stale_after_days`; it never mutates the stored record.

## 7. Delivery semantics

- **At-least-once.** Every accepted message is persisted before acknowledgement and delivered to each subscriber at least once. **The mesh does not claim exactly-once**, and no adapter may present its delivery as exactly-once.
- **Idempotency.** `message_id` is the idempotency key, unique per workspace, with a 24 h dedupe index (`dedupe_window_s` = 86400 in `welcome.limits`). A repeat from the same sender returns the stored result and appends no event; a repeat from another sender is `replay_detected`.
- **Ordering scopes.** Ordering is guaranteed only within `(workspace_id, channel_id)` and within `task_id`. Each scope has a daemon-assigned monotonic `scope_seq`. No global order, no cross-scope guarantee; consumers MUST NOT infer causality from `timestamp`.
- **Acknowledgement.** When `acknowledgement_required` is `true`, or the type is `TASK_*`, `HANDOFF`, `DECISION` or `LOCK`, the recipient emits `ACKNOWLEDGEMENT` with `status: RECEIVED | ACCEPTED | REJECTED` and an optional code. Transport ack frames confirm receipt only; they do not replace the protocol acknowledgement.
- **Retry.** Only unacknowledged messages are retried, with a 10 s per-attempt timeout and ±20 % jitter: attempt 2 at 10 s, 3 at 30 s, 4 at 90 s, 5 at 5 min, 6 at 15 min after the previous attempt (cumulative 10 s, 40 s, 130 s, 7 min 10 s, 22 min 10 s). After attempt 6 the message is `DEAD_LETTERED`.
- **Expiry.** A message with `now > expiry` is not delivered, is marked `EXPIRED`, is not retried and never reaches the dead-letter queue. Default TTLs: `PRESENCE` 60 s; `MESSAGE`, `REQUEST`, `QUESTION`, `RESPONSE`, `ACKNOWLEDGEMENT` 1 h; `REPORT` 4 h; `ALERT` 1 h; resource types 5 min; `TASK_*` 24 h; `HANDOFF` 60 s; `DECISION` 7 d; `CANCEL` 24 h.
- **Dead letter and replay.** Unacknowledged messages land in the `deadletters` index, kept 7 days, readable with `mesh_read` and visible in the Command Center; replay from dead letter is an explicit operator action. `cursor` is opaque over `log_seq` (`base64url("v1:" + log_seq)`); replay returns events with `log_seq > cursor`, ≤500 per batch, and re-delivers messages already delivered, so duplicates are expected and suppressed by the receiver's `message_id` check. A cursor older than the last compaction is refused with `conflict`.
- **Duplicate suppression.** Receivers keep a `message_id` set for at least the dedupe window and their handler MUST be idempotent. The runtime dedupes again on ingest so a retry storm cannot produce two task transitions. Delivery state (`PENDING`, `DELIVERED`, `ACKED`, `EXPIRED`, `DEAD_LETTERED`) is owned by the runtime: a polling client reads that state and never maintains its own delivery claim.

## 8. Clock and time

- All timestamps are UTC RFC 3339 with millisecond precision and a `Z` suffix; local time and offsets are never stored.
- The daemon is time authority for `received_at`, `expires_at`, `log_seq` and `scope_seq`. Sender `timestamp` is recorded but never used for ordering or lease math.
- Skew tolerance ±120 s. A message outside it is refused with `invalid_envelope` and `detail: "clock_skew"`, and the rejection is audited.
- Scheduling uses a monotonic clock. On a wall-clock jump >5 s the daemon writes `ALERT`, caps any lease longer than the new horizon to its TTL, and leaves other `expires_at` values unchanged. Lease math is always `expires_at = acquired_at + lease_duration` in UTC; remaining time is `expires_at - now` with a 1 s floor and never negative.

## 9. Error model

Stable codes on every binding. `detail` is a machine-readable sub-reason (`clock_skew`, `signature_invalid`, `nonce_reused`, `cross_workspace`, `cycle`, `dependency_unmet`, `secret_detected`, `no_holder`).

| Code | Meaning | HTTP | WebSocket |
|---|---|---|---|
| `invalid_envelope` | schema violation, bad field, clock skew | 400 | `error` frame, connection kept |
| `unknown_type` | `message_type` not in §4 | 422 | `error` frame |
| `unauthorized` | missing/invalid session, signature or token | 403 | `error` frame then close 4401 |
| `not_member` | authenticated but not a member of the target scope | 403 | `error` frame |
| `conflict` | lock/version/handoff/cursor conflict, dependency cycle | 409 | `error` frame |
| `lease_expired` | lease expired or not held by sender | 409 | `error` frame |
| `replay_detected` | nonce reuse, or `message_id` owned by another sender | 409 | `error` frame then close 4409 |
| `rate_limited` | limit exceeded | 429 + `Retry-After` | `error` frame + `retry_after_s` |
| `payload_too_large` | envelope/payload/text limit exceeded | 413 | close 1009 |
| `version_unsupported` | negotiated ranges do not intersect | 426 + `supported-versions` | close 4426 |

Retryable: `rate_limited`, `conflict` (after re-read), `lease_expired` (after re-claim). Not retryable without a change: `invalid_envelope`, `unknown_type`, `unauthorized`, `not_member`, `replay_detected`, `payload_too_large`, `version_unsupported`.

## 10. Transport bindings

### 10.1 WebSocket (loopback only)

`ws://127.0.0.1:<port>/mesh/v1/socket?workspace=ws_...`, authenticated with `Authorization: Bearer <session token>`. Text frames, one JSON object each.

Client → server frames: `hello`, `subscribe` (`{scopes:[{kind:"CHANNEL"|"TASK"|"AGENT", id}], cursor?}`), `unsubscribe`, `send` (`{envelope}`), `ack` (`{message_id, status, code?}`), `heartbeat` (`{presence_state}`), `resume` (`{cursor}`), `ping`. Server → client frames: `welcome` (`{protocol_version, daemon_version, agent_id, session_id, limits, cursor, reserved_ids, deprecated_types}`), `subscribed`, `message` (`{envelope, scope_seq, log_seq}`), `ack_receipt`, `presence`, `event`, `error`, `pong`, `bye`.

```json
{"frame":"message","log_seq":4127,"scope_seq":88,"envelope":{"message_id":"msg_...","message_type":"TASK_STARTED"}}
```

One `hello` per connection; a connection with no `hello` within 10 s is closed. The protocol acknowledgement may be omitted only when `acknowledgement_required=false`. The server sends ≤500 envelopes/s per connection and closes 1013 on sustained backpressure. Connection recovery uses `resume` + `cursor`; the daemon never rewrites history to reconnect a client.

### 10.2 HTTP JSON API

| Method and path | Purpose |
|---|---|
| `POST /mesh/v1/agents/register` | register adapter + identity, returns token and `welcome` body |
| `POST /mesh/v1/agents/{agent_id}/heartbeat` | heartbeat, returns presence + pending counts |
| `POST /mesh/v1/messages` | send one envelope, same validation as WS `send` |
| `GET /mesh/v1/messages?cursor=&limit=&channel_id=&task_id=` | read/replay, ≤500, `{items,cursor,has_more}` |
| `POST /mesh/v1/messages/{message_id}/ack` | protocol acknowledgement |
| `GET /mesh/v1/state` | snapshot (agents, presence, locks, tasks, open decisions) + `cursor` |
| `GET /mesh/v1/events` | SSE, `id:` = cursor, `event:` = `message`\|`presence`\|`lock`\|`task`\|`decision`\|`alert` |
| `POST /mesh/v1/resources/{resource_id}/lock`, `DELETE .../lock/{lock_id}` | `LOCK` / `UNLOCK` |
| `POST /mesh/v1/tasks`, `PATCH /mesh/v1/tasks/{task_id}`, `GET /mesh/v1/tasks` | task create/status/list |
| `POST /mesh/v1/decisions`, `POST /mesh/v1/decisions/{id}/responses`, `GET /mesh/v1/decisions` | decision registry |
| `GET /healthz` | liveness + store schema version; no auth, no data |

Mutating routes require the session token; `/mesh/v1/state` and `/api/mesh/*` operator routes require the **local operator token**, never an agent key (D5). Every response echoes `protocol_version` and the current `cursor`.

### 10.3 MCP access surface: additive, never the bus

MCP lets tool-only agents reach the mesh. **MCP is not the bus**: the daemon owns delivery, ordering, acknowledgement, leases and replay; the tool surface is a thin, poll-based client of the same runtime. D11 is binding here: the twelve existing read-only `usb_*` tools keep their exact names, signatures and behaviour, `scripts/check-mcp.py` keeps passing, and `mesh_*` tools are added beside them. Mesh never replaces, proxies or wraps a `usb_*` tool; an agent that only has `usb_*` tools keeps working exactly as today; removing `@peepsick/usb-mesh` leaves the MCP surface and every existing capability intact.

| Tool | Binding | Notes |
|---|---|---|
| `mesh_register` | `POST /agents/register` | returns `agent_id`, token, workspace limits |
| `mesh_heartbeat` | `POST /agents/{id}/heartbeat` | carries presence state |
| `mesh_send` | `POST /messages` | one envelope, same 21 types |
| `mesh_inbox` | `GET /messages?status=PENDING&limit=` | unacknowledged only, ≤50 |
| `mesh_read` | `GET /messages?cursor=` | history/replay, ≤500 |
| `mesh_lock` / `mesh_unlock` | lock routes | claim/release with `lock_mode` + `lease_duration` |
| `mesh_task_create`, `mesh_task_assign`, `mesh_task_update`, `mesh_task_list` | task routes | transitions of §6.2 |
| `mesh_decision_propose`, `mesh_decision_respond`, `mesh_decision_read` | decision routes | append-only |
| `mesh_state` | `GET /state` | snapshot + cursor |
| `mesh_ack` | `POST /messages/{id}/ack` | explicit acknowledgement without a socket |

Polling degradation, stated plainly: latency is bounded below by the poll interval (default 5 s, minimum 2 s); there is no server push; presence looks stale between polls; acknowledgements happen on the next tool call, so an unacknowledged message can be retried while the agent still works; a lease shorter than two poll intervals can expire unseen. Polling is rate-limited to 60 calls/min/agent and MUST NOT be described as real-time. Any agent needing sub-second coordination uses WebSocket.

## 11. Short-communication guidance

The protocol is built for token economy, not chat. Structured types replace prose (a state change is one ~200-byte `TASK_STARTED`); there is no chatty handshake (`hello` once per connection, heartbeat 15 s, registration once per session, no per-message greeting, no mid-session capability renegotiation); `payload.text` ≤2000 chars, `BROADCAST` text ≤500, `summary`/`note` ≤200, handoff `task_context` ≤1000, and artifacts are referenced as `{kind, locator, sha256}` instead of pasted, so file bodies never travel through the mesh. Use `REPORT`/`ALERT` for machine events and reserve `acknowledgement_required` for messages that change state. Batch reads with `cursor` + `limit` (default 50), never "read everything". Silence is a valid answer: absence of a message is not a failure signal; presence and acknowledgements carry liveness.

The sequence below is **illustrative only** — not a required flow and not a state machine. It shows the token budget for Claude Code as supervisor, Codex as worker and OpenCode as a second worker competing for port 5432:

1. `PRESENCE{REGISTER}` ×3, once per agent (~300 bytes each).
2. `TASK_ASSIGNED` (Claude → Codex) with `dependencies: []`; daemon acknowledges.
3. `TASK_STARTED` (Codex → daemon).
4. `RESOURCE_REQUEST` (Codex → daemon, `PORT`, `EXCLUSIVE`, 120 s); OpenCode's competing request gets `CONFLICT{RESOLUTION: QUEUED}` and waits.
5. `REPORT{TASK_STATUS, state:REVIEW}` (Codex → Claude), then `DECISION{PROPOSE}` if a design choice needs a second opinion, answered by `DECISION{ACKNOWLEDGE}`.
6. `TASK_COMPLETED` (Claude), `RESOURCE_RELEASED` (Codex, `TASK_END`) — six message kinds, no prose ping-pong, no agent-to-agent file transfer.

## 12. Security-relevant protocol rules

- **Provenance.** Every agent-sent envelope carries an Ed25519 `signature` over the RFC 8785 canonical JSON of the envelope with `signature` removed. The daemon verifies before persisting and before routing; failure is `unauthorized` and is audited. `key_id` selects the public key; keys rotate without changing `agent_id`. This reuses the Trust Layer's Ed25519 + SHA-256, fail-closed conventions and adds no second trust mechanism (D11).
- **Replay window.** `nonce` is unique per `(sender_agent_id, nonce)` for 10 minutes; a repeat is `replay_detected`. `message_id` reuse by another sender is `replay_detected`; reuse by the same sender is idempotent (§7). Envelopes older than the skew window are refused before routing.
- **Recipient authorization and scope.** The sender must be a member of the target scope: workspace for `BROADCAST`, channel for TEAM CHANNEL, participant for TASK CHANNEL, and the recipient's inbox policy for DIRECT. Missing membership is `not_member`; missing identity is `unauthorized`. `workspace_id` must equal the session's workspace, and `project_id`, `task_id` and `channel_id` must resolve inside it; cross-workspace references are refused, never resolved by fallback.
- **Trust gating.** `EXCLUSIVE`/`WRITE` locks, `BROADCAST`, `DECISION` proposals and supervisor addressing require `VERIFIED`+; `TRUSTED` additionally allows operator-delegated supervisor duties; `UNTRUSTED` is limited to registration, heartbeat, inbox reads and daemon-addressed alerts. Trust changes apply to the next envelope.
- **Rate and size limits.** 20 messages/s and burst 60 per agent; `BROADCAST` 5/min; registration 10/min per workspace; MCP 60 calls/min per agent; 10 failed signature verifications per 5 min block the session and raise an `ALERT`. Size limits are enforced before payload parsing (§3); a refused message counts against the sender but is not stored.
- **Secret filtering.** Every payload is scanned before persistence: private-key blocks and known credential formats (`AKIA…`, `ghp_…`, `sk-…`, PEM headers, `.env` assignments) are hard-rejected with `invalid_envelope`/`detail:"secret_detected"`; high-entropy strings are redacted in the stored copy, recorded in the audit chain, and the sender is told by `ALERT`. The log never becomes a secret store.
- **Audit.** Accept, reject, route, lock, task, handoff and decision mutations append to the SHA-256 hash chain. A message that fails verification is never routed but is always audited.

## 13. Implemented in phase 2

Phase 2 implements the DIRECT, TEAM, TASK, BROADCAST and SUPERVISOR modes of §5 and the delivery semantics of §7 for the local daemon: a per-recipient inbox, `POST /mesh/v1/messages/{message_id}/ack` and the WebSocket `ack` frame, at-least-once delivery with retry/backoff, dead-lettering after the configured attempts (`deadletters.jsonl` + `message.dead_lettered`), `message_id` idempotency before nonce replay checks, ordering only inside `(workspace_id, channel_id)` or `task_id` via a daemon-assigned `scope_seq`, and history paging over the opaque cursor (`limit`, `cursor`, `has_more`).

Deliberate phase-2 limits, stated so the wire contract is not over-read:

- TEAM channel membership is explicit. The first sender creates the channel and is its only member; later sends require membership (`not_member`/`channel_membership_required`). A channel created through `POST /mesh/v1/channels` names its members at creation.
- TASK channel scope is workspace-wide until the task registry lands in phase 4; the ordering scope is already per task, and membership will be enforced there.
- BROADCAST is not trust-gated yet: no registration path reaches `VERIFIED` in phase 2, so blocking on trust would make the mode dead code. It is rate-limited to 5/min per agent and will be trust-gated when trust levels become assignable.
- SUPERVISOR messages are stored and visible to the operator (operator token on `GET /mesh/v1/messages`); the operator UI is phase 5.
- `ACKNOWLEDGEMENT` over MCP is the `mesh_ack` tool; no new message type is added and the 21 frozen types are unchanged. The existing `usb_*` MCP tools are untouched (D11).

## 14. Implemented in phase 3

Phase 3 implements the resource/lock surface of §4.3 and the lease state machine of §6.3 for
the local daemon. It is additive: the 21 message types, the envelope and the phase-1/2 delivery
semantics are unchanged.

### 14.1 Resource identity and binding

A resource is addressed by its canonical id `"<kind>:<value>"`; the wire `resource_type` is
derived from `<kind>` and is never sent twice:

| `resource_type` | id prefix | Example | Value rules |
|---|---|---|---|
| `FILE` | `file:` | `file:src/auth.ts` | workspace-relative path; no absolute path, no `..`, no symlink component |
| `DIRECTORY` | `directory:` | `directory:src` | same as FILE |
| `PORT` | `port:` | `port:3000` | integer 1–65535 |
| `PROCESS` | `process:` | `process:pid:4242` | `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}` |
| `DATABASE` | `database:` | `database:app/public` | name or name/schema |
| `GIT_BRANCH` | `git-branch:` | `git-branch:feat/mesh` | Git ref rules; no `..`, no `~^:?*[\`, no trailing `.lock` |
| `WORKTREE` | `worktree:` | `worktree:wt/phase-3` | workspace-relative path |
| `TEST_ENVIRONMENT` | `test-environment:` | `test-environment:node-20` | restricted token (no traversal) |
| `BUILD_ENVIRONMENT` | `build-environment:` | `build-environment:ci-linux` | restricted token (no traversal) |
| `CUSTOM_RESOURCE` | `custom:` | `custom:design-doc` | restricted token (no traversal) |

`FILE`, `DIRECTORY` and `WORKTREE` values are resolved against the **requesting agent's**
workspace (see §14.4); the daemon refuses a value that would leave it before any lease is
granted. The canonical id is also the coordination key: two agents that both claim
`file:src/auth.ts` contend on one lock even though each has a private workspace root.

### 14.2 Lock decisions

- The compatibility matrix of §6.3 is enforced exactly: `READ`/`SHARED` coexist, `WRITE` and
  `EXCLUSIVE` are single-holder and exclude every mode including themselves.
- **Phase-3 trust rule:** `WRITE` is allowed for any registered agent, including `UNTRUSTED`,
  because it is lease-bound (default 120 s, explicit renewal, never auto-renewed).
  `EXCLUSIVE` requires `trust_level >= VERIFIED` and only the operator can raise a trust level;
  an agent can never self-elevate. This narrows §5/§12 ("`EXCLUSIVE`/`WRITE` … require
  `VERIFIED`+") to `EXCLUSIVE` only; the deviation is recorded here so it is not mistaken for
  the frozen rule.
- Acquisition is one synchronous critical section in the lock manager: it expires due leases,
  checks compatibility and appends the grant before returning, so simultaneous requests have
  exactly one winner.
- A grant carries `fence`, strictly increasing per resource across every earlier grant
  (including released and expired ones). Renewal keeps the fence. After expiry the old
  `lock_id` is no longer live, so a stale holder's `renew` is refused with
  `lease_expired`/`stale_holder`; a presented fence lower than the live one is
  `lease_expired`/`fence_stale`.
- **Lazy expiry, no reaper:** nothing sweeps leases in the background. Every lock operation and
  every resource/conflict read first expires the leases whose `expires_at <= now` by appending
  `lock.expired`; the transition is idempotent and happens exactly once per lease.
- `READ` and `SHARED` leases do not block each other; a lease never outlives the daemon's
  clock, and the client's clock is never used for lease math.

### 14.3 Conflicts

A refused request appends `conflict.opened` (requester, holders, resource, requested mode,
`created_at`, `conflict_kind: LOCK`) and stores a protocol `CONFLICT` message addressed to each
holder (`resolution: REFUSED`), which the holder sees in history and over the socket. The HTTP
refusal is `409`, code `conflict`, and carries `conflict`, `holders` and `holder_agent_id` so a
client can name the owner without a second read. Operator resolutions are `deny`
(`DENIED`/`DENY`), `revoke_holder` (revokes the holder's live lease(s), `RESOLVED`/
`REVOKE_HOLDER`) and `queue` (`QUEUED`/`QUEUE`); every resolution is audited.

### 14.4 Workspace and transfers

Each agent gets `~/.usb-mesh/<workspace>/agents/<agent-dir>/` (0700; `:` in the agent id is
mapped to `_`) plus one `shared/` directory. Registration creates the directory and appends
`workspace.registered` once. Confinement is fail-closed: absolute paths, `..`, NUL bytes, a
resolved target outside the root and any symlinked component are refused for reads and writes;
an agent's resolved path must be inside its own root or `shared/`. There is no API that reads
another agent's root.

Transfers use `usb-mesh-transfer/v1`:

```json
{"schema":"usb-mesh-transfer/v1","manifest_id":"msg_...","message_id":"msg_...",
 "workspace_id":"ws_...","sender_agent_id":"usb-mesh:...","recipient_agent_ids":["usb-mesh:..."],
 "recipient_agent_id":"usb-mesh:...","original_name":"report.txt","size":21,
 "sha256":"<hex>","created_at":"2026-12-13T...Z","status":"CREATED"}
```

The daemon copies the sender's file (≤ 25 MB, never truncated) into each recipient's
`incoming/<message_id>/` with temp-file + fsync + rename, writes the manifest beside it, appends
`transfer.created` and audits it. The recipient lists (`inbox`/`sent`), verifies and accepts
(`transfer.accepted`); an id that is not a registered member of this workspace is refused with
`not_member`/`unknown_recipient` (no cross-workspace transfer). A sender can only transfer a
path inside its own workspace.

### 14.5 Bindings added in phase 3

HTTP (agent session unless marked operator):

| Method and path | Purpose |
|---|---|
| `POST /mesh/v1/agents/{agent_id}/trust` | operator trust change (`RESTRICTED`/`VERIFIED`/`TRUSTED`), audited as `agent.trust_changed` |
| `GET /mesh/v1/workspace` | this agent's workspace path, creation time, entries and shared path |
| `GET /mesh/v1/workspaces` | operator view of all agent workspaces |
| `GET /mesh/v1/resources` | resources with live leases, holders, modes, fences |
| `POST /mesh/v1/resources/request` | request a lease (`resource_id`, `mode`, `lease_ms`/`lease_duration`, `reason`) |
| `POST /mesh/v1/resources/{resource_id}/renew` | renew before expiry (holder only) |
| `POST /mesh/v1/resources/{resource_id}/release` | release (holder only) |
| `POST /mesh/v1/resources/{resource_id}/force-unlock` | operator revoke of every live lease, audited |
| `GET /mesh/v1/conflicts` | operator conflict list |
| `POST /mesh/v1/conflicts/{conflict_id}/resolve` | operator `deny`/`revoke_holder`/`queue` |
| `POST /mesh/v1/transfers`, `GET /mesh/v1/transfers` | send/list managed transfers |
| `POST /mesh/v1/transfers/{transfer_id}/accept` | recipient accept |

WebSocket frames: `lock` (`{resource_id, mode, lease_ms, reason}` → `lock_result`),
`unlock` (`{resource_id, lock_id}` → `unlock_result`), `renew` (`{resource_id, lock_id,
lease_ms, fence}` → `renew_result`), and `subscribe` with `scopes: [{kind: "RESOURCE" |
"LOCK" | "CONFLICT" | "TRANSFER" | "WORKSPACE" | …}]` to filter the `event` frames. A
connection that sends no `subscribe` keeps the phase-1/2 behaviour of receiving every
broadcast event. The phase-3 MCP tools are `mesh_lock`, `mesh_unlock`, `mesh_renew`,
`mesh_resources`, `mesh_transfer_send`, `mesh_transfer_list` (12 `mesh_*` tools in total).

### 14.6 Deliberate phase-3 limits

- Leases are **advisory**: a lock cannot bind a tool that does not speak the mesh. The daemon
  never claims enforcement over files it does not own and never kills a process or remediates
  a conflict (non-scope).
- Lease state is rebuilt from the event log on restart, but a lease does not survive as an
  obligation: the plan treats locks as runtime state, so a restart is allowed to expire them
  lazily rather than resurrecting ownership.
- The "heartbeat within 30 s" precondition for `EXCLUSIVE` (§6.3) is not enforced yet; trust
  is. Presence-tied early release (`DISCONNECTED` caps `expires_at`) is deferred with it.
- `queue` resolution records the decision; it does not implement a waiter queue (phase 4
  schedules work). `deny` and `revoke_holder` are final for the recorded conflict.

## 15. Implemented in phase 4

Phase 4 implements the task machine of §6.2, the handoff packet of §6.4 and the decision
registry of §6.5, and adds the operator-managed Council. Everything is additive: the envelope,
the 21 frozen message types, delivery semantics and the phase-3 lock/resource surface are
unchanged, and a task/decision/Council record is a coordination fact with **no execution
authority**.

### 15.1 Task registry and the dependency DAG

Every task carries the PRD fields: `task_id`, `project_id`, `workspace_id`, `title`,
`description`, `assigned_agent`, `priority`, `status`, `dependencies`, `required_capabilities`,
`resources`, `created_at`, `started_at`, `completed_at`, `result`, `artifacts`, plus
`blocking_reason`, `on_agent_lost`, `agent_lost` and a monotonic `version`.
`required_capabilities`, `resources` and `artifacts` are **declarations**: they grant nothing
and lock nothing. Auto-assignment ("pick the agent whose capabilities match") is not in v1.

- States are the frozen nine. Terminal states are immutable.
- **Dependency readiness is `BLOCKED`, deliberately stricter than §6.2.** `protocol.md` §6.2
  says an unsatisfied dependency keeps a task `QUEUED`; the phase-4 deliverable requires a
  dependency-blocked task to be visibly `BLOCKED` with `blocking_reason: "dependencies_unmet"`
  and to become ready (`QUEUED`) event-driven when the last dependency completes. The
  observable form is implemented here; the deviation is recorded so it is not mistaken for
  the frozen rule.
- **Creation refuses a cycle** (`409 conflict` / `detail: "dependency_cycle"`), a self-edge
  and an unknown dependency (`unknown_dependency`). The operator-only edge route
  `POST /mesh/v1/tasks/{id}/dependencies` adds one edge and is refused with the same code when
  the edge would close a cycle or the dependent has left `CREATED`/`QUEUED`/`BLOCKED`.
- **One assignee.** `claim` is the agent route for an unassigned, ready task; `assign` is the
  operator route. A second claim and a second assignment are both refused with
  `task_already_assigned`. Only the operator can create, assign, cancel or reassign; an agent
  session is refused (`unauthorized`) on those routes.
- **Only the current assignee** may move a task to `IN_PROGRESS`, `BLOCKED`, `REVIEW`,
  `COMPLETED` or `FAILED`; any other agent gets `not_member` / `not_assignee`. The operator
  may cancel any non-terminal task and may sign off `REVIEW` → `COMPLETED`.
- **False completion is refused.** `COMPLETED` requires the current owner, status
  `IN_PROGRESS` and a non-empty `result.summary`; the operator path requires `REVIEW`. A
  terminal task cannot move again.
- **Partial completion policy `on_agent_lost: BLOCKED`.** When an agent disappears
  (`DISCONNECTED`, `STOPPED` or `ERROR`) while owning a task in `IN_PROGRESS` or `REVIEW`, the
  daemon moves that task to `BLOCKED` with `blocking_reason: "agent_lost"`, records
  `agent_lost: true` and audits `task.agent_lost`. The assignee is **not** changed. Recovering
  the task is an explicit operator reassignment or a completed handoff. `ASSIGNED` tasks are
  left assigned: the agent never started, so nothing was partially completed.

### 15.2 Handoff

`OFFERED → ACCEPTED | DECLINED | EXPIRED`, TTL 60 s by default (configurable for tests).
The PRD's eight-part packet is required before an offer is accepted:
`task_context`, `completed_work`, `remaining_work`, `modified_files`, `relevant_decisions`,
`known_issues`, `required_resources`, `next_recommended_action`. The four narrative parts must
be non-empty (a blank sentence carries no context); the four list parts must be present as
arrays and may legitimately be empty. A missing part is `400` /
`handoff_packet_<part>_required`; nothing is fabricated.

Only the current owner may offer (the supervisor/operator path is the operator reassignment
route in phase 4); a task has at most one open offer (`handoff_already_open`); only the named
receiver may accept or decline (`not_handoff_target`); an unanswered offer expires lazily on
the next read or operation and is audited as `task.handoff_expired`. Acceptance moves
`assigned_agent` at that instant, keeps the task's own progress state (`IN_PROGRESS` stays
`IN_PROGRESS`), records `final_packet_hash` and writes `task.handoff_accepted`. **A handoff
transfers ownership only**: the receiver's trust level, permissions and resource leases are
unchanged, and `packet.required_resources` creates no lease. Accepting is never a privilege
transfer (D4).

### 15.3 Decisions and the Council

- A decision identity `dec_` has an append-only list of versions; version 1 is `PROPOSED`.
  `statement`/`proposal`, `title`, `alternatives` and `owner` are frozen once written. Votes
  are appended to the version they were cast on; the projection recomputes `acks`,
  `objections`, `minority_opinions`, `passed` and the status from the vote list, so replay is
  deterministic and no stored proposal is ever rewritten.
- `PROPOSED → ACKNOWLEDGED | DISPUTED → SUPERSEDED`. `passed` is computed from the
  membership snapshot taken at proposal time: `votes >= quorum` and
  `acks >= 1` (MAJORITY) / `= member_count` (UNANIMOUS), where MAJORITY is
  `floor(member_count / 2) + 1`. A supersede writes version N+1 naming
  `<decision_id>@v<N>`, marks the previous version `SUPERSEDED` with `superseded_by`, and
  carries the previous minority opinions forward marked `inherited`. History is never deleted.
- **Council.** `POST /mesh/v1/councils` is operator-only and fixes `members`, `threshold`
  (`MAJORITY`|`UNANIMOUS`) and `quorum` at creation. `join`/`leave` are operator-only; there
  is **no agent-facing route** that adds a member or changes a threshold, and no decision
  payload may carry one. Only members may propose, vote or object; a non-member is refused
  with `not_member` / `not_council_member`. One vote per member per version: a second vote is
  `conflict` / `duplicate_vote`, never an overwrite. Identity always comes from the
  authenticated session; an `agent_id` in the body is ignored.
- A decision proposed without a Council is a workspace record gated on `VERIFIED`+ (the §5
  rule); a Council decision is gated on membership instead, because Council membership is the
  operator's explicit delegation. That narrowing is stated rather than implied.
- **Hard non-bypass rules.** Every version stores `authority: {record_only: true,
  grants_trust: false, grants_resources: false, overrides_operator: false,
  executes_action: false}`. A proposal whose body carries a structural authority request
  (`trust_level`, `grant_resources`, `permissions`, `override_operator`, `override_approval`,
  `execute`, `add_member`, `threshold`, `quorum`, …) is refused with `400` /
  `council_authority_denied` and is **not stored**. A passed decision produces a record only:
  it cannot change a trust level, grant a resource or lock, override an operator denial or a
  Trust Security approval, add a Council member, change a threshold, or execute an action.
  Execution, if any, is a separate operator action audited on its own. Deliberation and
  execution are different surfaces by construction, not by convention.

### 15.4 Bindings added in phase 4

HTTP (agent session unless marked operator; an agent token is refused on operator routes):

| Method and path | Purpose |
|---|---|
| `POST /mesh/v1/tasks` | operator: create (`dependencies`, `assign_to` optional) |
| `GET /mesh/v1/tasks` | list with `status`, `assigned_agent`, `project_id`, `dependency` filters |
| `GET /mesh/v1/tasks/{task_id}` | one task, its open handoff and its handoff history |
| `POST /mesh/v1/tasks/{task_id}/assign` | operator: assign, or reassign with `reassign: true` |
| `POST /mesh/v1/tasks/{task_id}/claim` | agent: claim an unassigned, ready task |
| `POST /mesh/v1/tasks/{task_id}/status` | owner-only transition (`result` required for `COMPLETED`) |
| `POST /mesh/v1/tasks/{task_id}/handoff` | current owner: offer the eight-part packet |
| `POST /mesh/v1/tasks/{task_id}/accept-handoff`, `.../decline-handoff` | named receiver only |
| `POST /mesh/v1/tasks/{task_id}/cancel` | operator: cancel a non-terminal task |
| `POST /mesh/v1/tasks/{task_id}/dependencies` | operator: add one DAG edge (cycle refused) |
| `POST /mesh/v1/decisions`, `GET /mesh/v1/decisions`, `GET /mesh/v1/decisions/{id}` | propose / list latest / read one with full history |
| `POST /mesh/v1/decisions/{id}/vote`, `.../object`, `.../supersede` | one vote per member per version; append-only supersede |
| `POST /mesh/v1/councils` | operator: create with fixed members/threshold/quorum |
| `GET /mesh/v1/councils`, `GET /mesh/v1/councils/{id}` | read |
| `POST /mesh/v1/councils/{id}/join`, `.../leave` | operator: membership change (audited) |

WebSocket: `task.*`, `decision.*` and `council.*` events are pushed as the same `event` frame
and can be selected with `subscribe` scopes `TASK`, `DECISION` and `COUNCIL`. The phase-4 MCP
surface adds `mesh_task_create`, `mesh_task_assign`, `mesh_task_update`, `mesh_task_list`,
`mesh_task_handoff`, `mesh_task_handoff_accept`, `mesh_decision_propose`, `mesh_decision_vote`,
`mesh_decision_list`, `mesh_council_create`, `mesh_council_list` (23 `mesh_*` tools in total).
The operator-authority tools (`mesh_task_create`, `mesh_task_assign`, `mesh_council_create`)
read the operator token only from the MCP server's own environment; without it they fail closed
with `operator_authority_required` and create nothing. The 12 read-only `usb_*` tools are
untouched (D11).

### 15.5 Deliberate phase-4 limits

- **No project registry.** `project_id` is a required field per the schema, but v1's phase 4
  has no projects surface; tasks default to one reserved `prj_` id and an operator may pass an
  explicit one. It is a grouping label, not a permission boundary.
- **No supervision or execution.** A task transition never runs a command, touches a file or
  releases a lock; task completion does not auto-release `WRITE` leases yet (the phase-3
  contract for that is deferred to the UI/operator surface).
- **Cancel does not cascade.** Cancelling a task leaves its dependents `BLOCKED`; an operator
  sees the block and decides. There is no "orphan reaper".
- **No auto-assignment.** Capabilities are declarations; claiming/assignment stays explicit.
- **The handoff supervisor path** (`from` a supervisor rather than the owner) is the operator
  reassignment route in phase 4; `HANDOFF` as a wire message type is not yet emitted, the HTTP
  route is the transport. The frozen message-type list is unchanged.
- **No UI.** The `/mesh` board and decision registry screens are phase 5; phase 4 exposes the
  data and the routes they will read.


