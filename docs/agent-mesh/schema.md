# Schema — USB Agent Mesh

Status: **design only.** The relational model behind `MeshStore` (D2). `protocol.md` defines
the wire; this file defines what is stored, what may change, and how the FileStore lays it
out on disk. [design-brief.md](./design-brief.md) owns D2/D4/D9/D11;
[architecture.md](./architecture.md) owns the daemon that writes here;
[adapters.md](./adapters.md) owns the capability vocabulary.

Two rules govern every table: every record carries `workspace_id` and no foreign key ever
crosses a workspace boundary; and the model is backend-neutral — the default `FileStore` is
the reference implementation, Postgres is a documented second backend, and **the runtime
never assumes a database is present**.

## 1. Enumerations

Enumerations are stored as text plus a `CHECK` in Postgres and as validated strings in the
FileStore. Wire values are the frozen PRD spellings.

| Enum | Values |
|---|---|
| presence state | `ONLINE`, `IDLE`, `WORKING`, `WAITING`, `BLOCKED`, `DISCONNECTED`, `ERROR`, `STOPPED` |
| task status | `CREATED`, `QUEUED`, `ASSIGNED`, `IN_PROGRESS`, `BLOCKED`, `REVIEW`, `COMPLETED`, `FAILED`, `CANCELLED` |
| lock mode | `SHARED`, `EXCLUSIVE`, `READ`, `WRITE` |
| lock status | `REQUESTED`, `GRANTED`, `RENEWED`, `QUEUED`, `DENIED`, `RELEASED`, `EXPIRED`, `REVOKED` |
| resource type | `FILE`, `DIRECTORY`, `PORT`, `PROCESS`, `DATABASE`, `GIT_BRANCH`, `WORKTREE`, `TEST_ENVIRONMENT`, `BUILD_ENVIRONMENT`, `CUSTOM_RESOURCE` |
| trust level | `TRUSTED`, `VERIFIED`, `RESTRICTED`, `UNTRUSTED` |
| capability status | `SUPPORTED`, `DEGRADED`, `UNSUPPORTED` |
| message type | the 21 values in `protocol.md` §4 |

## 2. Identity conventions

| Entity | Id form | Example |
|---|---|---|
| workspace | `ws_` + 26-char ULID | `ws_01JAX3N2C4B5A6Z7Y8X9W0V1T2` |
| project | `prj_` + ULID | `prj_01JAX3P...` |
| task | `task_` + ULID | `task_01JAX3Q...` |
| decision | `dec_` + ULID | `dec_01JAX3R...` |
| resource | `res_` + ULID | `res_01JAX3S...` |
| message | `msg_` + ULID | `msg_01JAX3T...` |
| agent | `agt_` + ULID; wire `usb-mesh:<fingerprint>` | mapping is deterministic: `agent_id = "usb-mesh:" + pk.slice(4)` |
| session | `ses_` + ULID | `ses_01JAX3V...` |
| adapter | `adp_` + ULID | `adp_01JAX3W...` |
| handoff | `ho_` + ULID | `ho_01JAX3X...` |
| channel | `ch_` + ULID | `ch_01JAX3Y...` |
| lock | `lck_` + ULID | `lck_01JAX3Z...` |
| event | `evt_` + ULID (or `log_seq`) | `evt_01JAX40...` |

ULIDs are time-sortable, so index files stay append-friendly. All timestamps are UTC RFC 3339 with millisecond precision (`...Z`) in the FileStore, `timestamptz` in Postgres. Null means "not known / not applicable" and is never encoded as an empty string.

## 3. Entities

Each entry gives purpose, primary key, fields with types and nullability, indexes and
invariants. `timestamptz` fields are non-null unless marked nullable. Every table also has
`workspace_id` (text, not null, part of every index prefix) unless it is the workspace row
itself.

### 3.1 `workspaces`
Tenancy and store root; one directory per workspace.
- **PK** `workspace_id`.
- **Fields** `name` text NOT NULL (unique among live rows) · `root_path` text NULL · `operator_token_hash` text NOT NULL · `store_schema_version` int NOT NULL · `settings` jsonb NOT NULL default `{}` · `created_at` · `updated_at` · `deleted_at` NULL.
- **Indexes** unique `(name)` where `deleted_at is null`; `(deleted_at)`.
- **Invariants** the operator token is a hash, never plaintext; delete is soft and only allowed with no active session or lock; a workspace's `store_schema_version` never exceeds the daemon's.

### 3.2 `agents`
Roster of agent identities; one row per Ed25519 keypair per workspace.
- **PK** `agent_id` (`agt_` + ULID; wire form derived, see §2).
- **Fields** `display_name` text NOT NULL · `fingerprint` text NOT NULL · `public_key` text NOT NULL · `key_id` text NOT NULL · `trust_level` text NOT NULL default `UNTRUSTED` · `adapter_id` text NULL · `presence_state` text NOT NULL default `DISCONNECTED` · `last_heartbeat_at` timestamptz NULL · `capabilities` jsonb NOT NULL default `[]` · `created_at` · `updated_at` · `deleted_at` NULL.
- **Indexes** unique `(workspace_id, fingerprint)`; `(workspace_id, presence_state)`; `(workspace_id, last_heartbeat_at)`.
- **Invariants** `agent_id` and `fingerprint` are immutable; a trust-level change writes an audit row and takes effect on the next envelope; `deleted_at` retains the id and fingerprint forever (no id reuse).

### 3.3 `adapters`
Registered adapter manifests (Claude Code, Codex, …), one row per manifest hash.
- **PK** `adapter_id`.
- **Fields** `name` text NOT NULL · `vendor` text NOT NULL · `version` text NOT NULL · `manifest_hash` text NOT NULL (SHA-256) · `publisher_key_id` text NOT NULL · `capabilities` jsonb NOT NULL · `required_permissions` jsonb NOT NULL default `[]` · `manifest` jsonb NOT NULL · `status` text NOT NULL default `ACTIVE` (`ACTIVE`|`REVOKED`) · `registered_at` · `revoked_at` NULL.
- **Indexes** unique `(workspace_id, manifest_hash)`; `(workspace_id, status)`.
- **Invariants** the manifest hash must match the stored manifest; a revoked adapter cannot register new sessions; capabilities are only `SUPPORTED` when an evidence ref exists (§3.17).

### 3.4 `sessions`
Short-lived scoped tokens bound to workspace + project + agent (D4).
- **PK** `session_id`.
- **Fields** `agent_id` text NOT NULL · `project_id` text NULL · `token_hash` text NOT NULL · `scopes` jsonb NOT NULL · `transport` text NOT NULL (`WS`|`HTTP`|`MCP`) · `issued_at` · `expires_at` · `last_seen_at` · `closed_at` NULL · `close_reason` text NULL.
- **Indexes** unique `(token_hash)`; `(workspace_id, agent_id, closed_at)`; `(expires_at)`.
- **Invariants** a token is stored only as a hash; `expires_at - issued_at` ≤ 12 h; closing is one-way; a session never outlives its agent's trust downgrade.

### 3.5 `projects`
Repository-scoped grouping for tasks, decisions and messages.
- **PK** `project_id`.
- **Fields** `name` text NOT NULL · `root_path` text NULL · `default_branch` text NULL · `settings` jsonb NOT NULL default `{}` · `created_at` · `updated_at` · `deleted_at` NULL.
- **Indexes** unique `(workspace_id, name)` where live; `(workspace_id, deleted_at)`.
- **Invariants** `root_path` must stay inside the workspace's allowed roots; soft delete is refused while an open task references the project.

### 3.6 `messages`
Every accepted envelope plus its runtime state; the unit of delivery and replay.
- **PK** `message_id`.
- **Fields** `sender_agent_id` text NOT NULL · `recipient_agent_id` text NOT NULL · `project_id` NULL · `task_id` NULL · `channel_id` NULL · `message_type` text NOT NULL · `priority` text NOT NULL default `NORMAL` · `timestamp` timestamptz NOT NULL · `correlation_id` NULL · `payload` jsonb NOT NULL · `acknowledgement_required` boolean NOT NULL default false · `expiry` timestamptz NULL · `signature` jsonb NOT NULL · `nonce` text NOT NULL · `scope_seq` bigint NOT NULL · `log_seq` bigint NOT NULL · `delivery_status` text NOT NULL default `PENDING` · `received_at` · `attempts` int NOT NULL default 0 · `redactions` jsonb NOT NULL default `[]`.
- **Indexes** unique `(workspace_id, message_id)`; unique `(workspace_id, sender_agent_id, nonce)`; `(workspace_id, channel_id, scope_seq)`; `(workspace_id, task_id, scope_seq)`; `(workspace_id, delivery_status, expiry)`; `(workspace_id, sender_agent_id, timestamp)`.
- **Invariants** `payload` and `signature` are immutable after insert; `delivery_status` only moves forward (`PENDING`→`DELIVERED`→`ACKED`|`EXPIRED`|`DEAD_LETTERED`); `scope_seq` is unique per scope; `(workspace_id, message_id)` is the idempotency key.

### 3.7 `conversations`
Channels and threads: TEAM CHANNEL, TASK CHANNEL, DIRECT thread.
- **PK** `channel_id`.
- **Fields** `kind` text NOT NULL (`TEAM_CHANNEL`|`TASK_CHANNEL`|`DIRECT_THREAD`) · `title` text NULL · `task_id` NULL · `members` jsonb NOT NULL (agent ids) · `created_by` text NOT NULL · `created_at` · `archived_at` NULL · `retention_days` int NOT NULL.
- **Indexes** `(workspace_id, kind, archived_at)`; `(workspace_id, task_id)`; GIN `(members)`.
- **Invariants** membership is the authorization source for TEAM CHANNEL; a `TASK_CHANNEL` is bound to exactly one task; archived channels are read-only.

### 3.8 `events`
The append-only event log; the source of truth from which snapshots are derived (D2, D7).
- **PK** `(workspace_id, log_seq)`; surfaced id `evt_`+ULID.
- **Fields** `log_seq` bigint NOT NULL (monotonic per workspace) · `type` text NOT NULL (`message.stored`, `presence.changed`, `lock.granted`, `task.transitioned`, `decision.versioned`, `audit.appended`, …) · `actor` text NOT NULL · `entity_id` text NULL · `scope` jsonb NOT NULL · `payload` jsonb NOT NULL · `prev_hash` text NOT NULL · `hash` text NOT NULL · `created_at`.
- **Indexes** unique `(workspace_id, log_seq)`; `(workspace_id, type, created_at)`; `(workspace_id, entity_id)`.
- **Invariants** insert-only — no update, no delete; `log_seq` has no gaps; `prev_hash` equals the previous row's `hash`; `hash = sha256(canonical(event without hash))`.

### 3.9 `resources`
Registry of sharable things: files, ports, databases, branches, worktrees, environments.
- **PK** `resource_id`.
- **Fields** `resource_type` text NOT NULL · `locator` text NOT NULL (path, `host:port`, branch name, …) · `canonical_key` text NOT NULL (normalized locator) · `registered_by` text NOT NULL · `task_id` NULL · `metadata` jsonb NOT NULL default `{}` · `created_at` · `last_seen_at` · `deleted_at` NULL.
- **Indexes** unique `(workspace_id, resource_type, canonical_key)`; `(workspace_id, task_id)`; `(workspace_id, resource_type)`.
- **Invariants** the same physical resource cannot be registered twice under one canonical key; `canonical_key` is derived from `locator` by the type's normalizer and is immutable; delete is soft.

### 3.10 `resource_locks`
Leases; the PRD lock fields verbatim plus lease bookkeeping.
- **PK** `lock_id` (`lck_` + ULID); also `(resource_id, lock_id)`.
- **Fields** `resource_id` text NOT NULL · `resource_type` text NOT NULL · `owner_agent_id` text NOT NULL · `task_id` NULL · `lock_mode` text NOT NULL · `acquired_at` · `expires_at` · `lease_duration` int NOT NULL (seconds, 60–3600) · `lock_reason` text NOT NULL · `status` text NOT NULL default `REQUESTED` · `renewed_at` NULL · `released_at` NULL · `release_reason` text NULL.
- **Indexes** `(workspace_id, resource_id, status)`; unique partial `(workspace_id, resource_id)` where `status in ('GRANTED','RENEWED') and lock_mode = 'EXCLUSIVE'`; `(workspace_id, owner_agent_id, status)`; `(expires_at)`.
- **Invariants** at most one live `EXCLUSIVE` lock per resource (partial unique index is the enforcement point); `READ` and `SHARED` holders coexist; `WRITE` is single-holder and never coexists with `SHARED`/`READ`; `expires_at = acquired_at + lease_duration`; a renewal requires a heartbeat within 30 s; `status` only moves forward from `REQUESTED`.

### 3.11 `tasks`
Work registry with the PRD task fields.
- **PK** `task_id`.
- **Fields** `project_id` text NOT NULL · `title` text NOT NULL · `description` text NULL · `assigned_agent` text NULL · `priority` text NOT NULL default `NORMAL` · `status` text NOT NULL default `CREATED` · `dependencies` jsonb NOT NULL default `[]` · `required_capabilities` jsonb NOT NULL default `[]` · `resources` jsonb NOT NULL default `[]` · `created_by` text NOT NULL · `created_at` · `started_at` NULL · `completed_at` NULL · `result` jsonb NULL · `artifacts` jsonb NOT NULL default `[]` · `blocking_reason` text NULL · `version` int NOT NULL default 1 · `updated_at`.
- **Indexes** `(workspace_id, status, priority)`; `(workspace_id, assigned_agent, status)`; `(workspace_id, project_id, status)`; GIN `(dependencies)`.
- **Invariants** `status` follows §6.2 of `protocol.md`; terminal states are immutable; `started_at` is set once on the first `IN_PROGRESS`; `completed_at` is set only for `COMPLETED`; `version` increments on every transition (optimistic concurrency); dependency edges come from `task_dependencies`, not only from the jsonb copy.

### 3.12 `task_dependencies`
Directed edges of the task DAG.
- **PK** `(task_id, depends_on_task_id)`.
- **Fields** `created_at` · `created_by` text NOT NULL.
- **Indexes** `(workspace_id, task_id)`; `(workspace_id, depends_on_task_id)` (reverse traversal).
- **Invariants** both tasks are in the same workspace and project; self-edges are refused; an insert that closes a cycle is refused with `conflict` inside the same transaction as the edge check; an edge may not be added after the dependent task leaves `CREATED`/`QUEUED`.

### 3.13 `handoffs`
Task transfer offers with the PRD handoff packet.
- **PK** `handoff_id` (`ho_` + ULID).
- **Fields** `task_id` text NOT NULL · `from_agent_id` text NOT NULL · `to_agent_id` text NOT NULL · `phase` text NOT NULL default `OFFERED` · `packet` jsonb NOT NULL (`task_context`, `completed_work`, `remaining_work`, `modified_files`, `relevant_decisions`, `known_issues`, `required_resources`, `next_recommended_action`) · `reason` text NULL · `created_at` · `expires_at` (created_at + 60 s) · `responded_at` NULL · `final_packet_hash` text NULL.
- **Indexes** `(workspace_id, task_id, phase)`; unique partial `(workspace_id, task_id)` where `phase = 'OFFERED'`; `(expires_at)`.
- **Invariants** at most one open offer per task; all eight packet parts non-empty before `OFFERED`; `phase` is one-way (`OFFERED`→`ACCEPTED`|`DECLINED`|`EXPIRED`); the task's `assigned_agent` changes in the same transaction as `ACCEPTED`; `final_packet_hash` is set only on `ACCEPTED`.

### 3.14 `decisions`
Append-only, versioned decision registry: alternatives, owner, announcement, approvals, objections, freshness.
- **PK** `(decision_id, version)`; the identity is `decision_id` (`dec_` + ULID).
- **Fields** `version` int NOT NULL · `title` text NOT NULL · `statement` text NOT NULL · `alternatives` jsonb NOT NULL (≥1 `{option_id,description,tradeoffs}`) · `chosen_alternative` text NULL · `decision_owner` text NOT NULL · `announced_to` jsonb NOT NULL default `[]` · `approvals` jsonb NOT NULL default `[]` · `objections` jsonb NOT NULL default `[]` · `status` text NOT NULL default `PROPOSED` · `fresh_until` timestamptz NULL · `stale_after_days` int NULL · `supersedes` text NULL · `superseded_by` text NULL · `task_id` NULL · `project_id` NULL · `created_by` text NOT NULL · `created_at` · `content_hash` text NOT NULL.
- **Indexes** unique `(workspace_id, decision_id, version)`; `(workspace_id, status, fresh_until)`; `(workspace_id, task_id)`; `(workspace_id, supersedes)`.
- **Invariants** rows are append-only — no `UPDATE` of `title`, `statement`, `alternatives`, `approvals`, `objections`; every state change writes a new version; `version` increases by exactly 1; `supersedes` points to an earlier version of the same decision; `superseded_by` is never both null and contradictory; freshness is computed, never stored as a status.

### 3.15 `approvals`
Operator-level approvals; the mesh never inherits authority, so approvals are explicit records.
- **PK** `approval_id` (`apr_` + ULID).
- **Fields** `kind` text NOT NULL (`EXCLUSIVE_LOCK`|`CANCEL`|`DECISION_OVERRIDE`|`TRUST_CHANGE`) · `subject_id` text NOT NULL · `requested_by` text NOT NULL · `granted_by` text NULL · `scope` jsonb NOT NULL · `evidence_hash` text NOT NULL · `status` text NOT NULL default `PENDING` · `issued_at` · `expires_at` · `decided_at` NULL · `note` text NULL.
- **Indexes** `(workspace_id, subject_id, status)`; `(workspace_id, status, expires_at)`.
- **Invariants** only `usb-mesh:operator` may grant; an approval is invalid as soon as its `evidence_hash` no longer matches the subject (fail-closed, same rule as the GUARDIAN evidence gate); `PENDING` approvals expire, they do not auto-grant.

### 3.16 `audit_logs`
SHA-256 hash-chained audit trail (D4, D9).
- **PK** `(workspace_id, seq)`; surfaced id `aud_` + ULID.
- **Fields** `seq` bigint NOT NULL · `actor` text NOT NULL · `action` text NOT NULL · `entity_type` text NOT NULL · `entity_id` text NULL · `before_hash` text NULL · `after_hash` text NULL · `detail` jsonb NOT NULL default `{}` · `prev_hash` text NOT NULL · `hash` text NOT NULL · `created_at`.
- **Indexes** unique `(workspace_id, seq)`; `(workspace_id, entity_type, entity_id)`; `(workspace_id, created_at)`.
- **Invariants** append-only, no update or delete; `prev_hash` links to the previous audit row; verification failure blocks daemon start (fail closed); retention ≥ 1 year.

### 3.17 `capabilities`
Per-adapter capability declarations and their verification evidence (D6).
- **PK** `capability_id` (`cap_` + ULID).
- **Fields** `adapter_id` text NOT NULL · `agent_id` text NULL · `name` text NOT NULL · `status` text NOT NULL (`SUPPORTED`|`DEGRADED`|`UNSUPPORTED`) · `reason` text NULL (required when `DEGRADED`/`UNSUPPORTED`) · `verification_method` text NOT NULL (`RUNTIME_OBSERVED`|`FIXTURE`|`DECLARED`) · `evidence_ref` text NULL · `verified_at` timestamptz NULL · `created_at` · `updated_at`.
- **Indexes** unique `(workspace_id, adapter_id, name)`; `(workspace_id, status)`.
- **Invariants** `SUPPORTED` requires `evidence_ref` and `verified_at`; `DEGRADED` requires `reason`; a claimed capability without evidence is stored as `UNSUPPORTED`, never silently upgraded.

## 4. Cross-cutting rules

- **Timestamps** are UTC RFC 3339 with milliseconds everywhere; no local offsets; the daemon is the authority for `received_at`, `expires_at`, `log_seq`, `scope_seq` and every `*_at` it writes.
- **Soft delete and retention.** `deleted_at` applies to `workspaces`, `projects`, `agents` and `resources`; messages, events, audit rows and decision versions are never hard-deleted except by retention policy. v1 defaults, configurable per workspace: messages 30 days (7 for BROADCAST, task channels task lifetime + 90 days, supervisor channel 180 days), dead letters 7 days, events 90 days after compaction, audit 1 year, decision records forever.
- **Immutable records** `events`, `audit_logs`, `decisions` (all versions), `messages.payload`, `messages.signature`, `adapters.manifest`, `handoffs.packet` after acceptance. **Mutable with a state machine** `agents.presence_state`, `sessions`, `resource_locks.status`, `tasks.status`, `messages.delivery_status`, `resources.last_seen_at`. Everything mutable is transition-checked and audited; nothing is rewritten in place outside its transition.
- **No cross-workspace FK** is declared and none is resolved at query time. A lookup that would cross a boundary returns nothing rather than a fallback row; the daemon rejects it as `not_member`.
- **Mesh storage is additive (D11).** It lives in its own directory and its own namespace (`mesh_*` tables). It never reads, writes, migrates or shares the catalog's `skill_packs`, `skills` or `skill_installations` tables, and removing `@peepsick/usb-mesh` deletes nothing that USB+ needs.

## 5. Critical invariants

| Invariant | Enforcement point | Failure mode |
|---|---|---|
| One `EXCLUSIVE` lock per resource at a time | partial unique index + lock manager in one transaction | second claim gets `CONFLICT`/`conflict` |
| `READ` and `SHARED` coexist; `WRITE` excludes both; `EXCLUSIVE` excludes all | compatibility matrix in the lock manager | claim refused, never partially applied |
| Lease expiry requires a heartbeat | expiry sweep compares `last_heartbeat_at` and caps effective expiry | lease drops, `RESOURCE_RELEASED{EXPIRED}` written |
| Task dependency graph is a DAG | cycle check in the same transaction as the edge insert | insert refused with `conflict`/`detail:"cycle"` |
| Decisions are append-only and versioned | no-update trigger in Postgres; FileStore append-only writer | rewrite attempt rejected and audited |
| Audit chain is append-only | hash link verification on every append and on daemon start | daemon refuses to start on a broken chain |
| Message idempotency key is unique per workspace | unique `(workspace_id, message_id)` | duplicate stored once, second delivery suppressed |
| No cross-workspace reference | `workspace_id` on every row and every index prefix | row invisible; request rejected |
| Trust level gates operations | session check before routing or locking | `unauthorized`/`not_member`, audited |

## 6. FileStore layout (D2)

Default backend: append-only JSONL event log plus periodic snapshot and per-entity index
files, fsync'd on append. No native module, no SQLite, Node 18 compatible, portable, and
replay is a first-class operation.

```
~/.usb-mesh/
  daemon.lock                       # exclusive lock + pid + version (0700 dir, 0600 file)
  <workspace_id>/
    daemon.json                     # discovery: {"pid","port","protocol","started_at","token_hash"}
    store.json                      # {"store_schema_version":1,"workspace_id":...,"created_at":...}
    events.jsonl                    # append-only, one event per line, fsync per append
    events.<seq>.jsonl              # rotated segments kept for the retention window
    deadletters.jsonl               # unacknowledged messages, 7-day retention
    snapshot-<seq>.json             # materialized state at log_seq = <seq>
    indexes/
      agents.json                   # id -> row
      messages.json                 # id -> row summary (payload stays in events/snapshot)
      resources.json
      locks.json
      tasks.json
      decisions.json
      audit.json                    # seq -> {hash, prev_hash}
```

JSONL event record (the only JSON example here):

```json
{"v":1,"seq":4127,"ts":"2026-12-13T01:36:36.123Z","workspace_id":"ws_01JAX3N2C4B5A6Z7Y8X9W0V1T2","type":"message.stored","actor":"usb-mesh:daemon","entity_id":"msg_01JAX3Q8Z0R4T7V9K2M5N6P7Q8","scope":{"channel_id":null,"task_id":"task_01JAX3Q..."},"payload":{"message_type":"TASK_STARTED"},"prev_hash":"sha256:...","hash":"sha256:..."}
```

- **Snapshot and compaction.** The snapshot format is `{"store_schema_version":1,"snapshot_seq":N,"cursor":"v1:N","created_at":"…","entities":{…},"checksum_sha256":"…"}`, written to `snapshot-<seq>.json.tmp`, fsync'd, then atomically renamed; the previous snapshot is kept until the next one verifies. The HTTP `GET /mesh/v1/state` payload is a separate contract (`usb-mesh-state/v1`, see [ui.md](./ui.md)); the file snapshot is never served directly. Compaction runs when `events.jsonl` exceeds 64 MiB or 100 000 events, or on `usb mesh compact`: write the snapshot at the current `log_seq`, verify its checksum, rotate the segment, then prune only events older than the retention window that the snapshot already covers. Audit and decision versions are never pruned by compaction.
- **Cursor semantics** `cursor = base64url("v1:" + log_seq)`, monotonic per workspace, independent of wall-clock time. A cursor pointing past the retained window, or below the oldest segment, is refused with `conflict`; the client must re-snapshot via `GET /mesh/v1/state`.
- **Crash recovery and file locking.** On start: load the newest verified snapshot, replay `events.jsonl` from `snapshot_seq + 1`, verify each hash link, and stop appending at the first invalid or partial trailing line (a torn final append is truncated, not repaired); a hash mismatch in the middle of the log is fatal and the daemon refuses to start with the sequence number. `daemon.lock` is created with `O_EXCL`, contains `{pid, started_at, daemon_version}` and is refreshed every 10 s; a second daemon on the same workspace exits with a clear error; a stale lock (dead pid, mtime older than 30 s) may be reclaimed once, and the reclaim is audited.
- **Permissions** directories `0700`, files `0600` (owner-only). Keys and session tokens are stored as hashes; the private key material never enters `~/.usb-mesh/<workspace>/` — it stays with the adapter/agent. Windows ACLs mirror the same intent (current user only).

## 7. Postgres mapping (future backend, phase 7)

One schema, prefixed tables, keyed by text ids so the same values work in both backends: `mesh_workspaces`, `mesh_agents`, `mesh_adapters`, `mesh_sessions`, `mesh_projects`, `mesh_messages`, `mesh_conversations`, `mesh_events`, `mesh_resources`, `mesh_resource_locks`, `mesh_tasks`, `mesh_task_dependencies`, `mesh_handoffs`, `mesh_decisions`, `mesh_approvals`, `mesh_audit_logs`, `mesh_capabilities`.

- Key types: `text` for all ids (no sequences, no UUID translation), `bigint` for `log_seq`/`scope_seq`/`seq`, `timestamptz` for time, `jsonb` for payloads and arrays, `text` + `CHECK` for enums.
- Indexes mirror §3, plus `(workspace_id, log_seq)` on `mesh_events` and a BRIN index on `created_at` for retention sweeps.
- **RLS and workspace scoping.** Every table is `ENABLE ROW LEVEL SECURITY` with `USING (workspace_id = current_setting('usbmesh.workspace_id'))`; the runtime sets the setting per transaction and table grants are limited to the mesh role, never the catalog role. Cross-workspace FKs are omitted deliberately; composite FKs include `workspace_id` where a relationship is required.
- **The runtime never assumes Postgres is present.** `MeshStore` is the only interface the runtime sees; `FileStore` is selected by default and `PostgresStore` is opt-in, and no startup path, CLI command or UI route may require a database connection to function locally. D11 again: `mesh_*` tables live in the mesh schema and never touch the catalog tables; the catalog's Drizzle schema is unchanged by this design.

## 8. Migrations

- Every store carries `store_schema_version` (integer, starts at 1) in `store.json` and in the snapshot header. Migrations are forward-only, numbered (`0001-init`, `0002-…`), applied by the daemon before it accepts connections; a downgrade is refused, never attempted.
- Each migration must keep the event log replayable: new fields are additive and nullable, event `v` is bumped only when the event shape changes, and the reader must accept all older `v` values it has ever written.
- A failed migration leaves the store untouched (write to a temp copy, verify, atomically switch) and the daemon reports the failing step. Store schema version and protocol version are independent: a protocol change does not imply a store migration, and vice versa.

## 9. Capacity and retention assumptions (v1)

Design target: **20 local agents, 100 messages/s sustained per workspace**, 1 daemon per
workspace, one workspace per machine in v1. With an 8 KiB payload ceiling the worst case is
~800 KiB/s of append traffic; the realistic case (200–400 byte messages) is ~40 KiB/s.

- **Retention** is the capacity lever: 100 msg/s for 30 days is ~259 M rows, which is why the default message retention is 30 days with per-scope overrides and why compaction is mandatory, not optional.
- What must be **measured**, not assumed, before phase 1 is declared done: append + fsync p50/p95/p99 latency; snapshot write and rename time at 10⁵ and 10⁶ events; peak RSS of the dedupe index at 24 h × 100 msg/s; replay throughput (events/s) and `GET /state` size at 20 agents; SSE fan-out with 20 subscribers; lock-sweep cost with 10⁴ leases; daemon start time after a clean shutdown and after a torn append. If append p95 exceeds ~10 ms or compaction pauses the daemon for more than ~200 ms, the phase gate fails and the design is revisited (larger segments, incremental snapshot) rather than quietly relaxing the guarantee.

## 10. Phase 3 implementation notes (additive)

Phase 3 adds four projections to `MeshState`/`snapshotEntities`. They are derived from the
append-only event log exactly like every other entity, so restart replay reconstructs them.

### 10.1 `workspaces` (agent workspace registry)

| Field | Type | Notes |
|---|---|---|
| `agent_id` | text PK | the session agent id |
| `path` | text | `~/.usb-mesh/<ws>/agents/<agent-dir>/` (0700) |
| `shared_path` | text | `~/.usb-mesh/<ws>/shared/` (0700, one per workspace) |
| `created_at` | timestamptz | daemon clock |

Event `workspace.registered` is appended once per agent, on registration. The agent id keeps
its `usb-mesh:` wire form in the log and index; the directory name replaces `:` with `_`
because Windows file names cannot contain a colon. This is presentation only — the stored id
and every FK use the wire form.

### 10.2 `resources`

`resource_id` is the canonical `"<kind>:<value>"` form (protocol.md §14.1), not a `res_` ULID:
the canonical key is the coordination key, and a second id would allow the same physical
resource to be registered twice. Fields: `resource_type`, `locator`, `canonical_key`,
`registered_by`, `task_id`, `metadata`, `created_at`, `last_seen_at`, `deleted_at`. Event
`resource.registered` is written on the first request that names an unknown resource. The
unique `(workspace_id, resource_type, canonical_key)` index of §3.9 becomes "one registry row
per canonical id" in the FileStore.

### 10.3 `locks` (resource leases)

Adds the fencing field and the millisecond lease duration to §3.10:

| Field | Type | Notes |
|---|---|---|
| `lock_id` | `lck_` + ULID PK | one row per grant |
| `resource_id`, `resource_type` | text | canonical id + wire type |
| `owner_agent_id` | text | holder |
| `lock_mode` | text | `SHARED`/`EXCLUSIVE`/`READ`/`WRITE` |
| `fence` | bigint | **increases per grant per resource**, never reused |
| `acquired_at`, `expires_at`, `renewed_at`, `released_at` | timestamptz | daemon clock |
| `lease_duration_ms` | int | 50 ms – 3 600 000 ms (default 120 000) |
| `lock_reason` | text | ≤ 200 chars |
| `status` | text | `GRANTED`→`RENEWED`→`RELEASED`/`EXPIRED`/`REVOKED` |
| `release_reason` | text | `RELEASED`/`EXPIRED`/`REVOKED` |

Events: `lock.granted`, `lock.renewed`, `lock.released`, `lock.expired`, `lock.revoked`. A
renewal keeps `fence`; a re-grant after expiry takes `max(fence)+1`. Expiry is **lazy**:
there is no reaper; every lock operation and resource read appends `lock.expired` for leases
whose `expires_at <= now`, and the reducer ignores a second transition. Locks are runtime
state, not persisted obligations (plan phase-3 rollback), so a restart may lazily expire them
instead of resurrecting ownership.

### 10.4 `conflicts`

| Field | Type | Notes |
|---|---|---|
| `conflict_id` | `cf_` + ULID PK | |
| `resource_id`, `resource_type` | text | |
| `requester_agent_id` | text | the refused agent |
| `requested_mode` | text | |
| `holders` | jsonb | `[{agent_id, lock_id, lock_mode, expires_at}]` |
| `conflict_kind` | text | `LOCK` (phase 3) |
| `status` | text | `OPEN`/`QUEUED`/`RESOLVED`/`DENIED` |
| `resolution` | text/null | `DENY`/`REVOKE_HOLDER`/`QUEUE` |
| `created_at`, `resolved_at`, `resolved_by` | timestamptz/text | |

Events: `conflict.opened`, `conflict.resolved`. A refusal also stores a protocol `CONFLICT`
message addressed to each holder, so the holder sees the ownership claim without polling the
operator surface.

### 10.5 `transfers`

One row per recipient copy, keyed by `transfer_id` (= the manifest's `message_id`):

`transfer_id`, `manifest_id`, `message_id`, `schema` (`usb-mesh-transfer/v1`),
`workspace_id`, `sender_agent_id`, `recipient_agent_ids[]`, `recipient_agent_id`,
`original_name`, `size`, `sha256`, `created_at`, `status` (`CREATED`/`ACCEPTED`),
`relative_path`, `manifest_relative_path`, `accepted_at`, `accepted_by`.

Events: `transfer.created`, `transfer.accepted`. The file and its manifest are written to the
recipient's `incoming/<transfer_id>/` with temp-file + fsync + rename; a torn tail cannot leave
a half-written file at the final path. Maximum size 25 MB; larger input is refused
(`payload_too_large`/`transfer_too_large`), never truncated. Cross-workspace recipients are
refused before the copy starts.

### 10.6 `agent.trust_changed`

Operator-only event (`actor` = `usb-mesh:operator`) with `agent_id`, `trust_level`,
`previous_trust_level`. It updates `agents.trust_level`; EXCLUSIVE locks read the current value
on every request, so a downgrade takes effect on the next attempt. The operator token is
required and the change is audited.

### 10.7 Retention/removal

Workspaces, resources, locks, conflicts and transfers live under their own names and are
removed with the mesh package; USB+ catalog tables, the plugin contract and the AEL baseline
are untouched (D11). A workspace's `shared/` directory is per mesh workspace, not global.

## 11. Phase 4 implementation notes (additive)

Phase 4 adds four projections to `MeshState`/`snapshotEntities`. They are derived from the
append-only event log exactly like every other entity, so a restart replay reconstructs them.

### 11.1 `tasks`

The §3.11 fields plus the phase-4 bookkeeping:

| Field | Type | Notes |
|---|---|---|
| `task_id` | `task_`+ULID PK | |
| `project_id` | text | default reserved `prj_000…0`; no projects surface in v1 |
| `workspace_id` | text | equals the session workspace; never cross-workspace |
| `title`, `description` | text | title ≤ 200, description ≤ 2000 |
| `assigned_agent` | text/null | the single owner |
| `priority` | text | `LOW`/`NORMAL`/`HIGH`/`CRITICAL` |
| `status` | text | the nine frozen states; terminal is immutable |
| `dependencies` | jsonb array | dependency edges, in `tasks` (not a separate index) |
| `required_capabilities`, `resources` | jsonb arrays | declarations only; grants nothing |
| `created_by`, `created_at`, `started_at`, `completed_at` | text | daemon clock for `*_at` |
| `result` | jsonb/null | `{summary, detail?}`; required for `COMPLETED` |
| `artifacts` | jsonb array | `[{kind,locator,sha256?}]`, locators never bodies |
| `blocking_reason` | text/null | `dependencies_unmet`, `agent_lost`, `blocked_by_assignee` |
| `on_agent_lost` | text | recorded policy, always `BLOCKED` |
| `agent_lost` | boolean | true once the policy fired |
| `version` | int | increments on assignment, transition and dependency insert |

Events: `task.created`, `task.assigned`, `task.transitioned`, `task.dependency_added`,
`task.handoff_offered`, `task.handoff_responded`. The reducer applies them idempotently
(a repeated handoff response on an already-answered offer is ignored), so replay cannot
resurrect an earlier owner. Dependency edges live in the task's `dependencies` array rather
than a separate `task_dependencies` index file: the array *is* the edge list, the cycle check
walks it, and a second copy could disagree with the log. Adding edges through
`task.dependency_added` is operator-only.

### 11.2 `handoffs`

`handoff_id` (`ho_`+ULID), `task_id`, `from_agent_id`, `to_agent_id`, `phase`
(`OFFERED`/`ACCEPTED`/`DECLINED`/`EXPIRED`), `packet` (the eight PRD parts),
`reason`, `created_at`, `expires_at` (default `created_at + 60 s`), `responded_at`,
`final_packet_hash` (accepted offers only). At most one `OFFERED` record per task. `phase`
is one-way. Acceptance changes `tasks.assigned_agent` in the same reducer step that writes
the response; the task's status is preserved (a task in progress stays in progress).

### 11.3 `decisions`

Keyed `decision_id` → ascending array of versions. A version is the §3.14 record plus:

| Field | Type | Notes |
|---|---|---|
| `council_id` | text/null | the Council that deliberates, when any |
| `proposal`, `statement` | text | the frozen proposal text |
| `votes` | jsonb array | `[{agent_id,vote,statement,voted_at,version}]`, one per member |
| `acks`, `objections`, `minority_opinions` | jsonb arrays | derived from `votes` plus inherited opinions |
| `passed` | boolean | derived: quorum met and threshold reached |
| `quorum`, `threshold`, `member_count` | int/text | membership snapshot taken at proposal time |
| `supersedes`, `superseded_by` | text/null | `<decision_id>@v<N>` links |
| `authority` | jsonb | `{record_only:true, grants_trust:false, grants_resources:false, overrides_operator:false, executes_action:false}` |
| `content_hash` | text | `sha256:` over the canonical frozen fields |

Events: `decision.proposed`, `decision.voted`, `decision.superseded`. A vote appends a
`decision.voted` event and the projection recomputes `acks`/`objections`/`passed`/`status`;
the frozen parts of the version are never rewritten, and a supersede *adds* a version instead
of editing one. Compaction must never prune decision events (see §4 retention: decision
records forever).

### 11.4 `councils`

`council_id` (`council_`+ULID, additive to §2), `name`, `members` (sorted registered agent
ids), `threshold` (`MAJORITY`/`UNANIMOUS`), `quorum` (1..`members.length`, default
`members.length`), `created_by`, `created_at`, `updated_at`. Events: `council.created`,
`council.membership_changed`. Membership and threshold changes have no agent-facing route;
they are operator actions and are audited (`council.member_added`, `council.member_removed`).

### 11.5 Retention/removal

Tasks, handoffs, decisions and Councils live under their own names and disappear with the
mesh package. Tasks and handoffs are runtime coordination state (readable, not an obligation);
decision records are append-only and never pruned. The `usb_*` catalog, the plugin contract
and the AEL baseline are untouched (D11).


