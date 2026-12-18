# Phase 7.3 — distributed locks and tasks: authority model

Status: **implemented; Phase 7.4 and the C qualification are complete; Phase 7 is closed.**

This document records the authority model and the safety argument for
`usb-mesh-federation/v1` phase 7.3. It is additive to the 7.0 specification and
to the 7.1/7.2 implementation notes.

## 1. Why the event stream is not the lock authority

Replicated events are an at-least-once, per-origin stream. They have no global
order and no compare-and-swap primitive. Two nodes can both observe "FREE" and
append different acquire events; the receiver can order them per origin but
cannot decide which one was first without a single decider. Using the stream
as mutual exclusion would therefore either be advisory in disguise or require
a consensus/quorum protocol that is explicitly out of scope.

Phase 7.3 therefore introduces an explicit **coordination authority**:

- There is exactly one authority node per workspace, named by an operator-signed
  designation (and one designation is installed on every node).
- The relay is **transport only**. It routes signed `coordination.request` /
  `coordination.response` frames; it cannot mint a grant, fence, lease, task
  transition or receipt. The relay never signs coordination statements.
- No automatic failover, leader election, quorum or last-writer-wins fallback
  exists. If the authority is unreachable, new cross-node WRITE/EXCLUSIVE
  grants and task mutations fail closed (`federation_authority_unavailable` or
  the relay's `relay.peer_unavailable` mapped to a federation error). A later
  operator action may re-designate an authority; that is not automatic.
- Each grant and task mutation is signed by the authority node. Requests are
  signed by the requesting node. A malicious relay can delay, drop, duplicate or
  reorder frames; it cannot make a forged response verify or make the authority
  accept a request from a non-member.

This is deliberately not a distributed consensus protocol. It is a single
authority with durable state, signed requests/responses and fail-closed
availability. That trade-off is visible in the failure modes and residual risks.

## 2. Authority identity and operator designation

The designation is a signed record (`usb-mesh-coordination-authority/v1`):

```json
{
  "schema": "usb-mesh-coordination-authority/v1",
  "workspace_id": "ws_...",
  "authority_node_id": "usb-mesh-node:...",
  "authority_public_key": "...",
  "epoch": 1,
  "generation": 1,
  "issued_at": "...",
  "expires_at": "...",
  "nonce": "...",
  "operator_id": "usb-mesh-operator:...",
  "operator_public_key": "...",
  "signature": "..."
}
```

Rules:

- The operator key is **distinct from the node key**; a node key cannot sign a
  designation or a destructive coordination action.
- The designated authority public key must derive to `authority_node_id`, and
  that node must be this node or a currently paired peer in the workspace.
- Every node verifies the designation against its own operator key or an
  operator key pinned for the workspace by pairing. A designation with an
  invalid signature, wrong workspace, expired scope, unknown node or unpinned
  operator is refused; coordination stays off.
- The epoch is durable. A node pins the highest authority epoch it has seen;
  a response carrying a lower epoch is refused (`federation_authority_rollback`).
- The designation file is operator-controlled local state. The relay never
  distributes or selects it. Operators copy the signed designation to each node
  (or sign the same designation on each node with a pinned operator key).

### 2.1 Per-resource binding

The authority ledger is keyed by `(workspace_id, canonical_resource_id)`. Each
grant carries:

- `authority_node_id` and `authority_epoch`,
- `workspace_id`,
- `canonical_resource_id`,
- `fence` (monotonic per resource),
- `lease_generation` (monotonic per resource),
- holder node/agent, mode, task id, expiry and status.

`canonical_resource_id` comes from the phase-3 parser. `./`, duplicate
separators and other *lexical* relative aliases normalize to the same id;
absolute paths, traversal and node-prefixed namespaces are refused. The lock
namespace therefore cannot be doubled by addressing the same resource through
a lexical alias or a node prefix. A different workspace has its own authority
ledger and fence space. The parser does **not** resolve symlinks, hardlinks,
case-insensitive filesystem aliases, Windows 8.3 names or mount aliases; those
physical aliases need a resource adapter / workspace identity registry, and are
not claimed here (residual risk 10).

### 2.2 Authority state

`<state>/federation/coordination/authority-ledger.json` (0600, atomic) holds:

- `authority_epoch`, monotonic `fence_high_water` and
  `lease_generation_high_water` per resource;
- all lock records (including released/expired/revoked history needed for stale
  holder refusal);
- task records with assignment, attempt identity, claim fence, leases and
  reconciliation state;
- per-requester request high-water and a bounded cache of exact signed
  responses (for lost-acknowledgement retries);
- operator nonce replay cache and a bounded audit event list;
- the monotonic authority clock (`last_observed_at_ms`).

A restart reloads the ledger, so fences and leases are not reset. The authority
does not use a requester's clock for a lease decision. `effectiveNow()` is
`max(wallClock, lastObserved)` and the last observed value is persisted; a wall
clock rollback is detected and recorded, and cannot make an expired lease live
again. A forward clock jump (suspend/resume) expires leases conservatively.

A full restore of an older authority snapshot is not detectable by a brand-new
node that has never observed a higher value. Nodes that have observed a higher
epoch/fence pin it in their own durable client state and refuse a regressed
response. This is the same "high-water" reasoning as revocation freshness; see
residual risk 6.

## 3. Lock state machine

States: `GRANTED`, `RELEASED`, `EXPIRED`, `REVOKED`. There is no "FREE" record:
absence of an active grant means free.

| Operation | Guard | Result |
|---|---|---|
| `lock.acquire` | mode conflict check against active grants; requester authorized; optional task exists | new `GRANTED`, fence/lease generation +1 |
| `lock.renew` | holder node+agent, lock id, current fence, lease still active | same fence, new expiry |
| `lock.release` | holder node+agent, active grant | `RELEASED` |
| lease expiry | authority clock passes `expires_at` | `EXPIRED`; holder cannot renew/release |
| operator `lock.revoke` | pinned operator scope bound to request/action/resource | active grants `REVOKED` |
| node revocation | authority learns signed revocation | all node's active grants `REVOKED` |

`READ`/`SHARED` may coexist; `WRITE`/`EXCLUSIVE` conflicts with any active grant.
The authority serializes acquisition, so two concurrent cross-node WRITE
requests produce one winner and one `federation_lock_conflict`; the loser is
not queued and no local fallback grant is created.

### 3.1 Fencing is advisory unless a real resource enforces it

At 7.3 time every grant was explicitly:

```json
{ "enforcement": "advisory",
  "fencing_note": "mesh control-plane fencing; real resource adapters must enforce the fence" }
```

Phase 7.4.2 adds an operator-signed enforcement registry and a reference fenced
KV adapter; a grant can now be `enforcement: "enforced"` only for a resource
registered with a matching adapter/contract/identity, and the adapter verifies a
signed fence token at the real mutation. The default remains advisory, and all
filesystem/process resources remain advisory. See
[phase-7.4-resource-enforcement.md](phase-7.4-resource-enforcement.md).

The mesh does not intercept writes to arbitrary files, ports, processes or
databases. A mesh client that follows the protocol cannot renew/acquire/claim
with a stale token, and the local mesh daemon prevents a local WRITE lock from
bypassing the federated namespace when a designation exists. But an external
writer that ignores the fence can still write the real resource. A lock is
therefore advisory unless a concrete resource adapter checks the fencing token
at the actual mutation point.

### 3.2 Local vs federated namespace

If a valid coordination designation exists for a workspace, the local mesh
daemon refuses new local `WRITE`/`EXCLUSIVE` locks in that workspace
(`federation_lock_authority_required`, audited). Local `READ`/`SHARED` locks
still work; local-only operation without a designation is unchanged. This closes
the obvious bypass where one node holds a local file lock while a peer holds a
federated grant for the same canonical id. The mesh still cannot stop an agent
from writing a file without acquiring any lock; that is the same advisory
limitation as above.

### 3.3 Partition semantics

- The authority itself, if reachable, continues to expire leases on its clock.
- A holder that cannot reach the authority cannot renew and cannot acquire new
  grants. Its existing lease remains valid only until the authority-clock expiry
  (`renew` after expiry is `federation_lock_expired`; a new holder gets
  `fence+1`).
- Cross-node WRITE requests during an authority/relay partition fail closed
  (`federation_authority_unavailable`). A request is never queued by the relay
  for later execution, and the coordinator never retries it automatically.
- On reconnect, `coordination.sync` returns the authority's active holdings for
  the node; the node's stale local view is discarded and no lock is assumed from
  local memory. A stale holder's completion/renew is refused.
- There is no global ordering or "exactly once" claim; partition behavior is
  fail-closed for coordination, not an availability guarantee.

## 4. Task state machine

States: `CREATED`, `QUEUED`, `ASSIGNED`, `CLAIMED`, `ACKNOWLEDGED`,
`IN_PROGRESS`, `COMPLETED`, `FAILED`, `CANCELLED`, `UNKNOWN`,
`RECONCILIATION_REQUIRED`.

| Operation | Guard | Result |
|---|---|---|
| `task.create` | authenticated member, bounded title/description | `CREATED`, task id |
| `task.assign` | expected version; not already assigned; target authorized | `ASSIGNED`; **not** execution permission |
| `task.claim` | current assigned node+agent; no active attempt | new `attempt_id`, attempt sequence, claim fence, lease; `CLAIMED` |
| `task.acknowledge` | current attempt, claim fence, active lease | `ACKNOWLEDGED` |
| `task.progress` | current attempt, active lease; may mark irreversible start | `IN_PROGRESS`, lease renewed |
| `task.renew` | current attempt, active lease | same attempt/claim fence, new expiry |
| `task.complete` | current attempt, active lease, expected version | `COMPLETED`; task-scoped locks revoked |
| `task.fail` | current attempt; ambiguous/irreversible outcome | `FAILED` or `UNKNOWN` (reconciliation required) |
| `task.handoff` | current assigned node; expected version | new assignment; old attempt invalidated; task locks revoked |
| operator `task.cancel` | pinned operator scope; not terminal/ambiguous | `CANCELLED`; active attempt invalidated; task locks revoked |
| operator `task.reconcile` | pinned operator scope; state UNKNOWN/RECONCILIATION_REQUIRED | `COMPLETED`, `FAILED` or `REQUEUE` (explicit operator decision) |

Key invariants:

- **One task transition authority.** The authority is the only writer of task
  state; no node applies a task transition from the replicated event stream.
- **Attempt identity.** Every mutation after claim names `attempt_id` plus the
  claim fence. A superseded, expired or revoked attempt is refused even if the
  request version is otherwise current.
- **Duplicate/stale protection.** The authority caches the exact signed response
  by `request_id`; an exact retry returns the same response and does not apply
  twice. A different request at an old `request_seq` is `federation_replay`; a
  different completion after a terminal state is refused. Assignment while
  already assigned is `federation_task_already_assigned`; a version mismatch is
  `federation_task_version_conflict`.
- **Assignment is not permission.** Assignment/claim is a coordination right.
  Before any local claim/ack/progress/complete/fail, the node calls its local
  `authorizeLocalAgent` policy using the task's required capability. The default
  is deny. The authority never grants filesystem, network, execution, GUARDian
  approval or Council authority; those remain local operator decisions.
- **Irreversible actions are never auto-retried.** If an irreversible task's
  attempt lease expires after the agent recorded irreversible work, or the node
  fails with an ambiguous outcome, the task becomes `UNKNOWN` with
  `reconciliation_required: true`. Its locks are retained (the result may still
  be active) and no automatic re-claim/handoff/cancel is allowed. Only an
  operator-scoped `task.reconcile` can resolve it. Requeue is an explicit
  operator decision, not a retry heuristic.
- **Cancellation/handoff coordination.** `task.cancel`, `task.handoff` and
  terminal completion revoke locks associated with that task; the authority
  returns the revoked lock ids. Reassigning the task requires a new lock
  acquisition with a new fence.

Task claim leases are distinct from lock leases. A claim expiry:
- before irreversible work starts -> invalidates the attempt and returns the
  task to `ASSIGNED`;
- after irreversible work starts -> `UNKNOWN` (reconciliation required);
- after node revocation -> `QUEUED` unless irreversible work started, in which
  case `UNKNOWN`.

## 5. Requests, replay and operator actions

Every request is Ed25519-signed by the requester over all fields except the
signature: schema, request id, durable per-requester sequence, workspace,
authority id, requester id, action, payload, issued/expires timestamps and
protocol version. The authority verifies:

1. shape and workspace/authority binding;
2. requester is a paired, non-revoked workspace member with a pinned key;
3. signature and key-id derivation;
4. exact request-id retry (returns the cached signed response, including cached
   errors), otherwise sequence `> high-water` and within the lag bound;
5. fresh timestamps in a bounded window (clock skew cannot make a stale request
   look new; lease decisions still use only the authority clock);
6. for destructive actions, an operator scope bound to
   `(workspace, authority, action, target, request_id)` signed by a pinned
   operator key; nonce reuse is refused.

`lock.revoke`, `task.cancel` and `task.reconcile` require the operator scope.
Normal acquire/renew/release/claim/progress/complete use the node key plus the
node's local permission policy. A node key can never forge an operator scope:
the two keys are distinct, and the operator public key must be pinned for the
workspace.

The relay routes frames only between pairs it has recorded from completed
pairing; it refuses self-addressed frames, wrong-workspace frames, revoked
participants and unpaired pairs. Coordination requests/responses are never
queued; if the authority or requester is offline the relay returns/drops rather
than delivering a delayed grant later.

## 6. Limits

- Locks: at most 4096 records; old finished records pruned; one active ledger
  file bounded by accepted API use.
- Tasks: at most 4096 tasks.
- Requests: bounded response cache (512), bounded sequence lag (10000),
  bounded operator nonce list, bounded audit events (2048).
- Resource/identifiers: phase-3 canonical parser bounds (length, charset,
  traversal refusal); request payloads are validated field by field.
- Relay frame limits (2 MiB default) and per-origin message rate limit apply.

## 7. Tests and evidence

- `scripts/check-federation-7.3.mjs` — at 7.3 time 61 runtime/protocol checks
  (now 76 with 7.4.1/7.4.2 additions): designation verification, canonical
  aliases, signed frames, lease/fence/clock/rollback, task lifecycle, revocation,
  real relay + authority daemon + two node clients, asymmetric partition, relay
  outage, authority restart, local WRITE bypass refusal, live revocation.
- `packages/mesh/tests/adversarial/federation-coordination.test.ts` — 13
  adversarial cases at 7.3 time; the full runner now requires 19 suites
  (0 skips required).
- Same-host loopback only: this is **not** physical multi-machine validation.
  Two-host operation remains a separate release exercise.

## 8. Residual risks and honest limitations

1. **Advisory fencing.** Real files/ports/processes are not intercepted by the
   mesh. A non-cooperating writer can bypass a lock. Only a resource adapter
   that atomically checks the fence at the mutation point makes it a safety
   boundary; none is claimed here.
2. **Authority availability.** There is no automatic failover/quorum. If the
   designated authority is down, cross-node coordination fails closed. Local
   work without a federated authority designation continues; local WRITE locks
   in a designated workspace are intentionally refused.
3. **Authority clock.** Lease expiry trusts the authority host's clock (with a
   persisted monotonic floor). A compromised authority host can lie about time
   or sign any grant; this is a trust anchor, not a Byzantine-fault-tolerant
   system.
4. **Full snapshot rollback.** Clients that observed a higher epoch/fence reject
   the rolled-back response. Phase 7.4.1 adds operator-signed checkpoints and
   requires a fresh client to bootstrap from one before coordination is allowed;
   see [phase-7.4-authority-recovery.md](phase-7.4-authority-recovery.md). A
   rollback cannot be detected without an external trusted state: if the
   operator supplies an old but valid checkpoint (or an attacker can replace
   both the checkpoint and the client's local state), a new client can still be
   bootstrapped to the older state. Safety therefore relies on the signed
   high-water chain, checkpoint chain continuity and operator discipline; it is
   not an external monotonic witness.
5. **Single authority by design.** A compromised authority can issue valid
   grants/tasks for its workspace. Operator keys are the root of designation;
   their compromise is outside this protocol.
6. **Metadata.** The relay and peers see workspace/node/action/resource metadata
   for coordination frames; DIRECT message plaintext remains E2E-only as in
   7.2. Coordination frames are not E2E-encrypted; they contain no message
   payload.
7. **Local control only.** The mesh coordinates; it never executes repository
   code, grants GUARDian approval, or extends USB+ trust. Assignment of a task
   or a lock does not override local agent capability/trust policy.
8. **No global order/exactly-once.** Requests have per-requester sequence and
   idempotent response caching; that is not a global total order and not an
   exactly-once guarantee for arbitrary side effects.
9. **Loopback evidence.** The evidence bundle is same-host loopback with a
   test-only self-signed TLS cert. It is not physical multi-machine evidence.
10. **Lexical resource identity.** Aliases are normalized lexically (`./`,
   duplicate separators, case-preserved paths). Symlinks, hardlinks, physical
   case-insensitive aliases, Windows 8.3 names and mount aliases are not resolved
   by the authority; they require a resource adapter or physical-identity
   registry. The alias-collision tests cover the canonical parser, not physical
   filesystem identity.

## 9. API and operational surface

- Library: `CoordinationAuthority`, `FederationCoordinator`,
  `FederationCoordinationRuntime`, `createCoordinationAuthorityDesignation`,
  `verifyCoordinationAuthorityDesignation`, `signCoordinationRequest`,
  `verifyCoordinationResponse`, `canonicalCoordinationResource`.
- CLI: `usb mesh federation authority set --node <node> [--epoch N]` and
  `usb mesh federation authority status`. Copy the signed `authority.json` to
  every node; each verifies it against pinned operator keys. `federation up`
  automatically attaches the authority (on the designated node) and the
  coordinator (on every configured node).
- Relay: `coordination.request` / `coordination.response` are routed between
  paired nodes only; the relay logs metadata, never payloads or keys.
