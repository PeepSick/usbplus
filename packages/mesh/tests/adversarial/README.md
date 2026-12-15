# USB+ Agent Mesh — adversarial suites (PR B)

These are **USB+ mesh suites**, not the AEL baseline.

The frozen AEL adversarial baseline lives in the separate AEL repository
(`tests/adversarial.test.ts` and `tests/adversarial.vitest.ts`) and is recorded by
SHA-256 in [`docs/agent-mesh/baseline-freeze.md`](../../../../docs/agent-mesh/baseline-freeze.md).
Nothing here imports, copies, replaces, cross-reports or modifies it. The two
suites are never combined into one result.

## What these suites exercise

Every suite drives the **real** runtime:

- the real local daemon started in-process with `startDaemon`, bound to
  `127.0.0.1` on an ephemeral port;
- the real `FileStore` (append-only JSONL event log, snapshot, torn-tail
  recovery), the real SHA-256 audit chain and the real session manager;
- real loopback HTTP and WebSocket traffic, real Ed25519 registration and
  envelope signatures;
- the real `packages/mesh/bin/mesh-mcp.mjs` stdio MCP server spawned as a child
  process (through the same `runMeshMcpServer` export the shipped
  `usb-mesh.mjs mcp` entrypoint uses).

Each suite runs in a sandboxed temporary `HOME`/`USB_MESH_HOME` and makes no
network connection beyond loopback. No vendor model is called.

**Simulated clients are labelled simulated.** The WebSocket/HTTP peers are test
transport clients, not Claude Code, Codex or any other vendor agent. Passing these
suites is not a claim of vendor agent support, adapter compatibility or a
model-behaviour guarantee.

## Suites

| File | Attacks |
|---|---|
| `identity.test.ts` | forged registration proof, tampered message signature, distinct keys/agent ids, duplicate registration without privilege, cross-workspace session/envelope |
| `authorization.test.ts` | operator token separation, foreign ACK, sender/session mismatch, unknown recipient, foreign heartbeat agent, WS upgrade without a session / foreign workspace |
| `audit-integrity.test.ts` | modified audit record, deleted audit line, operator-token leakage into audit/event/discovery files, clean-chain baseline |
| `event-replay.test.ts` | ordered cursor replay, `message_id` idempotency, tampered envelope never stored, per-scope ordering instead of global |
| `recovery.test.ts` | restart to an identical snapshot/state, real SIGKILL + restart with exactly-once handler effect after resend, torn tail truncation |
| `mcp-tools.test.ts` | exactly twenty-three `mesh_*` tools (no `usb_*` tool, no phase-5 tool), operator-authority tools fail closed without delegated authority, fail-closed without a live daemon, no operator/session token in tool output |
| `resource-locks.test.ts` | two writers on one file (holder named in the refusal), SHARED/READ coexistence, trust-gated EXCLUSIVE and self-service refusal, lazy lease expiry, stale renew + fencing, simultaneous requests (exactly one winner), conflict record/`CONFLICT` message/operator resolutions, operator-only force-unlock, ten resource kinds, traversal/absolute/symlink refusal, WS lock/renew/unlock frames |
| `workspace-isolation.test.ts` | per-agent workspace registration, traversal/absolute/NUL/cross-agent scope refusal, symlink escape refusal for read and write, transfer manifest SHA-256/size and atomic copy, recipient accept events, cross-workspace and out-of-workspace source refusal, 25 MB limit |
| `task-execution.test.ts` | dependency DAG (cycle and self-edge refused, event-driven unblock), one assignee (duplicate claim/assignment refused), owner-only status moves and operator-only routes, false completion (state and result), the eight-part handoff packet, wrong-receiver acceptance, expired offer, previous-owner loss of authority, no privilege transfer, `on_agent_lost: BLOCKED` with no silent reassignment, restart-to-identical projection |
| `council.test.ts` | operator-managed membership (agent join/leave refused), non-member propose/vote refused, one vote per member per version and duplicate/replay refused, session-only identity (body `agent_id` ignored), MAJORITY/UNANIMOUS/quorum math, minority opinions retained, append-only supersede with history, record-only authority flags, authority-request payloads refused, no trust/resource change, no operator-denial override, no execution |
| `federation-batch.test.ts` | signed batch tamper/replay/chain/gap/limits, durable cursor crash recovery, relay-vs-destination receipts |
| `federation-e2e.test.ts` | DIRECT E2E confidentiality, wrong recipient/key, tampered ciphertext, nonce reuse, key substitution, multi-recipient wrap, key rotation/retention |
| `federation-coordination.test.ts` | single lock/task authority, concurrent WRITE, lease/fence expiry, authority clock/rollback, task attempts, irreversible UNKNOWN, revocation, duplicate/stale transitions, partition fail-closed |
| `federation-checkpoint.test.ts` | fresh-client bootstrap refusal, operator-signed checkpoint seeding, tamper/wrong-binding refusal, checkpoint-chain rollback/fork, designation epoch rollback, authority-change re-bootstrap |
| `federation-enforcement.test.ts` | advisory-vs-enforced grant, operator enforcement registry, signed fence token, reference fenced KV adapter stale-token rejection, concurrent mutation serialization/TOCTOU, busy-lock fail-closed, filesystem alias assessment |
| `federation-state-integrity.test.ts` | corrupt authority ledger/client state/checkpoint, replication origin/outbound reset, E2E trust/nonce reset — all fail closed; missing state still initializes |
| `federation-qualification.test.ts` | multi-machine qualification evidence rules: loopback/container/fixture/secret/incomplete/host/OS/scenario rejection; only complete independent-host fixture in test mode passes |
| `federation-durability.test.ts` | ENOSPC and torn-temp write injection for authority ledger and replication cursor: no false grant, no false ACK, durable state intact and retry recovery |
| `federation-rotation.test.ts` | stable-node-id dual-signed operator-authorized rotation, v2 key files, relay high-water/`key.rotate`, rotated pairing, chain-aware batch/receipt/coordination/revocation, E2E, rotate-node CLI, authority epoch rotation/fence preservation; grace/rollback/fork rejection |

## Run

```bash
npm run test:mesh:adversarial
# equivalent to:
node scripts/run-mesh-adversarial.mjs
```

The runner builds `packages/mesh`, runs Vitest with
`vitest.mesh.config.ts`, writes
`artifacts/security/vitest-raw.json`, and transforms it into
`artifacts/security/agent-mesh-adversarial-report.json`.

Verdict rules: `FAIL` if any test fails or any critical failure is recorded;
`INCOMPLETE` if results are missing, any of the nineteen suites is missing/empty, or
any test is skipped; `PASS` only when failed = 0, skipped = 0, there are no
critical failures and all nineteen suites are present. Anything other than `PASS`
exits non-zero and blocks merge. `INCOMPLETE` is never reported as `PASS`.
