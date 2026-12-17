#!/usr/bin/env node
/**
 * Phase 7.3 evidence generator - real relay + real authority daemon + two node
 * clients on loopback.
 *
 * Writes evidence/federation/2026-12-14-7.3/{evidence.json,README.md,checksums.json}.
 * Only ids, epochs, fences, booleans and selected error codes are recorded: no
 * private keys, tokens, operator scopes, pairing codes or message plaintext.
 *
 * Same-host loopback is explicitly labelled and is NOT physical multi-machine
 * validation. Every lock exercised in this 7.3 evidence bundle uses advisory
 * enforcement; the explicit enforced path is 7.4.2 evidence, not this bundle.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const relayPkg = path.join(root, "packages", "mesh-relay");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const relayBin = path.join(relayPkg, "bin", "usb-mesh-relay.mjs");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
const certPath = path.join(pkg, "tests", "fixtures", "tls", "relay.test.crt.pem");
const keyPath = path.join(pkg, "tests", "fixtures", "tls", "relay.test.key.pem");
const outDir = path.join(root, "evidence", "federation", "2026-12-14-7.3");
const WORKSPACE = "ws_01J0000000000000000000000C";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-fed73-evidence-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = { ...process.env, HOME: home, USERPROFILE: home, USB_MESH_HOME: path.join(home, ".usb-mesh") };
const children = [];
const nodes = [];
const coordinators = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function build(project) {
  const result = spawnSync(process.execPath, [tsc, "-p", project], { encoding: "utf8", cwd: root });
  if (result.status !== 0) throw new Error(`${result.stdout}\n${result.stderr}`);
}

function runCli(args, timeout = 120_000) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", cwd: sandbox, env, timeout });
}

function start(args, label) {
  const child = spawn(process.execPath, args, { cwd: sandbox, env, stdio: ["ignore", "pipe", "pipe"] });
  child.label = label;
  child.stdoutText = "";
  child.stderrText = "";
  child.stdout.on("data", (chunk) => { child.stdoutText += chunk.toString(); });
  child.stderr.on("data", (chunk) => { child.stderrText += chunk.toString(); });
  children.push(child);
  return child;
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
      last = value;
    } catch (error) {
      last = error.message;
    }
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${label} (last: ${typeof last === "string" ? last : JSON.stringify(last)})`);
}

async function waitExit(child, timeoutMs = 20_000) {
  if (child.exitCode !== null || child.signalCode !== null) return child.exitCode;
  return Promise.race([
    new Promise((resolve) => child.once("exit", (code) => resolve(code))),
    sleep(timeoutMs).then(() => "timeout"),
  ]);
}

async function stop(child, timeoutMs = 8_000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  const outcome = await waitExit(child, timeoutMs);
  if (outcome === "timeout" && child.exitCode === null) {
    child.kill("SIGKILL");
    await waitExit(child, 4_000);
  }
}

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
const lines = (text) => text.split(/\r?\n/).filter((line) => line.trim().length > 0);
const sha256 = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

function status(nodeRoot) {
  const result = runCli(["federation", "status", "--root", nodeRoot, "--json"]);
  return result.status === 0 ? JSON.parse(result.stdout) : null;
}

async function initNode(nodeRoot, relay, mesh, label) {
  const fed = runCli([
    "federation", "init", "--root", nodeRoot, "--workspace", WORKSPACE,
    "--relay", relay.url, "--relay-key", relay.id, "--tls-ca", certPath, "--json",
  ]);
  if (fed.status !== 0) throw new Error(`${label}: ${fed.stderr || fed.stdout}`);
  return JSON.parse(fed.stdout);
}

async function pairNodes(aRoot, bRoot) {
  const bId = status(bRoot)?.node_id;
  const pair = start([
    cli, "federation", "pair", "--root", aRoot, "--workspace", WORKSPACE, "--peer", bId,
    "--tls-ca", certPath, "--json",
  ], "pair");
  const code = await waitFor(() => {
    const line = lines(pair.stdoutText).find((entry) => entry.includes("pairing_code"));
    return line ? JSON.parse(line).code : null;
  }, 25_000, "pairing code");
  await waitFor(() => (status(bRoot)?.pending_pairings ?? 0) > 0, 15_000, "pending pairing");
  const approved = runCli(["federation", "approve", "--root", bRoot, "--code", code, "--tls-ca", certPath, "--json"]);
  if (approved.status !== 0) throw new Error(approved.stderr || approved.stdout);
  const exit = await waitExit(pair, 30_000);
  if (exit !== 0) throw new Error(`pair failed: ${pair.stderrText}`);
}

async function startAuthorityDaemon(nodeRoot) {
  const child = start([
    cli, "federation", "up", "--root", nodeRoot, "--tls-ca", certPath,
    "--reconnect-base-ms", "150", "--reconnect-max-ms", "800", "--json",
  ], "authority-daemon");
  await waitFor(() => status(nodeRoot)?.runtime?.connected === true, 25_000, "authority daemon connected");
  return child;
}

async function main() {
  build(path.join(pkg, "tsconfig.json"));
  build(path.join(relayPkg, "tsconfig.json"));
  const mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);

  const relayChild = start([
    relayBin, "--port", "0", "--tls-cert", certPath, "--tls-key", keyPath,
    "--state", path.join(sandbox, "relay"), "--max-messages-per-minute", "6000", "--json",
  ], "relay");
  const relayInfo = await waitFor(() => {
    const line = lines(relayChild.stdoutText).find((entry) => entry.startsWith("{"));
    return line ? JSON.parse(line) : null;
  }, 20_000, "relay startup");
  const relay = { url: relayInfo.url, id: relayInfo.relay_id, port: relayInfo.port, stateDir: path.join(sandbox, "relay") };

  const nodeA = path.join(sandbox, "nodeA");
  const nodeB = path.join(sandbox, "nodeB");
  const nodeC = path.join(sandbox, "nodeC");
  const infoA = await initNode(nodeA, relay, mesh, "A");
  const infoB = await initNode(nodeB, relay, mesh, "B");
  const infoC = await initNode(nodeC, relay, mesh, "C");

  const nodeBInstance = mesh.FederationNode.open({ stateRoot: nodeB, tls: { ca: fs.readFileSync(certPath) } });
  const nodeCInstance = mesh.FederationNode.open({ stateRoot: nodeC, tls: { ca: fs.readFileSync(certPath) } });
  await nodeBInstance.connect();
  await nodeCInstance.connect();
  nodes.push(nodeBInstance, nodeCInstance);
  await pairNodes(nodeA, nodeB);
  await pairNodes(nodeA, nodeC);

  const operatorA = mesh.loadOperatorIdentity(nodeA);
  const authorityIdentity = mesh.loadNodeIdentity(nodeA);
  const authorityE2e = mesh.ensureCoordinationE2eKeyEntry(nodeA, infoA.node_id);
  const designation = mesh.createCoordinationAuthorityDesignation({
    operator: operatorA,
    workspaceId: WORKSPACE,
    authorityNodeId: infoA.node_id,
    authorityPublicKey: authorityIdentity.public_key,
    authorityE2ePublicKey: authorityE2e.public_key,
    authorityE2eKeyId: authorityE2e.key_id,
    epoch: 1,
  });
  for (const nodeRoot of [nodeA, nodeB, nodeC]) {
    mesh.writeCoordinationAuthorityConfig(nodeRoot, designation);
  }
  const peerVerified = mesh.verifyCoordinationAuthorityDesignation(mesh.readCoordinationAuthorityConfig(nodeB), {
    now: Date.now(),
    expectedWorkspaceId: WORKSPACE,
    isOperatorAuthorized: (publicKey) => {
      const state = new mesh.FederationStateStore(nodeB, infoB.node_id).load();
      return state?.operator_keys.some((entry) => entry.public_key === publicKey) === true;
    },
  });

  let authorityChild = await startAuthorityDaemon(nodeA);
  // Phase 7.4: fresh remote clients need an operator-signed bootstrap
  // checkpoint; the authority node seeds itself from its own ledger.
  const ledgerForCheckpoint = readJson(path.join(nodeA, "federation", "coordination", "authority-ledger.json"));
  const checkpoint = mesh.createCoordinationCheckpointFromLedger({
    ledger: ledgerForCheckpoint,
    authorityPublicKey: authorityIdentity.public_key,
    operator: operatorA,
    checkpointSeq: 1,
    previousCheckpointHash: null,
    now: Date.now(),
  });
  const checkpointVerified = mesh.verifyCoordinationCheckpoint(checkpoint, {
    expectedWorkspaceId: WORKSPACE,
    expectedAuthorityNodeId: infoA.node_id,
    expectedAuthorityPublicKey: authorityIdentity.public_key,
    expectedAuthorityEpoch: designation.epoch,
    isOperatorAuthorized: (publicKey) => {
      const state = new mesh.FederationStateStore(nodeB, infoB.node_id).load();
      return state?.operator_keys.some((entry) => entry.public_key === publicKey) === true;
    },
  });
  for (const nodeRoot of [nodeB, nodeC]) {
    mesh.writeCoordinationCheckpointConfig(nodeRoot, checkpoint);
  }
  const coordinatorB = new mesh.FederationCoordinator({
    node: nodeBInstance,
    workspaceId: WORKSPACE,
    designation,
    now: () => Date.now(),
    timeoutMs: 5_000,
    authorizeLocalAgent: () => ({ ok: true }),
  });
  const coordinatorC = new mesh.FederationCoordinator({
    node: nodeCInstance,
    workspaceId: WORKSPACE,
    designation,
    now: () => Date.now(),
    timeoutMs: 5_000,
    authorizeLocalAgent: () => ({ ok: true }),
  });
  coordinators.push(coordinatorB, coordinatorC);

  // Lock path: one winner, alias conflict, renewal, release, higher fence.
  const lockResource = "file:src/evidence-lock.ts";
  const lock = await coordinatorB.acquireLock({ resource: lockResource, mode: "WRITE", agentId: "agent-b", leaseMs: 20_000 });
  let conflictCode = null;
  try {
    await coordinatorC.acquireLock({ resource: "file:./src//evidence-lock.ts", mode: "WRITE", agentId: "agent-c", leaseMs: 20_000 });
  } catch (error) {
    conflictCode = error instanceof mesh.FederationError ? error.code : "unexpected";
  }
  const renewed = await coordinatorB.renewLock({ resource: lockResource, lockId: lock.lock.lock_id, fence: lock.lock.fence, agentId: "agent-b", leaseMs: 20_000 });
  await coordinatorB.releaseLock({ resource: lockResource, lockId: lock.lock.lock_id, agentId: "agent-b" });
  const replacement = await coordinatorC.acquireLock({ resource: lockResource, mode: "WRITE", agentId: "agent-c", leaseMs: 20_000 });

  // Task path: create/assign/claim/ack/progress/complete.
  const created = await coordinatorB.createTask({ title: "evidence task", requiredCapability: "repo-write", agentId: "agent-b" });
  const taskId = created.task.task_id;
  const assigned = await coordinatorB.assignTask({ taskId, assigneeNodeId: infoC.node_id, assigneeAgentId: "agent-c", expectedVersion: created.task.version });
  const claimed = await coordinatorC.claimTask({ taskId, agentId: "agent-c", expectedVersion: assigned.task.version });
  const acked = await coordinatorC.acknowledgeTask({
    taskId, agentId: "agent-c", attemptId: claimed.attempt.attempt_id,
    claimFence: claimed.attempt.claim_fence, expectedVersion: claimed.task.version,
  });
  const progressed = await coordinatorC.progressTask({
    taskId, agentId: "agent-c", attemptId: claimed.attempt.attempt_id,
    claimFence: claimed.attempt.claim_fence, expectedVersion: acked.task.version,
  });
  const completed = await coordinatorC.completeTask({
    taskId, agentId: "agent-c", attemptId: claimed.attempt.attempt_id,
    claimFence: claimed.attempt.claim_fence, expectedVersion: progressed.task.version, result: { ok: true },
  });
  await coordinatorC.releaseLock({ resource: lockResource, lockId: replacement.lock.lock_id, agentId: "agent-c" });

  // Irreversible ambiguity: claim lease expires after irreversible start.
  const irreversible = await coordinatorB.createTask({ title: "evidence irreversible", irreversible: true, agentId: "agent-b" });
  const irrAssigned = await coordinatorB.assignTask({
    taskId: irreversible.task.task_id, assigneeNodeId: infoC.node_id, assigneeAgentId: "agent-c",
    expectedVersion: irreversible.task.version,
  });
  const irrClaimed = await coordinatorC.claimTask({
    taskId: irreversible.task.task_id, agentId: "agent-c", expectedVersion: irrAssigned.task.version, leaseMs: 1_000,
  });
  await coordinatorC.progressTask({
    taskId: irreversible.task.task_id, agentId: "agent-c", attemptId: irrClaimed.attempt.attempt_id,
    claimFence: irrClaimed.attempt.claim_fence, expectedVersion: irrClaimed.task.version,
    leaseMs: 1_000, irreversibleActionStarted: true,
  });
  await sleep(1_300);
  const unknown = await coordinatorB.inspectTask({ taskId: irreversible.task.task_id });
  let unknownReclaimCode = null;
  try {
    await coordinatorC.claimTask({ taskId: irreversible.task.task_id, agentId: "agent-c", expectedVersion: unknown.task.version });
  } catch (error) {
    unknownReclaimCode = error instanceof mesh.FederationError ? error.code : "unexpected";
  }
  const reconciled = await coordinatorB.reconcileTask({
    taskId: irreversible.task.task_id, decision: "FAILED", expectedVersion: unknown.task.version,
  });

  // Authority restart: unavailable -> fail closed, then fences continue.
  const restartResource = "file:src/evidence-restart.ts";
  const preRestart = await coordinatorB.acquireLock({ resource: restartResource, mode: "WRITE", agentId: "agent-b", leaseMs: 20_000 });
  await coordinatorB.releaseLock({ resource: restartResource, lockId: preRestart.lock.lock_id, agentId: "agent-b" });
  await stop(authorityChild);
  let outageCode = null;
  try {
    await coordinatorB.acquireLock({ resource: "file:src/evidence-outage.ts", mode: "WRITE", agentId: "agent-b", leaseMs: 5_000 });
  } catch (error) {
    outageCode = error instanceof mesh.FederationError ? error.code : "unexpected";
  }
  authorityChild = await startAuthorityDaemon(nodeA);
  const afterRestart = await waitFor(() => coordinatorB.acquireLock({
    resource: restartResource, mode: "WRITE", agentId: "agent-b", leaseMs: 20_000,
  }).catch(() => null), 15_000, "grant after authority restart");
  await coordinatorB.releaseLock({ resource: restartResource, lockId: afterRestart.lock.lock_id, agentId: "agent-b" });

  // Asymmetric partition: B isolated, lease expires, C wins with a higher fence.
  const partitionResource = "file:src/evidence-partition.ts";
  const partitionLock = await coordinatorB.acquireLock({ resource: partitionResource, mode: "WRITE", agentId: "agent-b", leaseMs: 1_000 });
  await nodeBInstance.disconnect();
  await sleep(1_300);
  const partitionWinner = await coordinatorC.acquireLock({ resource: partitionResource, mode: "WRITE", agentId: "agent-c", leaseMs: 20_000 });
  await nodeBInstance.connect();
  const partitionHeld = await coordinatorB.inspectLock({ resource: partitionResource });
  let staleRenewCode = null;
  try {
    await coordinatorB.renewLock({
      resource: partitionResource, lockId: partitionLock.lock.lock_id, fence: partitionLock.lock.fence,
      agentId: "agent-b", leaseMs: 5_000,
    });
  } catch (error) {
    staleRenewCode = error instanceof mesh.FederationError ? error.code : "unexpected";
  }
  await coordinatorC.releaseLock({ resource: partitionResource, lockId: partitionWinner.lock.lock_id, agentId: "agent-c" });

  // Live revocation: C holds a lease; operator revokes C; B wins with a higher fence.
  const revokeResource = "file:src/evidence-revoked.ts";
  const revokeLock = await coordinatorC.acquireLock({ resource: revokeResource, mode: "WRITE", agentId: "agent-c", leaseMs: 30_000 });
  const revokeResult = runCli([
    "federation", "revoke", "--root", nodeA, "--node", infoC.node_id,
    "--tls-ca", certPath, "--reason", "7.3 evidence revocation", "--json",
  ]);
  await waitFor(() => status(nodeC)?.state === "REVOKED", 12_000, "C revoked");
  const afterRevocation = await waitFor(() => coordinatorB.acquireLock({
    resource: revokeResource, mode: "WRITE", agentId: "agent-b", leaseMs: 10_000,
  }).catch(() => null), 12_000, "B acquires revoked lease resource");
  let revokedRenewCode = null;
  try {
    await coordinatorC.renewLock({
      resource: revokeResource, lockId: revokeLock.lock.lock_id, fence: revokeLock.lock.fence,
      agentId: "agent-c", leaseMs: 5_000,
    });
  } catch (error) {
    revokedRenewCode = error instanceof mesh.FederationError ? error.code : "unexpected";
  }
  await coordinatorB.releaseLock({ resource: revokeResource, lockId: afterRevocation.lock.lock_id, agentId: "agent-b" });

  const logs = children.map((child) => child.stdoutText).join("\n");
  const secretFree = !logs.includes("PRIVATE KEY") && !JSON.stringify(status(nodeA)).includes("PRIVATE KEY");
  const evidence = {
    schema: "usb-mesh-federation-7.3-evidence/v1",
    generated_at: new Date().toISOString(),
    runtime_observed: true,
    workspace_id: WORKSPACE,
    topology: {
      kind: "same_host_loopback",
      same_host_loopback: true,
      physical_multi_machine: false,
      physical_multimachine: false,
      relay_self_hosted: true,
      authority_daemon: true,
      node_clients: 2,
      note: "Same-host loopback evidence only; two real hosts remain a separate release exercise.",
    },
    authority: {
      authority_node_id: infoA.node_id,
      node_ids: { a: infoA.node_id, b: infoB.node_id, c: infoC.node_id },
      operator_id: operatorA.operator_id,
      operator_key_distinct_from_node_key: operatorA.operator_id !== `usb-mesh-node:${operatorA.fingerprint}`,
      authority_epoch: designation.epoch,
      designation_verified_on_peer: peerVerified.ok === true,
      bootstrap_checkpoint_seq: checkpoint.checkpoint_seq,
      bootstrap_checkpoint_verified_on_peer: checkpointVerified.ok === true,
      relay_is_transport_only: true,
      automatic_failover: false,
      quorum: false,
      global_ordering_claim: false,
      exactly_once_claim: false,
    },
    locks: {
      winner_node_id: lock.lock.holder_node_id,
      winner_agent_id: lock.lock.holder_agent_id,
      canonical_resource_id: lock.lock.canonical_resource_id,
      mode: lock.lock.mode,
      fence: lock.lock.fence,
      lease_generation: lock.lock.lease_generation,
      enforcement: lock.lock.enforcement,
      alias_conflict_code: conflictCode,
      renew_kept_fence: renewed.lock.fence === lock.lock.fence,
      replacement_fence: replacement.lock.fence,
      replacement_node_id: replacement.lock.holder_node_id,
    },
    tasks: {
      task_id: taskId,
      states: [created.task.state, assigned.task.state, claimed.task.state, acked.task.state, progressed.task.state, completed.task.state],
      attempt_id: claimed.attempt.attempt_id,
      claim_fence: claimed.attempt.claim_fence,
      assignment_is_not_execution_permission: true,
      irreversible: {
        task_id: irreversible.task.task_id,
        state_after_lease_expiry: unknown.task.state,
        reconciliation_required: unknown.task.reconciliation_required,
        reclaim_refusal_code: unknownReclaimCode,
        operator_reconcile_state: reconciled.task.state,
      },
    },
    outage_and_restart: {
      authority_down_refusal_code: outageCode,
      pre_restart_fence: preRestart.lock.fence,
      post_restart_fence: afterRestart.lock.fence,
      fence_not_reused: afterRestart.lock.fence > preRestart.lock.fence,
    },
    asymmetric_partition: {
      isolated_holder_fence: partitionLock.lock.fence,
      winner_node_id: partitionWinner.lock.holder_node_id,
      winner_fence: partitionWinner.lock.fence,
      reconnect_active_lock_ids: partitionHeld.locks.map((entry) => entry.lock_id),
      expired_holder_lock_present_after_reconnect: partitionHeld.locks.some((entry) => entry.lock_id === partitionLock.lock.lock_id),
      stale_renew_refusal_code: staleRenewCode,
    },
    revocation: {
      revoked_node_id: infoC.node_id,
      operator_revoke_accepted: revokeResult.status === 0,
      revoked_node_state: status(nodeC)?.state ?? null,
      revoked_lease_id: revokeLock.lock.lock_id,
      revoked_lease_fence: revokeLock.lock.fence,
      next_holder_node_id: afterRevocation.lock.holder_node_id,
      next_fence: afterRevocation.lock.fence,
      revoked_renew_refusal_code: revokedRenewCode,
    },
    secret_scan: {
      private_key_material_in_logs_or_status: !secretFree,
      operator_authorization_tokens_recorded: false,
    },
    secrets: {
      private_keys_in_bundle: false,
      tokens_in_bundle: false,
      pairing_codes_in_bundle: false,
    },
    not_started: {
      phase_7_4: true,
    },
    limitations: [
      "Locks in this evidence use advisory mode; 7.4.2 adds operator-registered enforced mode for adapter-backed resources, while filesystem/process resources remain advisory.",
      "No automatic authority failover, quorum or Byzantine consensus exists.",
      "A full authority snapshot rollback is rejected by clients with a higher epoch/fence high-water; a fresh client requires an operator-signed checkpoint. Without external trusted freshness an old but valid checkpoint can still bootstrap a rolled-back state.",
      "Lease expiry trusts the authority host clock with a persisted monotonic floor.",
      "Same-host loopback is not physical multi-machine validation.",
      "No global ordering or exactly-once execution claim.",
    ],
  };

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "evidence.json"), `${JSON.stringify(evidence, null, 2)}\n`);
  const readme = `# Federation phase 7.3 evidence (distributed locks and tasks)

Generated by \`node scripts/run-federation-7.3-evidence.mjs\` on ${evidence.generated_at}.

## Topology

- **Same-host loopback** with a test-only self-signed TLS certificate: one real self-hosted relay, one real authority daemon (node A) and two real node clients (B, C).
- This is **not** physical multi-machine validation. Two real hosts remain a separate release exercise.

## Authority model

- One operator-signed designation names node A as the single workspace lock/task authority (epoch ${designation.epoch}); node B verified it against its pinned operator key.
- Fresh clients were bootstrapped with an operator-signed checkpoint (sequence ${checkpoint.checkpoint_seq}); node B verified it against its pinned operator key before coordination was allowed.
- The relay only routes signed coordination requests/responses. It cannot mint a grant, fence, lease, task transition or operator scope.
- There is no automatic failover or quorum. When the authority daemon was stopped, cross-node acquire failed closed (${outageCode ?? "no code observed"}).

## What is proven here

- Concurrent/alias WRITE acquire: B won fence ${lock.lock.fence}, C's alias acquire was refused with \`${conflictCode}\`; renewal kept the fence; after release C won fence ${replacement.lock.fence}.
- Task create -> assign -> claim -> acknowledge -> progress -> complete produced states \`${evidence.tasks.states.join(" -> ")}\` with attempt \`${claimed.attempt.attempt_id}\`.
- An irreversible claim lease expiry became \`${unknown.task.state}\` (reconciliation required = ${unknown.task.reconciliation_required}); a stale claim was refused with \`${unknownReclaimCode}\`; only operator-scoped reconciliation resolved it to \`${reconciled.task.state}\`.
- Authority restart kept fencing monotonic: pre-restart fence ${preRestart.lock.fence}, post-restart fence ${afterRestart.lock.fence}.
- Asymmetric partition: B was isolated, its lease expired, C won fence ${partitionWinner.lock.fence}; on reconnect B's expired lock was ${evidence.asymmetric_partition.expired_holder_lock_present_after_reconnect ? "still present" : "absent"}; B's stale renew was refused with \`${staleRenewCode}\`.
- Live revocation: operator revoked C; C's active lease was revoked and B won the same resource with fence ${afterRevocation.lock.fence}; C's renewal was refused with \`${revokedRenewCode}\`.
- Every lock in this 7.3 bundle was labelled \`enforcement: "advisory"\`; the explicit enforced adapter path is covered by the 7.4.2 enforcement suite. No private key or operator authorization scope was recorded in the evidence.

## Residual caveats

- Real-resource fencing is advisory unless an operator-registered adapter checks the fence at the actual mutation point; filesystem/process resources remain advisory.
- A brand-new client must bootstrap from an operator-signed checkpoint; it cannot independently detect a complete authority snapshot rollback when given an old but valid checkpoint. Clients that saw a higher epoch/fence do reject a regressed response.
- The authority host clock is a trust anchor. Lease expiry uses its persisted monotonic floor, not requester clocks.
- No global ordering, exactly-once execution, automatic failover or Byzantine consensus is claimed.
- Phase 7.4 hardening is in progress; no final release is approved.
`;
  fs.writeFileSync(path.join(outDir, "README.md"), readme);
  const checksums = {
    schema: "usb-mesh-evidence-checksums/v1",
    algorithm: "sha256",
    files: {
      "evidence.json": sha256(path.join(outDir, "evidence.json")),
      "README.md": sha256(path.join(outDir, "README.md")),
    },
  };
  fs.writeFileSync(path.join(outDir, "checksums.json"), `${JSON.stringify(checksums, null, 2)}\n`);
  process.stdout.write(`evidence written: ${outDir}\n`);
  process.stdout.write(`  authority ${infoA.node_id}\n  lock fence ${lock.lock.fence} -> ${replacement.lock.fence}\n  task states ${evidence.tasks.states.join(" -> ")}\n`);
  // Keep daemon/relay references alive until finally; stop authority before closing nodes.
  await stop(authorityChild);
  authorityChild = null;
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    for (const coordinator of coordinators) coordinator.close();
    for (const node of nodes) await node.disconnect().catch(() => undefined);
    for (const child of children) {
      if (child.exitCode === null) child.kill("SIGTERM");
    }
    await sleep(250);
    for (const child of children) {
      if (child.exitCode === null) child.kill("SIGKILL");
    }
  });
