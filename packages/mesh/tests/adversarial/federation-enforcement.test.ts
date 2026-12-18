/**
 * Adversarial suite (phase 7.4.2): advisory vs enforced grants, operator
 * enforcement registry, signed fence tokens and reference fenced KV adapter.
 *
 * Real Ed25519 signatures, real authority ledger and real filesystem mutation.
 * Filesystem resources are deliberately assessed as advisory: symlink,
 * hardlink, case/8.3 and mount/bind aliases are not a trustworthy canonical
 * identity for this reference adapter.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CoordinationAuthority,
  FEDERATION_COORDINATION_REQUEST_SCHEMA,
  FEDERATION_PROTOCOL_VERSION,
  FederationCoordinator,
  FederationError,
  assessFilesystemEnforcement,
  coordinationEnforcementVerifier,
  createCoordinationAuthorityDesignation,
  createCoordinationEnforcementRegistry,
  createEnforcementRegistryForAdapter,
  FencedKvAdapter,
  fencingTokenSigningPayload,
  generateCoordinationE2eKeyEntry,
  generateNodeIdentity,
  generateOperatorIdentity,
  signCoordinationRequest,
  signNodePayload,
  ulid,
  verifyCoordinationEnforcementRegistry,
  verifyNodePayload,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000C";
const BASE_NOW = 1_800_000_000_000;

function tempRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-fed-enforcement-"));
}

function fakeNode(identity: ReturnType<typeof generateNodeIdentity>, stateRoot: string) {
  const state = { state: "PAIRED", workspace_id: WORKSPACE, revocations: [] as unknown[] };
  return {
    stateRoot,
    identity,
    operator: generateOperatorIdentity(),
    connected: false,
    store: { load: () => state },
    setCoordinationHandler: () => undefined,
    onRevocation: () => () => undefined,
    sendFrame: () => false,
  } as never;
}

function setup() {
  const authorityIdentity = generateNodeIdentity();
  const operator = generateOperatorIdentity();
  const root = tempRoot();
  const authorityE2e = generateCoordinationE2eKeyEntry(BASE_NOW);
  const adapter = new FencedKvAdapter({
    dataDir: path.join(root, "kv"),
    workspaceId: WORKSPACE,
    authorityNodeId: authorityIdentity.node_id,
    authorityPublicKey: authorityIdentity.public_key,
    lockTimeoutMs: 300,
  });
  const resource = "custom:kv/item";
  const classification = adapter.classify(resource);
  expect(classification.enforcement).toBe("enforced");
  const registry = createEnforcementRegistryForAdapter({
    adapter,
    operator,
    workspaceId: WORKSPACE,
    authorityNodeId: authorityIdentity.node_id,
    resources: [resource],
    now: BASE_NOW,
  });
  const registryVerified = verifyCoordinationEnforcementRegistry(registry, {
    expectedWorkspaceId: WORKSPACE,
    expectedAuthorityNodeId: authorityIdentity.node_id,
    isOperatorAuthorized: () => true,
  });
  expect(registryVerified.ok).toBe(true);
  const authority = new CoordinationAuthority({
    workspaceId: WORKSPACE,
    authorityNodeId: authorityIdentity.node_id,
    identity: authorityIdentity,
    authorityEpoch: 1,
    ledgerPath: path.join(root, "ledger.json"),
    coordinationE2eKey: authorityE2e,
    now: () => BASE_NOW,
    verifyEnforcement: coordinationEnforcementVerifier(registry),
  });
  const designation = createCoordinationAuthorityDesignation({
    operator,
    workspaceId: WORKSPACE,
    authorityNodeId: authorityIdentity.node_id,
    authorityPublicKey: authorityIdentity.public_key,
    authorityE2ePublicKey: authorityE2e.public_key,
    authorityE2eKeyId: authorityE2e.key_id,
    epoch: 1,
    now: BASE_NOW,
  });
  const coordinator = new FederationCoordinator({
    node: fakeNode(authorityIdentity, path.join(root, "client")),
    workspaceId: WORKSPACE,
    designation,
    localAuthority: authority,
    now: () => BASE_NOW,
    authorizeLocalAgent: () => ({ ok: true }),
  });
  return { authorityIdentity, operator, root, adapter, resource, classification, registry, authority, designation, coordinator };
}

describe("phase 7.4.2 enforced resource adapter contract", () => {
  it("labels only operator-registered adapter resources enforced; advisory remains the default", async () => {
    const env = setup();
    const request = env.adapter.createEnforcementRequest(env.resource)!;
    expect(request.mode).toBe("enforced");
    expect(request.adapter_id).toBe(env.adapter.adapterId);

    const advisory = await env.coordinator.acquireLock({
      resource: env.resource, mode: "WRITE", agentId: "agent-a", leaseMs: 10_000,
    });
    expect((advisory.lock as { enforcement: string }).enforcement).toBe("advisory");
    expect((advisory.lock as { enforcement_adapter_id: string | null }).enforcement_adapter_id).toBeNull();
    await env.coordinator.releaseLock({
      resource: env.resource, lockId: (advisory.lock as { lock_id: string }).lock_id, agentId: "agent-a",
    });

    const enforced = await env.coordinator.acquireLock({
      resource: env.resource, mode: "WRITE", agentId: "agent-a", leaseMs: 10_000, enforcement: request,
    });
    const lock = enforced.lock as {
      enforcement: string;
      enforcement_adapter_id: string;
      enforcement_identity: string;
      token_signature: string;
    };
    expect(lock.enforcement).toBe("enforced");
    expect(lock.enforcement_adapter_id).toBe(env.adapter.adapterId);
    expect(lock.enforcement_identity).toBe(env.classification.canonical_identity);
    expect(typeof lock.token_signature).toBe("string");
    expect(verifyNodePayload(
      fencingTokenSigningPayload(enforced.lock as never),
      lock.token_signature,
      env.authorityIdentity.public_key,
    )).toBe(true);

    await expect(env.coordinator.acquireLock({
      resource: "custom:kv/unregistered",
      mode: "WRITE",
      agentId: "agent-a",
      leaseMs: 10_000,
      enforcement: {
        mode: "enforced",
        adapter_id: env.adapter.adapterId,
        contract_version: env.adapter.contractVersion,
        canonical_identity: "kv:not-registered",
      },
    })).rejects.toMatchObject({ code: "federation_fence_unenforceable" });
  });

  it("refuses enforced grants when the authority has no registered verification policy", () => {
    const authorityIdentity = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const authority = new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: authorityIdentity.node_id,
      identity: authorityIdentity,
      authorityEpoch: 1,
      ledgerPath: path.join(tempRoot(), "ledger.json"),
      now: () => BASE_NOW,
    });
    const request = signCoordinationRequest({
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: `cr_${ulid(BASE_NOW)}`,
      request_seq: 1,
      workspace_id: WORKSPACE,
      authority_node_id: authorityIdentity.node_id,
      requester_node_id: authorityIdentity.node_id,
      action: "lock.acquire",
      payload: {
        resource: "custom:kv/unregistered",
        mode: "WRITE",
        agent_id: "agent-a",
        enforcement: {
          mode: "enforced",
          adapter_id: "usb-mesh-kv-fence/v1",
          contract_version: "usb-mesh-resource-adapter/v1",
          canonical_identity: "kv:anything",
        },
      },
      issued_at: new Date(BASE_NOW).toISOString(),
      expires_at: new Date(BASE_NOW + 60_000).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    }, authorityIdentity);
    const response = authority.handleRequest(request);
    expect(response.ok).toBe(false);
    expect(response.error?.code).toBe("federation_fence_unenforceable");
    void operator;
  });

  it("rejects forged/tampered fence tokens and advisory grants at the adapter mutation boundary", async () => {
    const env = setup();
    const request = env.adapter.createEnforcementRequest(env.resource)!;
    const advisory = await env.coordinator.acquireLock({
      resource: env.resource, mode: "WRITE", agentId: "agent-a", leaseMs: 10_000,
    });
    await expect(env.adapter.mutate({
      token: advisory.lock as never,
      operation: { kind: "write", value: { should: "not-write" } },
    })).rejects.toMatchObject({ code: "federation_fence_unenforceable" });
    await env.coordinator.releaseLock({
      resource: env.resource, lockId: (advisory.lock as { lock_id: string }).lock_id, agentId: "agent-a",
    });

    const enforced = await env.coordinator.acquireLock({
      resource: env.resource, mode: "WRITE", agentId: "agent-a", leaseMs: 10_000, enforcement: request,
    });
    const token = enforced.lock as Record<string, unknown>;
    const tampered = { ...token, fence: 999 };
    await expect(env.adapter.mutate({ token: tampered as never, operation: { kind: "write", value: 1 } }))
      .rejects.toMatchObject({ code: "federation_fence_unenforceable" });
    expect(await env.adapter.readValue(env.resource)).toBeNull();
    await env.coordinator.releaseLock({
      resource: env.resource, lockId: token.lock_id as string, agentId: "agent-a",
    });
  });

  it("rejects stale fencing tokens on the real mutation and serializes concurrent mutations", async () => {
    const env = setup();
    const request = env.adapter.createEnforcementRequest(env.resource)!;
    const acquire = () => env.coordinator.acquireLock({
      resource: env.resource, mode: "WRITE", agentId: "agent-a", leaseMs: 10_000, enforcement: request,
    });
    const release = async (lock: { lock_id: string }) => env.coordinator.releaseLock({
      resource: env.resource, lockId: lock.lock_id, agentId: "agent-a",
    });
    const first = (await acquire()).lock as never as Record<string, unknown>;
    const firstToken = first as never;
    const second = (await (async () => {
      await release(first as { lock_id: string });
      return acquire();
    })()).lock as never as Record<string, unknown>;
    const third = (await (async () => {
      await release(second as { lock_id: string });
      return acquire();
    })()).lock as never as Record<string, unknown>;
    const fourth = (await (async () => {
      await release(third as { lock_id: string });
      return acquire();
    })()).lock as never as Record<string, unknown>;

    expect((await env.adapter.mutate({ token: fourth as never, operation: { kind: "write", value: { winner: "fence4" } } })).fence).toBe(4);
    await expect(env.adapter.mutate({ token: firstToken, operation: { kind: "write", value: { stale: true } } }))
      .rejects.toMatchObject({ code: "federation_fence_stale" });
    expect((await env.adapter.readValue(env.resource))?.value).toEqual({ winner: "fence4" });

    // Two concurrent mutations with tokens 3 and 4: the lock serializes the
    // fence check and write. Fence 4 must be the final persisted value; fence 3
    // either ran first or is rejected as stale afterwards.
    await release(fourth as { lock_id: string });
    const outcomes = await Promise.allSettled([
      env.adapter.mutate({ token: third as never, operation: { kind: "write", value: { from: 3 } } }),
      env.adapter.mutate({ token: fourth as never, operation: { kind: "write", value: { from: 4 } } }),
    ]);
    expect(outcomes.some((entry) => entry.status === "fulfilled")).toBe(true);
    const finalValue = await env.adapter.readValue(env.resource);
    expect(finalValue?.fence).toBe(4);
    expect(finalValue?.value).toEqual({ from: 4 });
    expect(outcomes.filter((entry) => entry.status === "rejected").every((entry) => (entry as PromiseRejectedResult).reason instanceof FederationError
      && (entry as PromiseRejectedResult).reason.code === "federation_fence_stale")).toBe(true);
  });

  it("fails closed when the per-resource adapter lock is stale/busy", async () => {
    const env = setup();
    const request = env.adapter.createEnforcementRequest(env.resource)!;
    const acquired = await env.coordinator.acquireLock({
      resource: env.resource, mode: "WRITE", agentId: "agent-a", leaseMs: 10_000, enforcement: request,
    });
    const token = acquired.lock as never as Record<string, unknown>;
    const identity = env.classification.canonical_identity as string;
    const dir = path.join(env.adapter.dataDir, (await import("node:crypto")).createHash("sha256").update(identity).digest("hex"));
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "mutation.lock"), "stale-lock");
    await expect(env.adapter.mutate({ token: token as never, operation: { kind: "write", value: { x: 1 } } }))
      .rejects.toMatchObject({ code: "federation_enforcement_unavailable" });
    fs.rmSync(path.join(dir, "mutation.lock"), { force: true });
    expect(await env.adapter.readValue(env.resource)).toBeNull();
  });

  it("classifies filesystem resources as advisory and records symlink/hardlink/traversal/mount-alias reasons", () => {
    const root = tempRoot();
    fs.mkdirSync(path.join(root, "src"), { recursive: true });
    const file = path.join(root, "src", "a.txt");
    fs.writeFileSync(file, "a");
    const hard = path.join(root, "src", "hard.txt");
    fs.linkSync(file, hard);
    const link = path.join(root, "link");
    if (process.platform === "win32") fs.symlinkSync(path.join(root, "src"), link, "junction");
    else fs.symlinkSync(path.join(root, "src"), link, "dir");

    const base = assessFilesystemEnforcement(root, "file:src/a.txt");
    expect(base.enforcement).toBe("advisory");
    expect(base.trustworthy_identity).toBe(false);
    expect(base.reasons).toContain("mount_or_bind_alias_not_verifiable");
    expect(base.reasons.some((reason) => reason.startsWith("hardlink_count"))).toBe(true);
    const linked = assessFilesystemEnforcement(root, "file:link/a.txt");
    expect(linked.reasons.some((reason) => reason.startsWith("symlink_component"))).toBe(true);
    const traversal = assessFilesystemEnforcement(root, "file:../outside.txt");
    expect(traversal.reasons).toContain("invalid_resource_identity_or_path_traversal_refused");
    const port = assessFilesystemEnforcement(root, "port:4242");
    expect(port.reasons).toContain("unsupported_resource_type:PORT");
    // Case/8.3 aliases are only detectable when the underlying filesystem
    // resolves the differently-cased path to the same real target.
    if (process.platform === "win32" || fs.existsSync(path.join(root, "SRC", "a.txt"))) {
      const caseAlias = assessFilesystemEnforcement(root, "file:SRC/a.txt");
      expect(caseAlias.reasons).toContain("case_or_short_name_alias");
    }
  });

  it("rejects tampered or wrong-scope enforcement registries", () => {
    const adapterIdentity = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const adapter = new FencedKvAdapter({
      dataDir: path.join(tempRoot(), "kv"),
      workspaceId: WORKSPACE,
      authorityNodeId: adapterIdentity.node_id,
      authorityPublicKey: adapterIdentity.public_key,
      lockTimeoutMs: 100,
    });
    const registry = createCoordinationEnforcementRegistry({
      operator,
      workspaceId: WORKSPACE,
      authorityNodeId: adapterIdentity.node_id,
      entries: [{
        canonical_resource_id: "custom:kv/item",
        adapter_id: adapter.adapterId,
        contract_version: adapter.contractVersion,
        canonical_identity: adapter.classify("custom:kv/item").canonical_identity!,
      }],
      now: BASE_NOW,
    });
    const tampered = { ...registry, entries: [{ ...registry.entries[0], adapter_id: "other" }] };
    expect(verifyCoordinationEnforcementRegistry(tampered).code).toBe("federation_enforcement_registry_invalid");
    expect(verifyCoordinationEnforcementRegistry(registry, { expectedWorkspaceId: "ws_01J0000000000000000000000D" }).code).toBe("federation_workspace_mismatch");
    expect(verifyCoordinationEnforcementRegistry(registry, { isOperatorAuthorized: () => false }).code).toBe("federation_operator_not_authorized");
    void signNodePayload;
  });
});
