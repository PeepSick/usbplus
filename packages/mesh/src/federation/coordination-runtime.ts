/**
 * Phase 7.3 runtime wiring: attach a FederationCoordinator (and, on the
 * designated node, the durable CoordinationAuthority) to a FederationNode.
 *
 * The relay carries signed frames only. The authority is explicitly chosen by
 * an operator-signed designation and every node verifies that designation
 * against operator keys pinned by pairing. If the designation is missing,
 * invalid, or names another workspace, coordination stays OFF and no grant can
 * be issued. There is no automatic failover.
 */
import {
  FederationError,
  FEDERATION_WORKSPACE_RE,
  type CoordinationAuthorityDesignation,
} from "./protocol.js";
import {
  CoordinationAuthority,
  FederationCoordinator,
  coordinationEnforcementVerifier,
  coordinationPaths,
  readCoordinationAuthorityConfig,
  readCoordinationEnforcementRegistryConfig,
  verifyCoordinationAuthorityDesignation,
  verifyCoordinationEnforcementRegistry,
  type CoordinatorLocalPermissionInput,
  type CoordinatorLocalPermissionDecision,
} from "./coordination.js";
import { FederationNode } from "./node.js";
import { canonicalJson } from "../protocol/canonical.js";
import { isOperatorPinned, isRevoked } from "./state.js";
import { coordinationE2eKeyId, ensureCoordinationE2eKeyEntry } from "./coordination-e2e.js";
import type { E2eKeyEntry } from "./e2e.js";

export interface FederationCoordinationRuntimeOptions {
  node: FederationNode;
  stateRoot: string;
  workspaceId: string;
  designation: CoordinationAuthorityDesignation;
  now?: () => number;
  timeoutMs?: number;
  authorizeLocalAgent?: (input: CoordinatorLocalPermissionInput) => CoordinatorLocalPermissionDecision;
  log?: (entry: Record<string, unknown>) => void;
}

export interface LoadedCoordinationConfig {
  designation: CoordinationAuthorityDesignation;
  authorityPublicKey: string;
}

/**
 * Load and verify the local operator-signed authority designation. The
 * designated authority public key must be pinned to the authority node id by
 * the operator signature (and the signer must be an operator pinned for the
 * workspace or this node's own operator).
 */
export function loadCoordinationDesignation(
  node: FederationNode,
  workspaceId: string,
  now = Date.now(),
): LoadedCoordinationConfig | null {
  const raw = readCoordinationAuthorityConfig(node.stateRoot);
  if (raw === null) return null;
  const state = node.store.load();
  const isOperatorAuthorized = (publicKey: string): boolean => {
    if (node.operator?.public_key === publicKey) return true;
    return state !== null && isOperatorPinned(state, publicKey, workspaceId);
  };
  const verified = verifyCoordinationAuthorityDesignation(raw, {
    now,
    expectedWorkspaceId: workspaceId,
    isOperatorAuthorized,
  });
  if (!verified.ok || !verified.designation) {
    throw new FederationError(verified.code ?? "federation_authority_unconfigured", verified.detail);
  }
  const designation = verified.designation;
  // The authority key must be either this node's key or a currently paired
  // peer's key: an operator designation cannot authorize an unrelated key.
  if (designation.authority_node_id !== node.identity.node_id) {
    const peerKeyring = node.peerKeyring(designation.authority_node_id, now);
    if (!peerKeyring || !peerKeyring.keys.some((key) => key.public_key === designation.authority_public_key)) {
      throw new FederationError(
        "federation_operator_not_authorized",
        "designated authority is not a paired peer with the designated public key",
      );
    }
    const auth = node.authorizePeer(designation.authority_node_id);
    if (!auth.ok) {
      throw new FederationError(auth.code ?? "federation_not_paired", auth.detail);
    }
  } else {
    if (designation.authority_public_key !== node.identity.public_key) {
      throw new FederationError("federation_operator_scope_invalid", "designation key does not match this node key");
    }
    const hasRotation = (designation.authority_rotation_chain?.length ?? 0) > 0;
    if (hasRotation) {
      if (designation.authority_genesis_public_key !== node.identity.genesis_public_key
        || designation.authority_key_generation !== node.identity.key_generation
        || canonicalJson(designation.authority_rotation_chain) !== canonicalJson(node.identity.rotation_chain)) {
        throw new FederationError("federation_operator_scope_invalid", "designation rotation chain does not match this node identity");
      }
    }
  }
  return { designation, authorityPublicKey: designation.authority_public_key };
}

export class FederationCoordinationRuntime {
  readonly node: FederationNode;
  readonly workspaceId: string;
  readonly designation: CoordinationAuthorityDesignation;
  readonly coordinator: FederationCoordinator;
  readonly authority: CoordinationAuthority | null;
  private readonly log: (entry: Record<string, unknown>) => void;
  private readonly unsubscribeAuthorityRevocation: (() => void) | null;
  private closed = false;

  constructor(options: FederationCoordinationRuntimeOptions) {
    this.node = options.node;
    this.workspaceId = options.workspaceId;
    this.designation = options.designation;
    this.log = options.log ?? (() => undefined);
    if (!FEDERATION_WORKSPACE_RE.test(options.workspaceId)) {
      throw new FederationError("federation_request_invalid", "coordination workspace id is invalid");
    }
    const isAuthority = options.designation.authority_node_id === options.node.identity.node_id;
    if (typeof options.designation.authority_e2e_public_key !== "string"
      || typeof options.designation.authority_e2e_key_id !== "string") {
      throw new FederationError(
        "federation_coordination_e2e_required",
        "authority designation lacks a coordination E2E key; plaintext coordination is refused",
      );
    }
    if (coordinationE2eKeyId(options.designation.authority_e2e_public_key) !== options.designation.authority_e2e_key_id) {
      throw new FederationError("federation_coordination_e2e_key_mismatch", "authority designation E2E key id is invalid");
    }
    let authorityE2eKey: E2eKeyEntry | null = null;
    if (isAuthority) {
      authorityE2eKey = ensureCoordinationE2eKeyEntry(options.stateRoot, options.node.identity.node_id);
      if (authorityE2eKey.public_key !== options.designation.authority_e2e_public_key
        || authorityE2eKey.key_id !== options.designation.authority_e2e_key_id) {
        throw new FederationError(
          "federation_coordination_e2e_key_mismatch",
          "authority coordination E2E key does not match the operator-signed designation",
        );
      }
    }
    const paths = coordinationPaths(options.stateRoot);
    let authority: CoordinationAuthority | null = null;
    if (isAuthority) {
      let enforcementVerifier: ((input: {
        canonicalResourceId: string;
        adapterId: string;
        contractVersion: string;
        canonicalIdentity: string;
      }) => { ok: boolean; detail?: string }) | undefined;
      const rawRegistry = readCoordinationEnforcementRegistryConfig(options.stateRoot);
      if (rawRegistry !== null) {
        const state = options.node.store.load();
        const operatorAuthorized = (publicKey: string): boolean =>
          options.node.operator?.public_key === publicKey
          || (state !== null && isOperatorPinned(state, publicKey, options.workspaceId));
        const verifiedRegistry = verifyCoordinationEnforcementRegistry(rawRegistry, {
          expectedWorkspaceId: options.workspaceId,
          expectedAuthorityNodeId: options.designation.authority_node_id,
          isOperatorAuthorized: operatorAuthorized,
        });
        if (verifiedRegistry.ok && verifiedRegistry.registry) {
          enforcementVerifier = coordinationEnforcementVerifier(verifiedRegistry.registry);
        } else {
          this.log({
            event: "federation.coordination.enforcement_registry_invalid",
            code: verifiedRegistry.code,
          });
          enforcementVerifier = () => ({
            ok: false,
            detail: "the operator enforcement registry is invalid; enforced grants are refused",
          });
        }
      }
      authority = new CoordinationAuthority({
        workspaceId: options.workspaceId,
        authorityNodeId: options.designation.authority_node_id,
        identity: options.node.identity,
        authorityEpoch: options.designation.epoch,
        ledgerPath: paths.ledger,
        now: options.now,
        resolveRequester: (nodeId) => {
          const state = this.node.store.load();
          if (!state) return { ok: false, code: "federation_not_initialized", detail: "federation state is missing" };
          if (state.state === "REVOKED" || isRevoked(state, nodeId)) {
            return { ok: false, code: "federation_revoked", detail: "requester node is revoked", publicKey: null };
          }
          if (nodeId === this.node.identity.node_id) {
            return {
              ok: true,
              publicKey: this.node.identity.public_key,
              keyring: this.node.identityKeyring(),
            };
          }
          const auth = this.node.authorizePeer(nodeId);
          if (!auth.ok) {
            return { ok: false, code: auth.code ?? "federation_not_paired", detail: auth.detail, publicKey: null };
          }
          const publicKey = this.node.peerPublicKey(nodeId);
          return publicKey
            ? { ok: true, publicKey, keyring: this.node.peerKeyring(nodeId) }
            : { ok: false, code: "federation_not_paired", detail: "requester public key is unavailable", publicKey: null };
        },
        isOperatorAuthorized: (operatorPublicKey) => {
          const state = this.node.store.load();
          if (!state) return false;
          if (this.node.operator?.public_key === operatorPublicKey) return true;
          return isOperatorPinned(state, operatorPublicKey, options.workspaceId);
        },
        coordinationE2eKey: authorityE2eKey ?? undefined,
        isCurrent: () => {
          const raw = readCoordinationAuthorityConfig(options.stateRoot);
          if (raw === null) return false;
          const state = this.node.store.load();
          const now = (options.now ?? Date.now)();
          const verified = verifyCoordinationAuthorityDesignation(raw, {
            now,
            expectedWorkspaceId: options.workspaceId,
            expectedAuthorityNodeId: options.designation.authority_node_id,
            isOperatorAuthorized: (operatorPublicKey) => this.node.operator?.public_key === operatorPublicKey
              || (state !== null && isOperatorPinned(state, operatorPublicKey, options.workspaceId)),
          });
          if (!verified.ok || !verified.designation) return false;
          const current = verified.designation;
          return current.authority_node_id === options.designation.authority_node_id
            && current.authority_public_key === this.node.identity.public_key
            && current.epoch === options.designation.epoch
            && current.authority_e2e_public_key === options.designation.authority_e2e_public_key
            && current.authority_e2e_key_id === options.designation.authority_e2e_key_id
            && current.authority_genesis_public_key === options.designation.authority_genesis_public_key
            && canonicalJson(current.authority_rotation_chain ?? [])
              === canonicalJson(options.designation.authority_rotation_chain ?? []);
        },
        verifyEnforcement: enforcementVerifier,
      });
    }
    this.authority = authority;
    this.coordinator = new FederationCoordinator({
      node: options.node,
      workspaceId: options.workspaceId,
      designation: options.designation,
      localAuthority: authority,
      now: options.now,
      timeoutMs: options.timeoutMs,
      authorizeLocalAgent: options.authorizeLocalAgent,
    });
    this.unsubscribeAuthorityRevocation = authority
      ? this.node.onRevocation((nodeId) => {
        try {
          const result = authority!.applyRevocation(nodeId);
          this.log({
            event: "federation.coordination.revoked",
            node_id: nodeId,
            revoked_locks: result.revoked_lock_ids.length,
            affected_tasks: result.affected_task_ids.length,
          });
        } catch (error) {
          this.log({
            event: "federation.coordination.revocation_failed",
            node_id: nodeId,
            code: error instanceof FederationError ? error.code : "federation_unknown_error",
          });
        }
      })
      : null;
    // The authority ledger survives restarts; re-apply any revocation already
    // known in federation state so a revoked node never keeps an active lease.
    if (authority) {
      const state = this.node.store.load();
      if (state) {
        for (const revoked of state.revocations) {
          try {
            authority.applyRevocation(revoked.node_id);
          } catch {
            // A malformed revocation record must not stop authority startup; it
            // continues to block that node through resolveRequester.
          }
        }
      }
    }
  }

  /** Called after every successful relay handshake. Reconciliation is read-only; no automatic retries. */
  async onConnected(): Promise<Record<string, unknown> | null> {
    if (this.closed) return null;
    try {
      const result = await this.coordinator.reconcile();
      this.log({ event: "federation.coordination.reconciled", locks: Array.isArray(result.locks) ? result.locks.length : 0 });
      return result;
    } catch (error) {
      this.log({
        event: "federation.coordination.reconcile_failed",
        code: error instanceof FederationError ? error.code : "federation_unknown_error",
      });
      return null;
    }
  }

  tick(): void {
    if (this.closed || !this.authority) return;
    try {
      this.authority.sweep();
    } catch {
      // Local work and the relay link are never blocked by a coordination sweep.
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubscribeAuthorityRevocation?.();
    this.coordinator.close();
  }
}

