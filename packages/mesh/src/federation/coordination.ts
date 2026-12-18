/**
 * Phase 7.3 — explicit distributed lock/task authority.
 *
 * The relay is a transport only. One operator-designated authority node per
 * workspace owns the durable lock ledger and task state machine. Every
 * mutation is a signed request to that authority and a signed response from
 * it; a malicious relay can delay or drop frames but cannot mint a grant,
 * fence, lease or task transition.
 *
 * Fencing is persistent and monotonic per canonical resource. Grants are
 * `enforcement: "advisory"` by default: the mesh does not intercept writes to
 * arbitrary real resources (files, ports, processes). A grant may be labelled
 * `enforced` only when an operator-signed enforcement registry binds the
 * canonical resource to a real adapter, and that adapter must verify the
 * signed fence token at mutation time (7.4.2). Within the mesh a stale holder
 * cannot renew, acquire or claim.
 */
import fs from "node:fs";
import path from "node:path";
import {
  FederationError,
  FEDERATION_CLOCK_SKEW_MS,
  FEDERATION_COORDINATION_ATTEMPT_ID_RE,
  FEDERATION_COORDINATION_AUTHORITY_SCHEMA,
  FEDERATION_COORDINATION_CACHE_SCHEMA,
  FEDERATION_COORDINATION_CHECKPOINT_SCHEMA,
  FEDERATION_COORDINATION_ENFORCEMENT_REGISTRY_SCHEMA,
  FEDERATION_COORDINATION_GRANT_SCHEMA,
  FEDERATION_COORDINATION_LEDGER_SCHEMA,
  FEDERATION_COORDINATION_LOCK_ID_RE,
  FEDERATION_COORDINATION_MAX_REQUEST_SEQ_LAG,
  FEDERATION_COORDINATION_MAX_SEEN_REQUESTS,
  FEDERATION_COORDINATION_OPERATOR_SCOPE_SCHEMA,
  FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_AGE_MS,
  FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_TTL_MS,
  FEDERATION_COORDINATION_REQUEST_ID_RE,
  FEDERATION_COORDINATION_REQUEST_MAX_AGE_MS,
  FEDERATION_COORDINATION_REQUEST_MAX_TTL_MS,
  FEDERATION_COORDINATION_REQUEST_SCHEMA,
  FEDERATION_COORDINATION_RESPONSE_SCHEMA,
  FEDERATION_COORDINATION_TASK_ID_RE,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_WORKSPACE_RE,
  type CoordinationAction,
  type CoordinationAuthorityDesignation,
  type CoordinationE2eEnvelope,
  type CoordinationEnforcementRegistry,
  type CoordinationEnforcementRegistryEntry,
  type CoordinationEnforcementRequest,
  type CoordinationOperatorAuthorization,
  type CoordinationOperatorScope,
  type CoordinationRequest,
  type CoordinationResponse,
  type CoordinationSignature,
  type FederationErrorCode,
  type FederationKeyring,
  type NodeKeyRotation,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import { ulid } from "../protocol/ids.js";
import { nodeIdFromPublicKeyB64, signNodePayload, verifyNodePayload, type NodeIdentity } from "./identity.js";
import { verifyNodeKeyRotationChain } from "./key-rotation.js";
import { operatorIdFromPublicKeyB64, signOperatorPayload, verifyOperatorPayload, type OperatorIdentity } from "./operator.js";
import { parseResourceInput, parseResourceId } from "../resources/resource-id.js";
import { normalizeLeaseMs, DEFAULT_LEASE_MS } from "../resources/locks.js";
import type { LockMode } from "../protocol/enums.js";
import { atomicWriteFile0600, ensureDir0700, readJsonFile, sha256Hex } from "../store/fsutil.js";
import { isOperatorPinned } from "./state.js";
import type { E2eKeyEntry } from "./e2e.js";
import {
  coordinationE2eKeyId,
  decryptCoordinationE2ePayload,
  encryptCoordinationE2ePayload,
  generateCoordinationE2eKeyEntry,
  requestE2eContext,
  responseE2eContext,
} from "./coordination-e2e.js";

export const COORDINATION_DEFAULT_LEASE_MS = DEFAULT_LEASE_MS;
export const COORDINATION_MAX_LEASE_MS = 3_600_000;
export const COORDINATION_DEFAULT_CLAIM_LEASE_MS = 60_000;
export const COORDINATION_MAX_CLAIM_LEASE_MS = 600_000;
export const COORDINATION_MAX_TASKS = 4096;
export const COORDINATION_MAX_LOCKS = 4096;
export const COORDINATION_MAX_RESOURCES = 4096;
export const COORDINATION_MAX_EVENTS = 2048;

const LOCK_READ_MODES: ReadonlySet<LockMode> = new Set(["SHARED", "READ"]);
const LOCK_MODES: readonly LockMode[] = ["SHARED", "EXCLUSIVE", "READ", "WRITE"];

export type CoordinationTaskState =
  | "CREATED"
  | "QUEUED"
  | "ASSIGNED"
  | "CLAIMED"
  | "ACKNOWLEDGED"
  | "IN_PROGRESS"
  | "COMPLETED"
  | "FAILED"
  | "CANCELLED"
  | "UNKNOWN"
  | "RECONCILIATION_REQUIRED";

export const COORDINATION_TASK_TERMINAL: readonly CoordinationTaskState[] = ["COMPLETED", "FAILED", "CANCELLED"];
const TASK_STATES: readonly CoordinationTaskState[] = [
  "CREATED", "QUEUED", "ASSIGNED", "CLAIMED", "ACKNOWLEDGED", "IN_PROGRESS",
  "COMPLETED", "FAILED", "CANCELLED", "UNKNOWN", "RECONCILIATION_REQUIRED",
];

export type CoordinationLockStatus = "GRANTED" | "RELEASED" | "EXPIRED" | "REVOKED";

export interface CoordinationLockRecord {
  schema: typeof FEDERATION_COORDINATION_GRANT_SCHEMA;
  authority_node_id: string;
  authority_epoch: number;
  workspace_id: string;
  canonical_resource_id: string;
  lock_id: string;
  holder_node_id: string;
  holder_agent_id: string;
  task_id: string | null;
  mode: LockMode;
  fence: number;
  lease_generation: number;
  status: CoordinationLockStatus;
  acquired_at: string;
  expires_at: string;
  expires_at_ms: number;
  lease_duration_ms: number;
  enforcement: "advisory" | "enforced";
  fencing_note: string;
  enforcement_adapter_id: string | null;
  enforcement_contract_version: string | null;
  enforcement_identity: string | null;
  /** Authority signature over the stable grant/fence fields; required by enforced adapters. */
  token_signature?: string;
  renewals: number;
  status_changed_at: string;
  release_reason: string | null;
}

export interface CoordinationTaskAttempt {
  attempt_id: string;
  attempt_seq: number;
  claim_fence: number;
  node_id: string;
  agent_id: string;
  state: "ACTIVE" | "ACKNOWLEDGED" | "IN_PROGRESS" | "COMPLETED" | "FAILED" | "CANCELLED" | "EXPIRED" | "HANDED_OFF" | "UNKNOWN";
  claimed_at: string;
  claim_expires_at: string;
  claim_expires_at_ms: number;
  acknowledged_at: string | null;
  started_at: string | null;
  last_progress_at: string | null;
  progress_count: number;
  irreversible_started: boolean;
}

export interface CoordinationTaskRecord {
  task_id: string;
  workspace_id: string;
  title: string;
  description: string;
  irreversible: boolean;
  required_capability: string | null;
  state: CoordinationTaskState;
  version: number;
  created_by_node_id: string;
  created_by_agent_id: string | null;
  created_at: string;
  updated_at: string;
  assigned_node_id: string | null;
  assigned_agent_id: string | null;
  assignment_generation: number;
  attempt_seq: number;
  claim_fence_high_water: number;
  attempt: CoordinationTaskAttempt | null;
  last_attempt_id: string | null;
  handoff_count: number;
  reconciliation_required: boolean;
  unknown_reason: string | null;
  terminal_at: string | null;
  result: Record<string, unknown> | null;
}

export interface CoordinationTaskLock {
  lock_id: string;
  resource_id: string;
  fence: number;
}

export interface CoordinationRequestSeen {
  request_id: string;
  requester_node_id: string;
  action: CoordinationAction;
  request_seq: number;
  response: CoordinationResponse;
}

export interface CoordinationAuditEvent {
  seq: number;
  at: string;
  type: string;
  actor_node_id: string | null;
  detail: Record<string, unknown>;
}

export interface CoordinationLedger {
  schema: typeof FEDERATION_COORDINATION_LEDGER_SCHEMA;
  workspace_id: string;
  authority_node_id: string;
  authority_epoch: number;
  event_seq: number;
  last_observed_at_ms: number;
  fences: Record<string, { fence_high_water: number; lease_generation_high_water: number }>;
  locks: Record<string, CoordinationLockRecord>;
  tasks: Record<string, CoordinationTaskRecord>;
  request_high_water: Record<string, number>;
  seen_requests: CoordinationRequestSeen[];
  seen_operator_nonces: string[];
  events: CoordinationAuditEvent[];
}

/**
 * Operator-signed authority checkpoint used for safe bootstrap of a client
 * that has never observed an authority epoch/fence, and for continuity across
 * a client's checkpoint chain. The operator signature is the trust anchor;
 * without an externally supplied fresh checkpoint a brand-new client cannot
 * distinguish a rolled-back authority from a fresh one.
 */
export interface CoordinationCheckpoint {
  schema: typeof FEDERATION_COORDINATION_CHECKPOINT_SCHEMA;
  workspace_id: string;
  authority_node_id: string;
  authority_public_key: string;
  /** Stable authority identity rotation fields (optional; legacy unrotated). */
  authority_genesis_public_key?: string;
  authority_key_generation?: number;
  authority_rotation_chain?: NodeKeyRotation[];
  authority_epoch: number;
  checkpoint_seq: number;
  previous_checkpoint_hash: string | null;
  fence_high_water: Record<string, number>;
  lease_generation_high_water: Record<string, number>;
  task_claim_fence_high_water: Record<string, number>;
  clock_ms: number;
  issued_at: string;
  nonce: string;
  operator_id: string;
  operator_public_key: string;
  signature: string;
}

export interface CoordinationClientState {
  schema: typeof FEDERATION_COORDINATION_CACHE_SCHEMA;
  workspace_id: string;
  node_id: string;
  authority_node_id: string;
  next_request_seq: number;
  authority_epoch_high_water: number;
  fence_high_water: Record<string, number>;
  task_claim_fence_high_water: Record<string, number>;
  last_sync_at: string | null;
  /** Highest operator-signed checkpoint accepted; 0 for a pre-7.4 client. */
  checkpoint_seq_high_water?: number;
  checkpoint_hash?: string | null;
}

export interface CoordinationPaths {
  dir: string;
  authority: string;
  ledger: string;
  clientState: string;
  checkpoint: string;
  latch: string;
  enforcementRegistry: string;
}

export function coordinationPaths(stateRoot: string): CoordinationPaths {
  const dir = path.join(stateRoot, "federation", "coordination");
  return {
    dir,
    authority: path.join(dir, "authority.json"),
    ledger: path.join(dir, "authority-ledger.json"),
    clientState: path.join(dir, "client-state.json"),
    checkpoint: path.join(dir, "checkpoint.json"),
    latch: path.join(dir, "authority.latch"),
    enforcementRegistry: path.join(dir, "enforcement.json"),
  };
}

export interface CoordinationLatch {
  schema: "usb-mesh-coordination-latch/v1";
  workspace_id: string;
  latched_at: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function iso(nowMs: number): string {
  return new Date(nowMs).toISOString();
}

/**
 * Missing state is a fresh start; an existing but corrupt/truncated state file
 * is NEVER treated as missing. Resetting a cursor, fence or trust high-water to
 * zero would re-open replay/rollback paths, so it fails closed.
 */
function readJsonStateFile<T>(file: string, label: string): T | null {
  if (!fs.existsSync(file)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new FederationError("federation_state_corrupt", `${label} exists but is not valid JSON`);
  }
  if (!isRecord(parsed)) {
    throw new FederationError("federation_state_corrupt", `${label} is not a JSON object`);
  }
  return parsed as T;
}

function parseIso(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function isSafeToken(value: unknown, max = 200): value is string {
  return typeof value === "string"
    && value.length > 0
    && value.length <= max
    && !/[\u0000-\u001f\u007f]/.test(value);
}

/**
 * Canonical resource identity. This is the ONLY key the authority stores:
 * workspace + parser-normalized resource id. Node namespaces, `./` aliases,
 * absolute paths and traversal are not part of the key; absolute/traversal
 * forms are refused by the parser and `./`/duplicate-separator aliases map to
 * the same canonical id.
 */
export function canonicalCoordinationResource(input: unknown): string {
  let parsed: { resource_id: string };
  try {
    parsed = typeof input === "string" ? parseResourceId(input) : parseResourceInput(input);
  } catch (error) {
    const detail = error instanceof Error ? error.message : "invalid resource";
    throw new FederationError("federation_request_invalid", `resource: ${detail}`);
  }
  // Normalize Unicode so visually identical ids cannot create two fences.
  return parsed.resource_id.normalize("NFC");
}

export function coordinationResourceKey(workspaceId: string, canonicalResourceId: string): string {
  return `${workspaceId}\u0000${canonicalResourceId}`;
}

export function isCoordinationRequestId(value: unknown): value is string {
  return typeof value === "string" && FEDERATION_COORDINATION_REQUEST_ID_RE.test(value);
}

function isCoordinationAction(value: unknown): value is CoordinationAction {
  return typeof value === "string" && [
    "lock.acquire", "lock.renew", "lock.release", "lock.inspect", "lock.revoke",
    "task.create", "task.assign", "task.claim", "task.acknowledge", "task.progress",
    "task.renew", "task.complete", "task.fail", "task.cancel", "task.handoff",
    "task.reconcile", "task.inspect", "coordination.sync",
  ].includes(value);
}

export function coordinationRequestSigningPayload(request: Omit<CoordinationRequest, "signature"> | CoordinationRequest): Record<string, unknown> {
  return {
    schema: request.schema,
    request_id: request.request_id,
    request_seq: request.request_seq,
    workspace_id: request.workspace_id,
    authority_node_id: request.authority_node_id,
    requester_node_id: request.requester_node_id,
    action: request.action,
    payload: request.payload,
    ...(request.payload_e2e !== undefined ? { payload_e2e: request.payload_e2e } : {}),
    issued_at: request.issued_at,
    expires_at: request.expires_at,
    protocol_version: request.protocol_version,
  };
}

export function coordinationResponseSigningPayload(response: Omit<CoordinationResponse, "signature"> | CoordinationResponse): Record<string, unknown> {
  return {
    schema: response.schema,
    request_id: response.request_id,
    request_seq: response.request_seq,
    workspace_id: response.workspace_id,
    authority_node_id: response.authority_node_id,
    requester_node_id: response.requester_node_id,
    action: response.action,
    ok: response.ok,
    result: response.result,
    error: response.error,
    ...(response.result_e2e !== undefined ? { result_e2e: response.result_e2e } : {}),
    authority_epoch: response.authority_epoch,
    issued_at: response.issued_at,
    protocol_version: response.protocol_version,
  };
}

/** Stable grant fields signed by the authority for resource-adapter fence checks. */
export function fencingTokenSigningPayload(lock: CoordinationLockRecord): Record<string, unknown> {
  return {
    schema: lock.schema,
    authority_node_id: lock.authority_node_id,
    authority_epoch: lock.authority_epoch,
    workspace_id: lock.workspace_id,
    canonical_resource_id: lock.canonical_resource_id,
    lock_id: lock.lock_id,
    holder_node_id: lock.holder_node_id,
    holder_agent_id: lock.holder_agent_id,
    task_id: lock.task_id,
    mode: lock.mode,
    fence: lock.fence,
    lease_generation: lock.lease_generation,
    enforcement: lock.enforcement,
    enforcement_adapter_id: lock.enforcement_adapter_id,
    enforcement_contract_version: lock.enforcement_contract_version,
    enforcement_identity: lock.enforcement_identity,
    acquired_at: lock.acquired_at,
  };
}

export function signCoordinationRequest(
  input: Omit<CoordinationRequest, "signature">,
  identity: NodeIdentity,
): CoordinationRequest {
  const payload = coordinationRequestSigningPayload(input);
  return {
    ...input,
    signature: { alg: "Ed25519", key_id: identity.key_id, value: signNodePayload(payload, identity) },
  };
}

export interface CoordinationRequestVerification {
  ok: boolean;
  code: FederationErrorCode | null;
  detail: string;
  request?: CoordinationRequest;
}

export function validateCoordinationRequestShape(request: unknown, expected: {
  authorityNodeId?: string;
  workspaceId?: string;
} = {}): CoordinationRequestVerification {
  if (!isRecord(request)) return { ok: false, code: "federation_request_invalid", detail: "request must be an object" };
  if (request.schema !== FEDERATION_COORDINATION_REQUEST_SCHEMA) {
    return { ok: false, code: "federation_request_invalid", detail: "unknown coordination request schema" };
  }
  if (!isCoordinationRequestId(request.request_id)) {
    return { ok: false, code: "federation_request_invalid", detail: "request_id is invalid" };
  }
  if (!Number.isSafeInteger(request.request_seq) || (request.request_seq as number) < 1) {
    return { ok: false, code: "federation_request_invalid", detail: "request_seq must be a positive integer" };
  }
  if (typeof request.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(request.workspace_id)) {
    return { ok: false, code: "federation_request_invalid", detail: "workspace_id is invalid" };
  }
  if (typeof request.authority_node_id !== "string" || !request.authority_node_id.startsWith("usb-mesh-node:")) {
    return { ok: false, code: "federation_request_invalid", detail: "authority_node_id is invalid" };
  }
  if (typeof request.requester_node_id !== "string" || !request.requester_node_id.startsWith("usb-mesh-node:")) {
    return { ok: false, code: "federation_request_invalid", detail: "requester_node_id is invalid" };
  }
  if (!isCoordinationAction(request.action)) {
    return { ok: false, code: "federation_request_invalid", detail: "action is invalid" };
  }
  if (!isRecord(request.payload)) return { ok: false, code: "federation_request_invalid", detail: "payload must be an object" };
  if (request.payload_e2e !== undefined && !isRecord(request.payload_e2e)) {
    return { ok: false, code: "federation_request_invalid", detail: "payload_e2e must be an object" };
  }
  if (parseIso(request.issued_at) === null || parseIso(request.expires_at) === null) {
    return { ok: false, code: "federation_request_invalid", detail: "issued_at/expires_at must be ISO timestamps" };
  }
  if (request.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    return { ok: false, code: "federation_version_unsupported", detail: "coordination protocol version unsupported" };
  }
  if (!isRecord(request.signature) || request.signature.alg !== "Ed25519"
    || typeof request.signature.key_id !== "string" || typeof request.signature.value !== "string") {
    return { ok: false, code: "federation_request_invalid", detail: "signature is missing or malformed" };
  }
  if (expected.authorityNodeId !== undefined && request.authority_node_id !== expected.authorityNodeId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "request is addressed to another authority" };
  }
  if (expected.workspaceId !== undefined && request.workspace_id !== expected.workspaceId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "request is for another workspace" };
  }
  return { ok: true, code: null, detail: "", request: request as unknown as CoordinationRequest };
}

export function verifyCoordinationRequestSignature(
  request: CoordinationRequest,
  requesterPublicKey: string,
  requesterKeyring?: FederationKeyring | null,
): { ok: boolean; code: FederationErrorCode | null; detail: string } {
  try {
    if (requesterKeyring) {
      if (requesterKeyring.node_id !== request.requester_node_id) {
        return { ok: false, code: "federation_signature_invalid", detail: "request keyring is for another requester" };
      }
      const key = requesterKeyring.keys.find((entry) => entry.key_id === request.signature.key_id);
      if (!key) {
        return { ok: false, code: "federation_key_retired", detail: "request signing key is unknown or retired" };
      }
      if (!verifyNodePayload(coordinationRequestSigningPayload(request), request.signature.value, key.public_key)) {
        return { ok: false, code: "federation_signature_invalid", detail: "request signature is invalid" };
      }
      return { ok: true, code: null, detail: "" };
    }
    const derived = nodeIdFromPublicKeyB64(requesterPublicKey);
    if (derived.node_id !== request.requester_node_id || derived.key_id !== request.signature.key_id) {
      return { ok: false, code: "federation_signature_invalid", detail: "request signer does not derive to requester_node_id" };
    }
    if (!verifyNodePayload(coordinationRequestSigningPayload(request), request.signature.value, requesterPublicKey)) {
      return { ok: false, code: "federation_signature_invalid", detail: "request signature is invalid" };
    }
    return { ok: true, code: null, detail: "" };
  } catch {
    return { ok: false, code: "federation_signature_invalid", detail: "request signature could not be verified" };
  }
}

export function signCoordinationResponse(
  input: Omit<CoordinationResponse, "signature">,
  identity: NodeIdentity,
): CoordinationResponse {
  return {
    ...input,
    signature: {
      alg: "Ed25519",
      key_id: identity.key_id,
      value: signNodePayload(coordinationResponseSigningPayload(input), identity),
    },
  };
}

export function verifyCoordinationResponse(
  response: unknown,
  expected: {
    authorityPublicKey: string;
    authorityNodeId: string;
    workspaceId: string;
    requesterNodeId: string;
    requestId: string;
    requestSeq: number;
    action: CoordinationAction;
    /** Current-only authority keys for a rotated stable authority node. */
    authorityKeyring?: FederationKeyring;
  },
): { ok: boolean; code: FederationErrorCode | null; detail: string; response?: CoordinationResponse } {
  if (!isRecord(response) || response.schema !== FEDERATION_COORDINATION_RESPONSE_SCHEMA) {
    return { ok: false, code: "federation_request_invalid", detail: "unknown coordination response schema" };
  }
  if (response.workspace_id !== expected.workspaceId
    || response.authority_node_id !== expected.authorityNodeId
    || response.requester_node_id !== expected.requesterNodeId
    || response.request_id !== expected.requestId
    || response.request_seq !== expected.requestSeq
    || response.action !== expected.action
    || response.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "response is not bound to this request" };
  }
  if (!Number.isSafeInteger(response.authority_epoch) || (response.authority_epoch as number) < 0) {
    return { ok: false, code: "federation_request_invalid", detail: "response authority_epoch is invalid" };
  }
  if (!isRecord(response.signature) || response.signature.alg !== "Ed25519"
    || typeof response.signature.value !== "string" || typeof response.signature.key_id !== "string") {
    return { ok: false, code: "federation_signature_invalid", detail: "response signature is missing" };
  }
  try {
    if (expected.authorityKeyring) {
      const responseSignature = response.signature as { key_id: string; value: string };
      if (expected.authorityKeyring.node_id !== expected.authorityNodeId) {
        return { ok: false, code: "federation_signature_invalid", detail: "response authority keyring is for another node" };
      }
      const key = expected.authorityKeyring.keys.find((entry) => entry.key_id === responseSignature.key_id);
      if (!key) {
        return { ok: false, code: "federation_key_retired", detail: "response signing key is not the current authority key" };
      }
      if (!verifyNodePayload(coordinationResponseSigningPayload(response as unknown as CoordinationResponse), responseSignature.value, key.public_key)) {
        return { ok: false, code: "federation_signature_invalid", detail: "response signature is invalid" };
      }
    } else {
      const derived = nodeIdFromPublicKeyB64(expected.authorityPublicKey);
      if (derived.node_id !== expected.authorityNodeId || derived.key_id !== response.signature.key_id) {
        return { ok: false, code: "federation_signature_invalid", detail: "response signer is not the designated authority" };
      }
      if (!verifyNodePayload(coordinationResponseSigningPayload(response as unknown as CoordinationResponse), response.signature.value, expected.authorityPublicKey)) {
        return { ok: false, code: "federation_signature_invalid", detail: "response signature is invalid" };
      }
    }
  } catch {
    return { ok: false, code: "federation_signature_invalid", detail: "response signature could not be verified" };
  }
  return { ok: true, code: null, detail: "", response: response as unknown as CoordinationResponse };
}

/* ------------------------------------------------------------------ */
/* Operator-signed authority designation and destructive-action scope  */
/* ------------------------------------------------------------------ */

export function coordinationAuthoritySigningPayload(designation: Omit<CoordinationAuthorityDesignation, "signature"> | CoordinationAuthorityDesignation): Record<string, unknown> {
  return {
    schema: designation.schema,
    workspace_id: designation.workspace_id,
    authority_node_id: designation.authority_node_id,
    authority_public_key: designation.authority_public_key,
    epoch: designation.epoch,
    generation: designation.generation,
    issued_at: designation.issued_at,
    expires_at: designation.expires_at,
    nonce: designation.nonce,
    operator_id: designation.operator_id,
    operator_public_key: designation.operator_public_key,
    ...(designation.authority_e2e_public_key !== undefined
      ? { authority_e2e_public_key: designation.authority_e2e_public_key } : {}),
    ...(designation.authority_e2e_key_id !== undefined
      ? { authority_e2e_key_id: designation.authority_e2e_key_id } : {}),
    ...(designation.authority_genesis_public_key !== undefined
      ? { authority_genesis_public_key: designation.authority_genesis_public_key } : {}),
    ...(designation.authority_key_generation !== undefined
      ? { authority_key_generation: designation.authority_key_generation } : {}),
    ...(designation.authority_rotation_chain !== undefined
      ? { authority_rotation_chain: designation.authority_rotation_chain } : {}),
    ...(designation.previous_epoch !== undefined ? { previous_epoch: designation.previous_epoch } : {}),
    ...(designation.previous_authority_node_id !== undefined
      ? { previous_authority_node_id: designation.previous_authority_node_id } : {}),
    ...(designation.previous_authority_public_key !== undefined
      ? { previous_authority_public_key: designation.previous_authority_public_key } : {}),
  };
}

/** Current-only keyring for authority response verification (no old-key grace). */
export function authorityCurrentKeyring(designation: CoordinationAuthorityDesignation): FederationKeyring {
  return {
    node_id: designation.authority_node_id,
    keys: [{
      key_id: nodeIdFromPublicKeyB64(designation.authority_public_key).key_id,
      public_key: designation.authority_public_key,
    }],
  };
}

function verifyAuthorityKeyBinding(
  input: {
    authority_node_id: string;
    authority_public_key: string;
    authority_genesis_public_key?: unknown;
    authority_key_generation?: unknown;
    authority_rotation_chain?: unknown;
  },
  options: {
    workspaceId?: string;
    isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
    invalidCode: FederationErrorCode;
  },
): { ok: true } | { ok: false; code: FederationErrorCode; detail: string } {
  const hasRotation = input.authority_rotation_chain !== undefined
    || input.authority_genesis_public_key !== undefined
    || input.authority_key_generation !== undefined;
  if (!hasRotation) {
    try {
      const derived = nodeIdFromPublicKeyB64(input.authority_public_key);
      if (derived.node_id !== input.authority_node_id) {
        return { ok: false, code: options.invalidCode, detail: "authority public key does not derive to authority_node_id" };
      }
    } catch {
      return { ok: false, code: options.invalidCode, detail: "authority public key is invalid" };
    }
    return { ok: true };
  }
  const generation = input.authority_key_generation;
  const chain = input.authority_rotation_chain;
  if (typeof input.authority_genesis_public_key !== "string"
    || !Number.isSafeInteger(generation) || (generation as number) < 0
    || !Array.isArray(chain) || chain.length !== generation) {
    return { ok: false, code: options.invalidCode, detail: "authority rotation fields are missing or inconsistent" };
  }
  const verified = verifyNodeKeyRotationChain(chain, {
    genesisPublicKey: input.authority_genesis_public_key,
    expectedNodeId: input.authority_node_id,
    expectedWorkspaceId: options.workspaceId,
    isOperatorAuthorized: options.isOperatorAuthorized,
  });
  if (!verified.ok) {
    return {
      ok: false,
      code: verified.code ?? options.invalidCode,
      detail: verified.detail,
    };
  }
  if (verified.current_public_key !== input.authority_public_key
    || verified.generation !== generation) {
    return {
      ok: false,
      code: options.invalidCode,
      detail: "authority public key is not the verified rotation chain head",
    };
  }
  return { ok: true };
}

export function createCoordinationAuthorityDesignation(options: {
  operator: OperatorIdentity;
  workspaceId: string;
  authorityNodeId: string;
  authorityPublicKey: string;
  epoch: number;
  generation?: number;
  now?: number;
  ttlMs?: number;
  nonce?: string;
  authorityE2ePublicKey?: string;
  authorityE2eKeyId?: string;
  authorityGenesisPublicKey?: string;
  authorityKeyGeneration?: number;
  authorityRotationChain?: NodeKeyRotation[];
  previousEpoch?: number;
  previousAuthorityNodeId?: string;
  previousAuthorityPublicKey?: string;
}): CoordinationAuthorityDesignation {
  const now = options.now ?? Date.now();
  if ((options.authorityE2ePublicKey === undefined) !== (options.authorityE2eKeyId === undefined)) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "authority E2E public key and key id must be paired");
  }
  if (options.authorityE2ePublicKey !== undefined
    && coordinationE2eKeyId(options.authorityE2ePublicKey) !== options.authorityE2eKeyId) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "authority E2E key id does not derive from its public key");
  }
  const ttl = Math.min(
    Math.max(options.ttlMs ?? FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_TTL_MS, 1_000),
    FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_TTL_MS,
  );
  const unsigned: Omit<CoordinationAuthorityDesignation, "signature"> = {
    schema: FEDERATION_COORDINATION_AUTHORITY_SCHEMA,
    workspace_id: options.workspaceId,
    authority_node_id: options.authorityNodeId,
    authority_public_key: options.authorityPublicKey,
    epoch: options.epoch,
    generation: options.generation ?? 1,
    issued_at: iso(now),
    expires_at: iso(now + ttl),
    nonce: options.nonce ?? `authn_${ulid(now)}`,
    operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
    ...(options.authorityE2ePublicKey !== undefined
      ? { authority_e2e_public_key: options.authorityE2ePublicKey, authority_e2e_key_id: options.authorityE2eKeyId } : {}),
    ...(options.authorityGenesisPublicKey !== undefined
      ? { authority_genesis_public_key: options.authorityGenesisPublicKey } : {}),
    ...(options.authorityKeyGeneration !== undefined
      ? { authority_key_generation: options.authorityKeyGeneration } : {}),
    ...(options.authorityRotationChain !== undefined
      ? { authority_rotation_chain: options.authorityRotationChain } : {}),
    ...(options.previousEpoch !== undefined ? { previous_epoch: options.previousEpoch } : {}),
    ...(options.previousAuthorityNodeId !== undefined
      ? { previous_authority_node_id: options.previousAuthorityNodeId } : {}),
    ...(options.previousAuthorityPublicKey !== undefined
      ? { previous_authority_public_key: options.previousAuthorityPublicKey } : {}),
  };
  return {
    ...unsigned,
    signature: signNodePayload(coordinationAuthoritySigningPayload(unsigned), options.operator as unknown as NodeIdentity),
  };
}

export function verifyCoordinationAuthorityDesignation(
  designation: unknown,
  options: {
    now?: number;
    expectedWorkspaceId?: string;
    expectedAuthorityNodeId?: string;
    isOperatorAuthorized?: (publicKey: string) => boolean;
    maxAgeMs?: number;
  } = {},
): { ok: boolean; code: FederationErrorCode | null; detail: string; designation?: CoordinationAuthorityDesignation } {
  if (!isRecord(designation) || designation.schema !== FEDERATION_COORDINATION_AUTHORITY_SCHEMA) {
    return { ok: false, code: "federation_request_invalid", detail: "unknown authority designation schema" };
  }
  if (typeof designation.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(designation.workspace_id)
    || typeof designation.authority_node_id !== "string"
    || typeof designation.authority_public_key !== "string"
    || !Number.isSafeInteger(designation.epoch) || (designation.epoch as number) < 0
    || !Number.isSafeInteger(designation.generation) || (designation.generation as number) < 1
    || typeof designation.operator_id !== "string" || typeof designation.operator_public_key !== "string"
    || typeof designation.signature !== "string") {
    return { ok: false, code: "federation_request_invalid", detail: "authority designation fields are invalid" };
  }
  const hasE2ePublicKey = designation.authority_e2e_public_key !== undefined;
  const hasE2eKeyId = designation.authority_e2e_key_id !== undefined;
  if (hasE2ePublicKey !== hasE2eKeyId) {
    return { ok: false, code: "federation_coordination_e2e_key_mismatch", detail: "authority designation E2E public key and key id must be paired" };
  }
  if (hasE2ePublicKey) {
    try {
      if (typeof designation.authority_e2e_public_key !== "string"
        || typeof designation.authority_e2e_key_id !== "string"
        || coordinationE2eKeyId(designation.authority_e2e_public_key) !== designation.authority_e2e_key_id) {
        return { ok: false, code: "federation_coordination_e2e_key_mismatch", detail: "authority designation E2E key id does not derive from its public key" };
      }
    } catch {
      return { ok: false, code: "federation_coordination_e2e_key_mismatch", detail: "authority designation E2E public key is invalid" };
    }
  }
  const now = options.now ?? Date.now();
  const issued = parseIso(designation.issued_at);
  const expires = parseIso(designation.expires_at);
  if (issued === null || expires === null || expires <= issued) {
    return { ok: false, code: "federation_request_invalid", detail: "authority designation timestamps are invalid" };
  }
  const maxAge = options.maxAgeMs ?? FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_AGE_MS;
  if (issued > now + FEDERATION_CLOCK_SKEW_MS) {
    return { ok: false, code: "federation_request_invalid", detail: "authority designation is issued in the future" };
  }
  if (now - issued > maxAge) {
    return { ok: false, code: "federation_request_expired", detail: "authority designation is too old" };
  }
  if (expires < now) {
    return { ok: false, code: "federation_request_expired", detail: "authority designation expired" };
  }
  if (options.expectedWorkspaceId && designation.workspace_id !== options.expectedWorkspaceId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "authority designation is for another workspace" };
  }
  if (options.expectedAuthorityNodeId && designation.authority_node_id !== options.expectedAuthorityNodeId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "authority designation names another authority" };
  }
  try {
    const operatorDerived = operatorIdFromPublicKeyB64(designation.operator_public_key);
    if (operatorDerived.operator_id !== designation.operator_id) {
      return { ok: false, code: "federation_operator_signature_invalid", detail: "operator id does not derive from the operator key" };
    }
    if (!verifyOperatorPayload(coordinationAuthoritySigningPayload(designation as unknown as CoordinationAuthorityDesignation), designation.signature, designation.operator_public_key)) {
      return { ok: false, code: "federation_operator_signature_invalid", detail: "authority designation operator signature is invalid" };
    }
  } catch {
    return { ok: false, code: "federation_operator_signature_invalid", detail: "authority designation keys are invalid" };
  }
  const binding = verifyAuthorityKeyBinding({
    authority_node_id: designation.authority_node_id,
    authority_public_key: designation.authority_public_key,
    authority_genesis_public_key: designation.authority_genesis_public_key,
    authority_key_generation: designation.authority_key_generation,
    authority_rotation_chain: designation.authority_rotation_chain,
  }, {
    workspaceId: designation.workspace_id,
    isOperatorAuthorized: options.isOperatorAuthorized,
    invalidCode: "federation_node_key_invalid",
  });
  if (!binding.ok) return { ok: false, code: binding.code, detail: binding.detail };
  const hasPrevious = designation.previous_epoch !== undefined
    || designation.previous_authority_node_id !== undefined
    || designation.previous_authority_public_key !== undefined;
  const hasRotation = designation.authority_rotation_chain !== undefined;
  if (hasPrevious) {
    if (!Number.isSafeInteger(designation.previous_epoch) || (designation.previous_epoch as number) < 0
      || (designation.previous_epoch as number) >= (designation.epoch as number)
      || typeof designation.previous_authority_node_id !== "string"
      || !/^usb-mesh-node:[A-Z2-7]{52}$/.test(designation.previous_authority_node_id)
      || typeof designation.previous_authority_public_key !== "string") {
      return { ok: false, code: "federation_request_invalid", detail: "authority designation previous epoch/node/key is invalid" };
    }
    const previousNodeId = designation.previous_authority_node_id;
    try {
      if (nodeIdFromPublicKeyB64(designation.previous_authority_public_key).node_id !== previousNodeId) {
        return { ok: false, code: "federation_request_invalid", detail: "previous authority key does not derive to previous_authority_node_id" };
      }
    } catch {
      return { ok: false, code: "federation_request_invalid", detail: "previous authority key is invalid" };
    }
    if (hasRotation) {
      const chain = designation.authority_rotation_chain as NodeKeyRotation[];
      if (chain.length > 0 && previousNodeId === designation.authority_node_id
        && chain[chain.length - 1].old_public_key !== designation.previous_authority_public_key) {
        return { ok: false, code: "federation_request_invalid", detail: "authority previous key does not match the rotation chain" };
      }
    } else if (previousNodeId === designation.authority_node_id
      && designation.previous_authority_public_key !== designation.authority_public_key) {
      return { ok: false, code: "federation_request_invalid", detail: "unrotated same-authority previous key must equal the current key" };
    }
  }
  if (options.isOperatorAuthorized && !options.isOperatorAuthorized(designation.operator_public_key)) {
    return { ok: false, code: "federation_operator_not_authorized", detail: "authority designation operator is not pinned for this workspace" };
  }
  return { ok: true, code: null, detail: "", designation: designation as unknown as CoordinationAuthorityDesignation };
}

export function coordinationOperatorScopePayload(scope: CoordinationOperatorScope): Record<string, unknown> {
  return {
    type: "federation.coordination_operator_scope",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    scope,
  };
}

export function createCoordinationOperatorAuthorization(options: {
  operator: OperatorIdentity;
  workspaceId: string;
  authorityNodeId: string;
  action: CoordinationOperatorScope["action"];
  targetId: string;
  requestId: string;
  now?: number;
  ttlMs?: number;
  nonce?: string;
}): CoordinationOperatorAuthorization {
  const now = options.now ?? Date.now();
  const ttl = Math.min(
    Math.max(options.ttlMs ?? 60_000, 1_000),
    FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_TTL_MS,
  );
  const scope: CoordinationOperatorScope = {
    schema: FEDERATION_COORDINATION_OPERATOR_SCOPE_SCHEMA,
    workspace_id: options.workspaceId,
    authority_node_id: options.authorityNodeId,
    action: options.action,
    target_id: options.targetId,
    request_id: options.requestId,
    issued_at: iso(now),
    expires_at: iso(now + ttl),
    nonce: options.nonce ?? `cnonce_${ulid(now)}`,
  };
  return {
    scope,
    operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
    signature: signNodePayload(coordinationOperatorScopePayload(scope), options.operator as unknown as NodeIdentity),
  };
}

export function verifyCoordinationOperatorAuthorization(
  authorization: unknown,
  expected: {
    workspaceId: string;
    authorityNodeId: string;
    action: CoordinationOperatorScope["action"];
    targetId: string;
    requestId: string;
    now: number;
  },
): { ok: boolean; code: FederationErrorCode | null; detail: string; authorization?: CoordinationOperatorAuthorization } {
  if (!isRecord(authorization) || !isRecord(authorization.scope)) {
    return { ok: false, code: "federation_operator_signature_required", detail: "operator authorization is required" };
  }
  const scope = authorization.scope as unknown as CoordinationOperatorScope;
  if (scope.schema !== FEDERATION_COORDINATION_OPERATOR_SCOPE_SCHEMA
    || scope.workspace_id !== expected.workspaceId
    || scope.authority_node_id !== expected.authorityNodeId
    || scope.action !== expected.action
    || scope.target_id !== expected.targetId
    || scope.request_id !== expected.requestId
    || typeof authorization.operator_id !== "string"
    || typeof authorization.operator_public_key !== "string"
    || typeof authorization.signature !== "string") {
    return { ok: false, code: "federation_operator_scope_invalid", detail: "operator scope does not bind this request/action/target" };
  }
  const issued = parseIso(scope.issued_at);
  const expires = parseIso(scope.expires_at);
  if (issued === null || expires === null || expires <= issued) {
    return { ok: false, code: "federation_operator_scope_invalid", detail: "operator scope timestamps are invalid" };
  }
  if (expires - issued > FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_TTL_MS) {
    return { ok: false, code: "federation_operator_scope_invalid", detail: "operator scope TTL is too long" };
  }
  if (issued > expected.now + FEDERATION_CLOCK_SKEW_MS) {
    return { ok: false, code: "federation_operator_scope_invalid", detail: "operator scope is issued in the future" };
  }
  if (expected.now - issued > FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_AGE_MS) {
    return { ok: false, code: "federation_operator_scope_invalid", detail: "operator scope is too old" };
  }
  if (expires < expected.now) {
    return { ok: false, code: "federation_operator_scope_invalid", detail: "operator scope is expired" };
  }
  try {
    const derived = operatorIdFromPublicKeyB64(authorization.operator_public_key);
    if (derived.operator_id !== authorization.operator_id) {
      return { ok: false, code: "federation_operator_signature_invalid", detail: "operator id does not derive from the operator key" };
    }
    if (!verifyOperatorPayload(coordinationOperatorScopePayload(scope), authorization.signature, authorization.operator_public_key)) {
      return { ok: false, code: "federation_operator_signature_invalid", detail: "operator scope signature is invalid" };
    }
  } catch {
    return { ok: false, code: "federation_operator_signature_invalid", detail: "operator scope keys are invalid" };
  }
  return { ok: true, code: null, detail: "", authorization: authorization as unknown as CoordinationOperatorAuthorization };
}

/* ------------------------------------------------------------------ */
/* Operator-signed checkpoints and bootstrap                           */
/* ------------------------------------------------------------------ */

export function coordinationCheckpointSigningPayload(
  checkpoint: Omit<CoordinationCheckpoint, "signature"> | CoordinationCheckpoint,
): Record<string, unknown> {
  return {
    schema: checkpoint.schema,
    workspace_id: checkpoint.workspace_id,
    authority_node_id: checkpoint.authority_node_id,
    authority_public_key: checkpoint.authority_public_key,
    authority_epoch: checkpoint.authority_epoch,
    checkpoint_seq: checkpoint.checkpoint_seq,
    previous_checkpoint_hash: checkpoint.previous_checkpoint_hash,
    fence_high_water: checkpoint.fence_high_water,
    lease_generation_high_water: checkpoint.lease_generation_high_water,
    task_claim_fence_high_water: checkpoint.task_claim_fence_high_water,
    clock_ms: checkpoint.clock_ms,
    issued_at: checkpoint.issued_at,
    nonce: checkpoint.nonce,
    operator_id: checkpoint.operator_id,
    operator_public_key: checkpoint.operator_public_key,
    ...(checkpoint.authority_genesis_public_key !== undefined
      ? { authority_genesis_public_key: checkpoint.authority_genesis_public_key } : {}),
    ...(checkpoint.authority_key_generation !== undefined
      ? { authority_key_generation: checkpoint.authority_key_generation } : {}),
    ...(checkpoint.authority_rotation_chain !== undefined
      ? { authority_rotation_chain: checkpoint.authority_rotation_chain } : {}),
  };
}

/** Hash of the complete signed checkpoint, used as the next checkpoint's link. */
export function coordinationCheckpointHash(checkpoint: CoordinationCheckpoint): string {
  return `sha256:${sha256Hex(canonicalJson(checkpoint))}`;
}

function checkpointFenceMap(
  source: Record<string, { fence_high_water?: unknown; lease_generation_high_water?: unknown }>,
): { fences: Record<string, number>; leaseGenerations: Record<string, number> } {
  const fences: Record<string, number> = {};
  const leaseGenerations: Record<string, number> = {};
  for (const [resource, value] of Object.entries(source)) {
    if (!value || typeof value !== "object") continue;
    if (typeof value.fence_high_water === "number" && Number.isSafeInteger(value.fence_high_water) && value.fence_high_water >= 0) {
      fences[resource] = value.fence_high_water;
    }
    if (typeof value.lease_generation_high_water === "number" && Number.isSafeInteger(value.lease_generation_high_water) && value.lease_generation_high_water >= 0) {
      leaseGenerations[resource] = value.lease_generation_high_water;
    }
  }
  return { fences, leaseGenerations };
}

/**
 * Sign a snapshot of the authority's durable fence/epoch state. The caller
 * must already be on the designated authority node and hold the workspace
 * operator key. A checkpoint is intentionally NOT minted automatically: the
 * operator is the external trust anchor for a brand-new client.
 */
export function createCoordinationCheckpointFromLedger(options: {
  ledger: CoordinationLedger;
  authorityPublicKey: string;
  authorityEpoch?: number;
  authorityGenesisPublicKey?: string;
  authorityKeyGeneration?: number;
  authorityRotationChain?: NodeKeyRotation[];
  operator: OperatorIdentity;
  checkpointSeq: number;
  previousCheckpointHash: string | null;
  now?: number;
  nonce?: string;
}): CoordinationCheckpoint {
  const ledger = options.ledger;
  if (ledger.schema !== FEDERATION_COORDINATION_LEDGER_SCHEMA) {
    throw new FederationError("federation_authority_checkpoint_invalid", "authority ledger schema is invalid");
  }
  if (!Number.isSafeInteger(options.checkpointSeq) || options.checkpointSeq < 1) {
    throw new FederationError("federation_authority_checkpoint_invalid", "checkpoint_seq must be positive");
  }
  if (options.previousCheckpointHash !== null
    && !/^sha256:[a-f0-9]{64}$/.test(options.previousCheckpointHash)) {
    throw new FederationError("federation_authority_checkpoint_invalid", "previous_checkpoint_hash is invalid");
  }
  const { fences, leaseGenerations } = checkpointFenceMap(ledger.fences);
  const taskClaims: Record<string, number> = {};
  for (const task of Object.values(ledger.tasks)) {
    if (task.claim_fence_high_water > 0) taskClaims[task.task_id] = task.claim_fence_high_water;
  }
  const now = options.now ?? Date.now();
  const unsigned: Omit<CoordinationCheckpoint, "signature"> = {
    schema: FEDERATION_COORDINATION_CHECKPOINT_SCHEMA,
    workspace_id: ledger.workspace_id,
    authority_node_id: ledger.authority_node_id,
    authority_public_key: options.authorityPublicKey,
    ...(options.authorityGenesisPublicKey !== undefined
      ? { authority_genesis_public_key: options.authorityGenesisPublicKey } : {}),
    ...(options.authorityKeyGeneration !== undefined
      ? { authority_key_generation: options.authorityKeyGeneration } : {}),
    ...(options.authorityRotationChain !== undefined
      ? { authority_rotation_chain: options.authorityRotationChain } : {}),
    authority_epoch: options.authorityEpoch ?? ledger.authority_epoch,
    checkpoint_seq: options.checkpointSeq,
    previous_checkpoint_hash: options.previousCheckpointHash,
    fence_high_water: fences,
    lease_generation_high_water: leaseGenerations,
    task_claim_fence_high_water: taskClaims,
    clock_ms: ledger.last_observed_at_ms,
    issued_at: iso(now),
    nonce: options.nonce ?? `cp_${ulid(now)}`,
    operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
  };
  return {
    ...unsigned,
    signature: signOperatorPayload(coordinationCheckpointSigningPayload(unsigned), options.operator),
  };
}

export function verifyCoordinationCheckpoint(
  checkpoint: unknown,
  options: {
    expectedWorkspaceId?: string;
    expectedAuthorityNodeId?: string;
    expectedAuthorityPublicKey?: string;
    expectedAuthorityEpoch?: number;
    expectedAuthorityGenesisPublicKey?: string;
    expectedAuthorityKeyGeneration?: number;
    expectedAuthorityRotationChain?: NodeKeyRotation[];
    isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
  } = {},
): { ok: boolean; code: FederationErrorCode | null; detail: string; checkpoint?: CoordinationCheckpoint } {
  if (!isRecord(checkpoint) || checkpoint.schema !== FEDERATION_COORDINATION_CHECKPOINT_SCHEMA) {
    return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "unknown checkpoint schema" };
  }
  if (typeof checkpoint.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(checkpoint.workspace_id)
    || typeof checkpoint.authority_node_id !== "string"
    || typeof checkpoint.authority_public_key !== "string"
    || !Number.isSafeInteger(checkpoint.authority_epoch) || (checkpoint.authority_epoch as number) < 0
    || !Number.isSafeInteger(checkpoint.checkpoint_seq) || (checkpoint.checkpoint_seq as number) < 1
    || !(checkpoint.previous_checkpoint_hash === null
      || (typeof checkpoint.previous_checkpoint_hash === "string" && /^sha256:[a-f0-9]{64}$/.test(checkpoint.previous_checkpoint_hash)))
    || !isRecord(checkpoint.fence_high_water)
    || !isRecord(checkpoint.lease_generation_high_water)
    || !isRecord(checkpoint.task_claim_fence_high_water)
    || typeof checkpoint.clock_ms !== "number" || !Number.isFinite(checkpoint.clock_ms)
    || typeof checkpoint.issued_at !== "string"
    || typeof checkpoint.nonce !== "string"
    || typeof checkpoint.operator_id !== "string"
    || typeof checkpoint.operator_public_key !== "string"
    || typeof checkpoint.signature !== "string") {
    return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint fields are invalid" };
  }
  for (const map of [checkpoint.fence_high_water, checkpoint.lease_generation_high_water, checkpoint.task_claim_fence_high_water]) {
    for (const value of Object.values(map)) {
      if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
        return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint high-water map is invalid" };
      }
    }
  }
  if (parseIso(checkpoint.issued_at) === null) {
    return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint issued_at is invalid" };
  }
  if (options.expectedWorkspaceId && checkpoint.workspace_id !== options.expectedWorkspaceId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "checkpoint is for another workspace" };
  }
  if (options.expectedAuthorityNodeId && checkpoint.authority_node_id !== options.expectedAuthorityNodeId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "checkpoint names another authority" };
  }
  if (options.expectedAuthorityPublicKey && checkpoint.authority_public_key !== options.expectedAuthorityPublicKey) {
    return { ok: false, code: "federation_operator_scope_invalid", detail: "checkpoint authority key differs from the designation" };
  }
  if (options.expectedAuthorityEpoch !== undefined && checkpoint.authority_epoch !== options.expectedAuthorityEpoch) {
    return { ok: false, code: "federation_authority_epoch_mismatch", detail: "checkpoint authority epoch differs from the designation" };
  }
  const binding = verifyAuthorityKeyBinding({
    authority_node_id: checkpoint.authority_node_id,
    authority_public_key: checkpoint.authority_public_key,
    authority_genesis_public_key: checkpoint.authority_genesis_public_key,
    authority_key_generation: checkpoint.authority_key_generation,
    authority_rotation_chain: checkpoint.authority_rotation_chain,
  }, {
    workspaceId: checkpoint.workspace_id,
    isOperatorAuthorized: options.isOperatorAuthorized,
    invalidCode: "federation_authority_checkpoint_invalid",
  });
  if (!binding.ok) return { ok: false, code: binding.code, detail: binding.detail };
  if (options.expectedAuthorityGenesisPublicKey !== undefined
    && checkpoint.authority_genesis_public_key !== options.expectedAuthorityGenesisPublicKey) {
    return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint authority genesis key differs from the designation" };
  }
  if (options.expectedAuthorityKeyGeneration !== undefined
    && checkpoint.authority_key_generation !== options.expectedAuthorityKeyGeneration) {
    return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint authority key generation differs from the designation" };
  }
  if (options.expectedAuthorityRotationChain !== undefined
    && canonicalJson(checkpoint.authority_rotation_chain ?? []) !== canonicalJson(options.expectedAuthorityRotationChain)) {
    return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint authority rotation chain differs from the designation" };
  }
  try {
    const operator = operatorIdFromPublicKeyB64(checkpoint.operator_public_key as string);
    if (operator.operator_id !== checkpoint.operator_id) {
      return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint operator id does not derive from its key" };
    }
    if (!verifyOperatorPayload(
      coordinationCheckpointSigningPayload(checkpoint as unknown as CoordinationCheckpoint),
      checkpoint.signature as string,
      checkpoint.operator_public_key as string,
    )) {
      return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint operator signature is invalid" };
    }
  } catch {
    return { ok: false, code: "federation_authority_checkpoint_invalid", detail: "checkpoint keys are invalid" };
  }
  if (options.isOperatorAuthorized && !options.isOperatorAuthorized(checkpoint.operator_public_key as string)) {
    return { ok: false, code: "federation_operator_not_authorized", detail: "checkpoint operator key is not pinned for this workspace" };
  }
  return {
    ok: true,
    code: null,
    detail: "",
    checkpoint: checkpoint as unknown as CoordinationCheckpoint,
  };
}

export function writeCoordinationCheckpointConfig(stateRoot: string, checkpoint: CoordinationCheckpoint): string {
  const paths = coordinationPaths(stateRoot);
  ensureDir0700(paths.dir);
  atomicWriteFile0600(paths.checkpoint, `${JSON.stringify(checkpoint, null, 2)}\n`);
  return paths.checkpoint;
}

export function readCoordinationCheckpointConfig(stateRoot: string): unknown | null {
  return readJsonStateFile<unknown>(coordinationPaths(stateRoot).checkpoint, "authority checkpoint");
}

export function coordinationEnforcementRegistrySigningPayload(
  registry: Omit<CoordinationEnforcementRegistry, "signature"> | CoordinationEnforcementRegistry,
): Record<string, unknown> {
  return {
    schema: registry.schema,
    workspace_id: registry.workspace_id,
    authority_node_id: registry.authority_node_id,
    entries: registry.entries,
    issued_at: registry.issued_at,
    nonce: registry.nonce,
    operator_id: registry.operator_id,
    operator_public_key: registry.operator_public_key,
  };
}

export function createCoordinationEnforcementRegistry(options: {
  operator: OperatorIdentity;
  workspaceId: string;
  authorityNodeId: string;
  entries: CoordinationEnforcementRegistryEntry[];
  now?: number;
  nonce?: string;
}): CoordinationEnforcementRegistry {
  if (!FEDERATION_WORKSPACE_RE.test(options.workspaceId)) {
    throw new FederationError("federation_enforcement_registry_invalid", "workspace id is invalid");
  }
  const entries: CoordinationEnforcementRegistryEntry[] = [];
  const seen = new Set<string>();
  for (const entry of options.entries) {
    const resource = canonicalCoordinationResource(entry.canonical_resource_id);
    if (seen.has(resource)) {
      throw new FederationError("federation_enforcement_registry_invalid", "duplicate enforcement registry resource");
    }
    if (!isSafeToken(entry.adapter_id, 120) || !isSafeToken(entry.contract_version, 120)
      || !isSafeToken(entry.canonical_identity, 300)) {
      throw new FederationError("federation_enforcement_registry_invalid", "enforcement registry entry fields are invalid");
    }
    seen.add(resource);
    entries.push({
      canonical_resource_id: resource,
      adapter_id: entry.adapter_id,
      contract_version: entry.contract_version,
      canonical_identity: entry.canonical_identity,
    });
  }
  entries.sort((a, b) => a.canonical_resource_id.localeCompare(b.canonical_resource_id));
  const now = options.now ?? Date.now();
  const unsigned: Omit<CoordinationEnforcementRegistry, "signature"> = {
    schema: FEDERATION_COORDINATION_ENFORCEMENT_REGISTRY_SCHEMA,
    workspace_id: options.workspaceId,
    authority_node_id: options.authorityNodeId,
    entries,
    issued_at: iso(now),
    nonce: options.nonce ?? `enf_${ulid(now)}`,
    operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
  };
  return {
    ...unsigned,
    signature: signOperatorPayload(coordinationEnforcementRegistrySigningPayload(unsigned), options.operator),
  };
}

export function verifyCoordinationEnforcementRegistry(
  registry: unknown,
  options: {
    expectedWorkspaceId?: string;
    expectedAuthorityNodeId?: string;
    isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
  } = {},
): { ok: boolean; code: FederationErrorCode | null; detail: string; registry?: CoordinationEnforcementRegistry } {
  if (!isRecord(registry) || registry.schema !== FEDERATION_COORDINATION_ENFORCEMENT_REGISTRY_SCHEMA) {
    return { ok: false, code: "federation_enforcement_registry_invalid", detail: "unknown enforcement registry schema" };
  }
  if (typeof registry.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(registry.workspace_id)
    || typeof registry.authority_node_id !== "string"
    || !Array.isArray(registry.entries)
    || typeof registry.issued_at !== "string"
    || typeof registry.nonce !== "string"
    || typeof registry.operator_id !== "string"
    || typeof registry.operator_public_key !== "string"
    || typeof registry.signature !== "string") {
    return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry fields are invalid" };
  }
  if (parseIso(registry.issued_at) === null) {
    return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry issued_at is invalid" };
  }
  if (options.expectedWorkspaceId && registry.workspace_id !== options.expectedWorkspaceId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "enforcement registry is for another workspace" };
  }
  if (options.expectedAuthorityNodeId && registry.authority_node_id !== options.expectedAuthorityNodeId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "enforcement registry names another authority" };
  }
  if (registry.entries.length > 4096) {
    return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry is too large" };
  }
  const seenResources = new Set<string>();
  for (const entry of registry.entries) {
    if (!isRecord(entry)
      || typeof entry.canonical_resource_id !== "string"
      || typeof entry.adapter_id !== "string" || typeof entry.contract_version !== "string"
      || typeof entry.canonical_identity !== "string"
      || !isSafeToken(entry.adapter_id, 120) || !isSafeToken(entry.contract_version, 120)
      || !isSafeToken(entry.canonical_identity, 300)) {
      return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry entry is invalid" };
    }
    try {
      if (canonicalCoordinationResource(entry.canonical_resource_id) !== entry.canonical_resource_id) {
        return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry resource id is not canonical" };
      }
    } catch {
      return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry resource id is invalid" };
    }
    if (seenResources.has(entry.canonical_resource_id)) {
      return { ok: false, code: "federation_enforcement_registry_invalid", detail: "duplicate enforcement registry resource" };
    }
    seenResources.add(entry.canonical_resource_id);
  }
  try {
    const operator = operatorIdFromPublicKeyB64(registry.operator_public_key as string);
    if (operator.operator_id !== registry.operator_id) {
      return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement operator id does not derive from its key" };
    }
    if (!verifyOperatorPayload(
      coordinationEnforcementRegistrySigningPayload(registry as unknown as CoordinationEnforcementRegistry),
      registry.signature as string,
      registry.operator_public_key as string,
    )) {
      return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry operator signature is invalid" };
    }
  } catch {
    return { ok: false, code: "federation_enforcement_registry_invalid", detail: "enforcement registry keys are invalid" };
  }
  if (options.isOperatorAuthorized && !options.isOperatorAuthorized(registry.operator_public_key as string)) {
    return { ok: false, code: "federation_operator_not_authorized", detail: "enforcement registry operator is not pinned for this workspace" };
  }
  return { ok: true, code: null, detail: "", registry: registry as unknown as CoordinationEnforcementRegistry };
}

/** Build the authority callback from a verified registry. */
export function coordinationEnforcementVerifier(
  registry: CoordinationEnforcementRegistry,
): (input: {
  canonicalResourceId: string;
  adapterId: string;
  contractVersion: string;
  canonicalIdentity: string;
}) => { ok: boolean; detail?: string } {
  const entries = new Map(registry.entries.map((entry) => [entry.canonical_resource_id, entry]));
  return (input) => {
    const entry = entries.get(input.canonicalResourceId);
    if (!entry) {
      return { ok: false, detail: "resource is not registered for enforced fencing" };
    }
    if (entry.adapter_id !== input.adapterId
      || entry.contract_version !== input.contractVersion
      || entry.canonical_identity !== input.canonicalIdentity) {
      return { ok: false, detail: "enforcement request does not match the operator registry" };
    }
    return { ok: true };
  };
}

export function writeCoordinationEnforcementRegistryConfig(
  stateRoot: string,
  registry: CoordinationEnforcementRegistry,
): string {
  const paths = coordinationPaths(stateRoot);
  ensureDir0700(paths.dir);
  atomicWriteFile0600(paths.enforcementRegistry, `${JSON.stringify(registry, null, 2)}\n`);
  return paths.enforcementRegistry;
}

export function readCoordinationEnforcementRegistryConfig(stateRoot: string): unknown | null {
  return readJsonStateFile<unknown>(coordinationPaths(stateRoot).enforcementRegistry, "enforcement registry");
}

export function writeCoordinationAuthorityLatch(stateRoot: string, workspaceId: string, now = Date.now()): string {
  const paths = coordinationPaths(stateRoot);
  ensureDir0700(paths.dir);
  const latch: CoordinationLatch = {
    schema: "usb-mesh-coordination-latch/v1",
    workspace_id: workspaceId,
    latched_at: iso(now),
  };
  atomicWriteFile0600(paths.latch, `${JSON.stringify(latch, null, 2)}\n`);
  return paths.latch;
}

export function readCoordinationAuthorityLatch(stateRoot: string): CoordinationLatch | null {
  return readJsonFile<CoordinationLatch>(coordinationPaths(stateRoot).latch);
}

/**
 * Explicit operator downgrade to local-only mode. This removes both the
 * designation and the latch; deleting only authority.json (the accidental or
 * attacker path) leaves the latch and local WRITE remains refused.
 */
export function clearCoordinationAuthorityConfig(stateRoot: string): { removed: string[] } {
  const paths = coordinationPaths(stateRoot);
  const removed: string[] = [];
  for (const file of [paths.authority, paths.latch, paths.checkpoint, paths.enforcementRegistry]) {
    try {
      if (fs.existsSync(file)) {
        fs.unlinkSync(file);
        removed.push(file);
      }
    } catch {
      // Clear is best effort; the caller reports what was removed.
    }
  }
  return { removed };
}

export function writeCoordinationAuthorityConfig(
  stateRoot: string,
  designation: CoordinationAuthorityDesignation,
  now = Date.now(),
): string {
  const paths = coordinationPaths(stateRoot);
  ensureDir0700(paths.dir);
  atomicWriteFile0600(paths.authority, `${JSON.stringify(designation, null, 2)}\n`);
  // Latch before the designation is considered installed: deleting the
  // designation file must not silently re-enable local-only WRITE locks.
  writeCoordinationAuthorityLatch(stateRoot, designation.workspace_id, now);
  return paths.authority;
}

export function readCoordinationAuthorityConfig(stateRoot: string): unknown | null {
  return readJsonFile<unknown>(coordinationPaths(stateRoot).authority);
}

export function writeCoordinationClientState(stateRoot: string, state: CoordinationClientState): void {
  const paths = coordinationPaths(stateRoot);
  ensureDir0700(paths.dir);
  atomicWriteFile0600(paths.clientState, `${JSON.stringify(state, null, 2)}\n`);
}

export function readCoordinationClientState(stateRoot: string): CoordinationClientState | null {
  const state = readJsonStateFile<CoordinationClientState>(coordinationPaths(stateRoot).clientState, "coordination client state");
  if (state === null) return null;
  if (state.schema !== FEDERATION_COORDINATION_CACHE_SCHEMA) {
    throw new FederationError("federation_state_corrupt", "coordination client state schema is invalid");
  }
  if (!Number.isSafeInteger(state.checkpoint_seq_high_water)) state.checkpoint_seq_high_water = 0;
  if (typeof state.checkpoint_hash !== "string") state.checkpoint_hash = null;
  return state;
}

/* ------------------------------------------------------------------ */
/* Authority                                                           */
/* ------------------------------------------------------------------ */

export interface CoordinationRequesterResolution {
  ok: boolean;
  code?: FederationErrorCode;
  detail?: string;
  publicKey?: string | null;
  /** Authorized keys from a verified stable-id rotation chain. */
  keyring?: FederationKeyring | null;
}

export interface CoordinationAuthorityOptions {
  workspaceId: string;
  authorityNodeId: string;
  identity: NodeIdentity;
  authorityEpoch: number;
  ledgerPath: string;
  now?: () => number;
  /** Resolve a requester node to its pinned public key and authorization state. */
  resolveRequester?: (nodeId: string) => CoordinationRequesterResolution;
  /** Operator keys pinned for this workspace (own + paired operators). */
  isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
  /**
   * Fail-closed guard for a live authority process: return false when the
   * on-disk designation/epoch no longer matches this running authority (for
   * example after an operator epoch transition wrote a newer designation).
   */
  isCurrent?: () => boolean;
  /**
   * Verify that a resource + adapter/contract/identity binding is registered
   * for enforced fencing. Absent means no enforced grant can be issued.
   */
  verifyEnforcement?: (input: {
    canonicalResourceId: string;
    adapterId: string;
    contractVersion: string;
    canonicalIdentity: string;
  }) => { ok: boolean; detail?: string };
  /** Authority X25519 key for coordination payload/result E2E. */
  coordinationE2eKey?: E2eKeyEntry;
}

interface CoordinationOutcome {
  result: Record<string, unknown>;
}

export class CoordinationAuthority {
  readonly workspaceId: string;
  readonly authorityNodeId: string;
  readonly identity: NodeIdentity;
  ledger: CoordinationLedger;
  private readonly ledgerPath: string;
  private readonly now: () => number;
  private readonly resolveRequester: (nodeId: string) => CoordinationRequesterResolution;
  private readonly isOperatorAuthorized: (operatorPublicKey: string) => boolean;
  private readonly isCurrent: (() => boolean) | null;
  private readonly verifyEnforcement: ((input: {
    canonicalResourceId: string;
    adapterId: string;
    contractVersion: string;
    canonicalIdentity: string;
  }) => { ok: boolean; detail?: string }) | null;
  private readonly coordinationE2eKey: E2eKeyEntry | null;
  private clockRollbackObserved = false;

  constructor(options: CoordinationAuthorityOptions) {
    if (options.identity.node_id !== options.authorityNodeId) {
      throw new FederationError("federation_request_invalid", "authority identity does not match authorityNodeId");
    }
    if (!FEDERATION_WORKSPACE_RE.test(options.workspaceId)) {
      throw new FederationError("federation_request_invalid", "authority workspaceId is invalid");
    }
    if (!Number.isSafeInteger(options.authorityEpoch) || options.authorityEpoch < 0) {
      throw new FederationError("federation_request_invalid", "authorityEpoch must be a non-negative integer");
    }
    this.workspaceId = options.workspaceId;
    this.authorityNodeId = options.authorityNodeId;
    this.identity = options.identity;
    this.now = options.now ?? Date.now;
    this.resolveRequester = options.resolveRequester ?? ((nodeId) => {
      if (nodeId === this.authorityNodeId) return { ok: true, publicKey: this.identity.public_key };
      return { ok: false, code: "federation_not_paired", detail: "node is not a paired workspace member" };
    });
    this.isOperatorAuthorized = options.isOperatorAuthorized ?? (() => false);
    this.isCurrent = options.isCurrent ?? null;
    this.verifyEnforcement = options.verifyEnforcement ?? null;
    this.coordinationE2eKey = options.coordinationE2eKey ?? null;
    if (this.coordinationE2eKey
      && coordinationE2eKeyId(this.coordinationE2eKey.public_key) !== this.coordinationE2eKey.key_id) {
      throw new FederationError("federation_coordination_e2e_key_mismatch", "authority coordination E2E key id is invalid");
    }
    this.ledgerPath = options.ledgerPath;
    ensureDir0700(path.dirname(this.ledgerPath));
    const existing = readJsonStateFile<CoordinationLedger>(this.ledgerPath, "authority ledger");
    if (existing) {
      if (existing.schema !== FEDERATION_COORDINATION_LEDGER_SCHEMA
        || existing.workspace_id !== options.workspaceId
        || existing.authority_node_id !== options.authorityNodeId) {
        throw new FederationError("federation_authority_rollback", "authority ledger belongs to another workspace/authority");
      }
      if (existing.authority_epoch > options.authorityEpoch) {
        throw new FederationError("federation_authority_rollback", "authority epoch is below the durable ledger epoch");
      }
      this.ledger = existing;
      if (options.authorityEpoch > existing.authority_epoch) {
        // Operator epoch transition: keep all fences/leases, re-sign active
        // grant tokens with the new authority key, and re-sign cached responses
        // at the new epoch so idempotent retries cannot return an old-key grant.
        this.ledger.authority_epoch = options.authorityEpoch;
        for (const lock of Object.values(this.ledger.locks)) {
          if (lock.token_signature) {
            lock.authority_epoch = options.authorityEpoch;
            lock.token_signature = signNodePayload(fencingTokenSigningPayload(lock), this.identity);
          }
        }
        const locksById = new Map(Object.values(this.ledger.locks).map((lock) => [lock.lock_id, lock]));
        for (const seen of this.ledger.seen_requests) {
          const result = seen.response.result;
          if (isRecord(result)) {
            if (isRecord(result.lock) && typeof result.lock.lock_id === "string") {
              const updated = locksById.get(result.lock.lock_id);
              if (updated) result.lock = updated;
            }
            if (Array.isArray(result.locks)) {
              result.locks = result.locks.map((entry) => (
                isRecord(entry) && typeof entry.lock_id === "string"
                  ? (locksById.get(entry.lock_id) ?? entry)
                  : entry
              ));
            }
          }
          seen.response = signCoordinationResponse(
            { ...seen.response, authority_epoch: options.authorityEpoch, result },
            this.identity,
          );
        }
        this.persist();
      }
    } else {
      this.ledger = {
        schema: FEDERATION_COORDINATION_LEDGER_SCHEMA,
        workspace_id: options.workspaceId,
        authority_node_id: options.authorityNodeId,
        authority_epoch: options.authorityEpoch,
        event_seq: 0,
        last_observed_at_ms: 0,
        fences: {},
        locks: {},
        tasks: {},
        request_high_water: {},
        seen_requests: [],
        seen_operator_nonces: [],
        events: [],
      };
      this.persist();
    }
    this.ledger.last_observed_at_ms = Math.max(this.ledger.last_observed_at_ms, this.now());
    this.sweep(this.ledger.last_observed_at_ms);
    this.persist();
  }

  /** Monotonic authority clock: wall-clock rollback never moves lease time backwards. */
  effectiveNow(): number {
    const wall = this.now();
    if (wall < this.ledger.last_observed_at_ms) {
      this.clockRollbackObserved = true;
      this.recordEvent("clock.rollback_detected", null, {
        wall_clock_ms: wall,
        effective_ms: this.ledger.last_observed_at_ms,
      });
      return this.ledger.last_observed_at_ms;
    }
    this.ledger.last_observed_at_ms = wall;
    return wall;
  }

  private persist(): void {
    try {
      atomicWriteFile0600(this.ledgerPath, `${JSON.stringify(this.ledger, null, 2)}\n`);
    } catch (error) {
      // A failed durable write must never leave an in-memory grant, cached
      // success response or advanced fence that was not on disk. Reload the
      // last durable ledger before surfacing the I/O failure; if the file is
      // missing/corrupt we cannot safely reset anything and still fail closed.
      try {
        const durable = readJsonStateFile<CoordinationLedger>(this.ledgerPath, "authority ledger");
        if (durable) this.ledger = durable;
      } catch {
        // Keep the original I/O error; the caller must treat persistence as failed.
      }
      throw error;
    }
  }

  private recordEvent(type: string, actorNodeId: string | null, detail: Record<string, unknown>): void {
    this.ledger.event_seq += 1;
    this.ledger.events.push({
      seq: this.ledger.event_seq,
      at: iso(this.ledger.last_observed_at_ms || this.now()),
      type,
      actor_node_id: actorNodeId,
      detail,
    });
    if (this.ledger.events.length > COORDINATION_MAX_EVENTS) {
      this.ledger.events.splice(0, this.ledger.events.length - COORDINATION_MAX_EVENTS);
    }
  }

  private activeLocks(resourceId: string, now: number): CoordinationLockRecord[] {
    return Object.values(this.ledger.locks).filter(
      (lock) => lock.workspace_id === this.workspaceId
        && lock.canonical_resource_id === resourceId
        && lock.status === "GRANTED"
        && lock.expires_at_ms > now,
    );
  }

  private activeLocksForNode(nodeId: string, now: number): CoordinationLockRecord[] {
    return Object.values(this.ledger.locks).filter(
      (lock) => lock.workspace_id === this.workspaceId
        && lock.holder_node_id === nodeId
        && lock.status === "GRANTED"
        && lock.expires_at_ms > now,
    );
  }

  private expireLocks(now: number): void {
    for (const lock of Object.values(this.ledger.locks)) {
      if (lock.status !== "GRANTED") continue;
      if (lock.expires_at_ms > now) continue;
      lock.status = "EXPIRED";
      lock.status_changed_at = iso(now);
      lock.release_reason = "LEASE_EXPIRED";
      this.recordEvent("lock.expired", lock.holder_node_id, {
        resource_id: lock.canonical_resource_id,
        lock_id: lock.lock_id,
        fence: lock.fence,
      });
    }
  }

  private revokeTaskLocks(taskId: string, now: number, reason: string, actorNodeId: string | null): string[] {
    const revoked: string[] = [];
    for (const lock of Object.values(this.ledger.locks)) {
      if (lock.status !== "GRANTED" || lock.task_id !== taskId) continue;
      lock.status = "REVOKED";
      lock.status_changed_at = iso(now);
      lock.release_reason = reason;
      revoked.push(lock.lock_id);
      this.recordEvent("lock.revoked", actorNodeId, {
        resource_id: lock.canonical_resource_id,
        lock_id: lock.lock_id,
        fence: lock.fence,
        task_id: taskId,
        reason,
      });
    }
    return revoked;
  }

  private failAttempt(task: CoordinationTaskRecord, now: number, reason: string, nextState: CoordinationTaskState, reconcile: boolean): void {
    if (task.attempt) {
      task.last_attempt_id = task.attempt.attempt_id;
      task.attempt.state = reconcile ? "UNKNOWN" : "EXPIRED";
    }
    task.attempt = null;
    task.state = nextState;
    task.reconciliation_required = reconcile;
    task.unknown_reason = reconcile ? reason : null;
    task.updated_at = iso(now);
    task.version += 1;
  }

  /** Expire locks and claim leases; called on every request and by the daemon tick. */
  sweep(now = this.effectiveNow()): void {
    this.expireLocks(now);
    let changed = false;
    for (const task of Object.values(this.ledger.tasks)) {
      if (!task.attempt) continue;
      if (task.attempt.claim_expires_at_ms > now) continue;
      const activeWork = task.state === "IN_PROGRESS" || task.state === "ACKNOWLEDGED" || task.state === "CLAIMED";
      if (!activeWork) continue;
      const irreversibleStarted = task.attempt.irreversible_started && task.irreversible;
      if (irreversibleStarted) {
        this.failAttempt(task, now, "attempt_lease_expired_after_irreversible_start", "UNKNOWN", true);
        this.recordEvent("task.unknown", null, {
          task_id: task.task_id,
          attempt_id: task.last_attempt_id,
          reason: "attempt_lease_expired_after_irreversible_start",
        });
      } else {
        this.failAttempt(task, now, "claim_lease_expired", "ASSIGNED", false);
        this.recordEvent("task.claim_expired", null, {
          task_id: task.task_id,
          attempt_id: task.last_attempt_id,
          next_state: "ASSIGNED",
        });
      }
      changed = true;
    }
    if (changed) this.persist();
  }

  private resolveAuthorizedRequester(nodeId: string): CoordinationRequesterResolution {
    const resolution = this.resolveRequester(nodeId);
    if (!resolution.ok || !resolution.publicKey) {
      return {
        ok: false,
        code: resolution.code ?? "federation_not_paired",
        detail: resolution.detail ?? "requester is not an authorized workspace member",
        publicKey: null,
      };
    }
    return resolution;
  }

  private signingIdentity(): NodeIdentity {
    return this.identity;
  }

  private baseResponse(request: CoordinationRequest, ok: boolean, now: number): Omit<CoordinationResponse, "signature"> {
    return {
      schema: FEDERATION_COORDINATION_RESPONSE_SCHEMA,
      request_id: request.request_id,
      request_seq: request.request_seq,
      workspace_id: this.workspaceId,
      authority_node_id: this.authorityNodeId,
      requester_node_id: request.requester_node_id,
      action: request.action,
      ok,
      result: null,
      error: null,
      authority_epoch: this.ledger.authority_epoch,
      issued_at: iso(now),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    };
  }

  private errorResponse(request: CoordinationRequest, code: string, detail: string, now: number): CoordinationResponse {
    return signCoordinationResponse({
      ...this.baseResponse(request, false, now),
      error: { code, detail },
    }, this.signingIdentity());
  }

  private okResponse(request: CoordinationRequest, result: Record<string, unknown>, now: number): CoordinationResponse {
    return signCoordinationResponse({
      ...this.baseResponse(request, true, now),
      result,
    }, this.signingIdentity());
  }

  private validateFreshness(request: CoordinationRequest, now: number): void {
    const issued = parseIso(request.issued_at);
    const expires = parseIso(request.expires_at);
    if (issued === null || expires === null || expires <= issued) {
      throw new FederationError("federation_request_invalid", "request timestamps are invalid");
    }
    if (expires - issued > FEDERATION_COORDINATION_REQUEST_MAX_TTL_MS) {
      throw new FederationError("federation_request_invalid", "request TTL is too long");
    }
    if (issued > now + FEDERATION_CLOCK_SKEW_MS) {
      throw new FederationError("federation_request_invalid", "request is issued too far in the future");
    }
    if (now - issued > FEDERATION_COORDINATION_REQUEST_MAX_AGE_MS) {
      throw new FederationError("federation_request_expired", "request is too old");
    }
    if (now > expires + FEDERATION_CLOCK_SKEW_MS) {
      throw new FederationError("federation_request_expired", "request expired before reaching the authority");
    }
  }

  private consumeOperatorNonce(authorization: CoordinationOperatorAuthorization): void {
    const nonce = authorization.scope.nonce;
    if (this.ledger.seen_operator_nonces.includes(nonce)) {
      throw new FederationError("federation_operator_nonce_replayed", "operator authorization nonce was already used");
    }
    this.ledger.seen_operator_nonces.push(nonce);
    if (this.ledger.seen_operator_nonces.length > COORDINATION_MAX_EVENTS) {
      this.ledger.seen_operator_nonces.splice(0, this.ledger.seen_operator_nonces.length - COORDINATION_MAX_EVENTS);
    }
  }

  private requireOperatorAuthorization(
    request: CoordinationRequest,
    now: number,
    action: CoordinationOperatorScope["action"],
    targetId: string,
  ): void {
    const authorization = request.payload.operator_authorization;
    const verified = verifyCoordinationOperatorAuthorization(authorization, {
      workspaceId: this.workspaceId,
      authorityNodeId: this.authorityNodeId,
      action,
      targetId,
      requestId: request.request_id,
      now,
    });
    if (!verified.ok || !verified.authorization) {
      throw new FederationError(verified.code ?? "federation_operator_signature_invalid", verified.detail);
    }
    if (!this.isOperatorAuthorized(verified.authorization.operator_public_key)) {
      throw new FederationError("federation_operator_not_authorized", "operator key is not pinned for this workspace");
    }
    this.consumeOperatorNonce(verified.authorization);
  }

  private expectedVersion(payload: Record<string, unknown>): number {
    if (!Number.isSafeInteger(payload.expected_version) || (payload.expected_version as number) < 1) {
      throw new FederationError("federation_request_invalid", "expected_version must be a positive integer");
    }
    return payload.expected_version as number;
  }

  private taskOrThrow(taskId: unknown): CoordinationTaskRecord {
    if (typeof taskId !== "string" || !FEDERATION_COORDINATION_TASK_ID_RE.test(taskId)) {
      throw new FederationError("federation_request_invalid", "task_id is invalid");
    }
    const task = this.ledger.tasks[taskId];
    if (!task || task.workspace_id !== this.workspaceId) {
      throw new FederationError("federation_task_not_found", "task does not exist in this workspace");
    }
    return task;
  }

  private checkVersion(task: CoordinationTaskRecord, expected: number): void {
    if (task.version !== expected) {
      throw new FederationError("federation_task_version_conflict", `task version is ${task.version}, request expected ${expected}`);
    }
  }

  private resolveResourcePayload(payload: Record<string, unknown>): string {
    return canonicalCoordinationResource(payload.resource);
  }

  private lockMode(payload: Record<string, unknown>): LockMode {
    const mode = payload.mode;
    if (typeof mode !== "string" || !LOCK_MODES.includes(mode as LockMode)) {
      throw new FederationError("federation_request_invalid", "lock mode is invalid");
    }
    return mode as LockMode;
  }

  private lockLease(payload: Record<string, unknown>): number {
    const leaseMs = normalizeLeaseMs(payload.lease_ms, COORDINATION_DEFAULT_LEASE_MS);
    return Math.min(COORDINATION_MAX_LEASE_MS, Math.max(50, leaseMs));
  }

  private holderAgent(payload: Record<string, unknown>): string {
    if (!isSafeToken(payload.agent_id, 200)) {
      throw new FederationError("federation_request_invalid", "agent_id is required");
    }
    return payload.agent_id;
  }

  private requestPayloadHash(request: CoordinationRequest): string {
    return canonicalJson(request.payload);
  }

  /** Main entry: verify a signed request, apply it idempotently, sign the response. */
  handleRequest(rawRequest: unknown, options: { requireE2e?: boolean } = {}): CoordinationResponse {
    const wallNow = this.now();
    const now = this.effectiveNow();
    this.sweep(now);
    // Defense in depth: if a revocation was learned before this authority
    // runtime attached its listener, revoke the node's holdings now. This is
    // read-only for still-authorized members.
    const holders = new Set<string>();
    for (const lock of Object.values(this.ledger.locks)) {
      if (lock.status === "GRANTED" && lock.holder_node_id !== this.authorityNodeId) holders.add(lock.holder_node_id);
    }
    for (const task of Object.values(this.ledger.tasks)) {
      if (task.assigned_node_id && task.assigned_node_id !== this.authorityNodeId) holders.add(task.assigned_node_id);
    }
    for (const holder of holders) {
      const resolution = this.resolveRequester(holder);
      if (!resolution.ok && resolution.code === "federation_revoked") {
        this.applyRevocation(holder);
      }
    }
    const requestCandidate = rawRequest as Partial<CoordinationRequest> | null;
    const requestId = typeof requestCandidate?.request_id === "string" && FEDERATION_COORDINATION_REQUEST_ID_RE.test(requestCandidate.request_id)
      ? requestCandidate.request_id
      : `cr_${ulid(now)}`;
    const action = isCoordinationAction(requestCandidate?.action) ? requestCandidate.action : "coordination.sync";
    const fallbackRequest: CoordinationRequest = {
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: requestId,
      request_seq: 1,
      workspace_id: this.workspaceId,
      authority_node_id: this.authorityNodeId,
      requester_node_id: typeof requestCandidate?.requester_node_id === "string" ? requestCandidate.requester_node_id : "",
      action,
      payload: {},
      issued_at: iso(now),
      expires_at: iso(now + 60_000),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
      signature: { alg: "Ed25519", key_id: "", value: "" },
    };

    let e2eRequest: CoordinationRequest | null = null;
    try {
      if (this.isCurrent && !this.isCurrent()) {
        throw new FederationError(
          "federation_authority_rollback",
          "authority designation/epoch is no longer current; restart the authority on the new epoch",
        );
      }
      const shape = validateCoordinationRequestShape(rawRequest, {
        authorityNodeId: this.authorityNodeId,
        workspaceId: this.workspaceId,
      });
      if (!shape.ok || !shape.request) {
        throw new FederationError(shape.code ?? "federation_request_invalid", shape.detail);
      }
      let request = shape.request;
      const resolution = this.resolveAuthorizedRequester(request.requester_node_id);
      if (!resolution.ok || !resolution.publicKey) {
        throw new FederationError(resolution.code ?? "federation_not_paired", resolution.detail ?? "requester is not authorized");
      }
      const signature = verifyCoordinationRequestSignature(request, resolution.publicKey, resolution.keyring);
      if (!signature.ok) {
        throw new FederationError(signature.code ?? "federation_signature_invalid", signature.detail);
      }
      e2eRequest = request;
      if (options.requireE2e && !request.payload_e2e) {
        throw new FederationError(
          "federation_coordination_e2e_required",
          "coordination requests from the wire must carry an E2E-protected payload",
        );
      }
      if (request.payload_e2e) {
        const opened = this.openRequestE2e(request);
        request = opened;
      }
      const cached = this.ledger.seen_requests.find((entry) => entry.request_id === request.request_id);
      if (cached) {
        if (cached.requester_node_id !== request.requester_node_id
          || cached.action !== request.action
          || cached.request_seq !== request.request_seq) {
          throw new FederationError("federation_request_replay", "request_id was already used for a different request");
        }
        return this.protectResponse(e2eRequest, clone(cached.response));
      }
      this.validateFreshness(request, now);

      const highWater = this.ledger.request_high_water[request.requester_node_id] ?? 0;
      if (request.request_seq <= highWater) {
        throw new FederationError("federation_replay", `request_seq ${request.request_seq} is not above high-water ${highWater}`);
      }
      if (request.request_seq > highWater + FEDERATION_COORDINATION_MAX_REQUEST_SEQ_LAG) {
        throw new FederationError("federation_request_invalid", "request_seq jumped beyond the accepted window");
      }

      this.ledger.request_high_water[request.requester_node_id] = request.request_seq;

      let outcome: CoordinationOutcome;
      try {
        const operatorAction = actionNeedsOperator(request.action);
        if (operatorAction) {
          this.requireOperatorAuthorization(request, now, operatorAction, operatorTarget(request));
        }
        outcome = this.applyAction(request, now);
      } catch (error) {
        if (error instanceof FederationError) {
          const failure = this.errorResponse(request, error.code, error.detail ?? error.message, now);
          this.cacheResponse(request, failure);
          this.recordEvent("request.failed", request.requester_node_id, {
            request_id: request.request_id,
            action: request.action,
            code: error.code,
          });
          this.persist();
          return this.protectResponse(e2eRequest, failure);
        }
        throw error;
      }
      const response = this.okResponse(request, outcome.result, now);
      this.cacheResponse(request, response);
      this.recordEvent("request.ok", request.requester_node_id, {
        request_id: request.request_id,
        action: request.action,
      });
      this.persist();
      return this.protectResponse(e2eRequest, response);
    } catch (error) {
      const failure = this.errorResponse(
        e2eRequest ?? fallbackRequest,
        error instanceof FederationError ? error.code : "federation_request_invalid",
        error instanceof Error ? error.message : "invalid coordination request",
        now,
      );
      // Persist the monotonic clock observation and any operator nonce consumed
      // before the failure; a malformed/forged request is never cached.
      if (wallNow < this.ledger.last_observed_at_ms || this.clockRollbackObserved) this.persist();
      try {
        return this.protectResponse(e2eRequest, failure);
      } catch {
        // A malformed envelope signed by an authorized requester must fail
        // closed without taking the authority message handler down. The
        // requester will reject this unprotected error; no grant is issued.
        return this.errorResponse(
          fallbackRequest,
          "federation_decrypt_failed",
          "coordination E2E response protection failed",
          now,
        );
      }
    }
  }

  private openRequestE2e(request: CoordinationRequest): CoordinationRequest {
    const envelope = request.payload_e2e;
    if (!envelope) return request;
    if (!this.coordinationE2eKey) {
      throw new FederationError(
        "federation_coordination_e2e_unavailable",
        "authority coordination E2E key is unavailable; plaintext fallback is refused",
      );
    }
    const plaintext = decryptCoordinationE2ePayload({
      envelope,
      kind: "request",
      context: requestE2eContext(request),
      recipient: this.coordinationE2eKey,
    });
    let parsed: unknown;
    try {
      parsed = JSON.parse(plaintext.toString("utf8"));
    } catch {
      throw new FederationError("federation_decrypt_failed", "coordination request E2E plaintext is not valid JSON");
    }
    if (!isRecord(parsed)) {
      throw new FederationError("federation_decrypt_failed", "coordination request E2E payload is not an object");
    }
    return { ...request, payload: parsed };
  }

  private protectResponse(request: CoordinationRequest | null, response: CoordinationResponse): CoordinationResponse {
    if (!request?.payload_e2e) return response;
    if (!this.coordinationE2eKey) {
      throw new FederationError(
        "federation_coordination_e2e_unavailable",
        "authority coordination E2E key is unavailable; refusing to emit a plaintext result",
      );
    }
    const envelope = request.payload_e2e;
    const e2eEnvelope = encryptCoordinationE2ePayload({
      kind: "response",
      context: responseE2eContext(response),
      sender: this.coordinationE2eKey,
      recipientPublicKey: envelope.sender_public_key,
      recipientKeyId: envelope.sender_key_id,
      plaintext: canonicalJson({ ok: response.ok, result: response.result, error: response.error }),
      now: this.now(),
    });
    return signCoordinationResponse({
      schema: FEDERATION_COORDINATION_RESPONSE_SCHEMA,
      request_id: response.request_id,
      request_seq: response.request_seq,
      workspace_id: response.workspace_id,
      authority_node_id: response.authority_node_id,
      requester_node_id: response.requester_node_id,
      action: response.action,
      ok: false,
      result: null,
      error: {
        code: "federation_coordination_e2e_required",
        detail: "coordination response is protected end to end; decrypt the E2E envelope",
      },
      result_e2e: e2eEnvelope,
      authority_epoch: response.authority_epoch,
      issued_at: response.issued_at,
      protocol_version: response.protocol_version,
    }, this.signingIdentity());
  }

  private cacheResponse(request: CoordinationRequest, response: CoordinationResponse): void {
    this.ledger.seen_requests.push({
      request_id: request.request_id,
      requester_node_id: request.requester_node_id,
      action: request.action,
      request_seq: request.request_seq,
      response,
    });
    if (this.ledger.seen_requests.length > FEDERATION_COORDINATION_MAX_SEEN_REQUESTS) {
      this.ledger.seen_requests.splice(0, this.ledger.seen_requests.length - FEDERATION_COORDINATION_MAX_SEEN_REQUESTS);
    }
  }

  private applyAction(request: CoordinationRequest, now: number): CoordinationOutcome {
    const p = request.payload;
    const requester = request.requester_node_id;
    switch (request.action) {
      case "lock.acquire": {
        const resourceId = this.resolveResourcePayload(p);
        const mode = this.lockMode(p);
        const agentId = this.holderAgent(p);
        const leaseMs = this.lockLease(p);
        const taskId = p.task_id === undefined || p.task_id === null ? null : String(p.task_id);
        if (taskId !== null) {
          if (!FEDERATION_COORDINATION_TASK_ID_RE.test(taskId) || !this.ledger.tasks[taskId]) {
            throw new FederationError("federation_task_not_found", "task_id does not exist");
          }
        }
        let enforcement: "advisory" | "enforced" = "advisory";
        let enforcementAdapterId: string | null = null;
        let enforcementContract: string | null = null;
        let enforcementIdentity: string | null = null;
        if (p.enforcement !== undefined && p.enforcement !== null) {
          const requested = p.enforcement;
          if (!isRecord(requested) || requested.mode !== "enforced") {
            throw new FederationError("federation_request_invalid", "enforcement must be {mode:'enforced', adapter_id, contract_version, canonical_identity}");
          }
          if (!isSafeToken(requested.adapter_id, 120)
            || !isSafeToken(requested.contract_version, 120)
            || !isSafeToken(requested.canonical_identity, 300)) {
            throw new FederationError("federation_request_invalid", "enforcement request fields are invalid");
          }
          if (!this.verifyEnforcement) {
            throw new FederationError(
              "federation_fence_unenforceable",
              "no operator-registered enforcement adapter/policy is configured for this authority",
            );
          }
          const verdict = this.verifyEnforcement({
            canonicalResourceId: resourceId,
            adapterId: requested.adapter_id,
            contractVersion: requested.contract_version,
            canonicalIdentity: requested.canonical_identity,
          });
          if (!verdict.ok) {
            throw new FederationError("federation_fence_unenforceable", verdict.detail ?? "resource is not registered for enforced fencing");
          }
          enforcement = "enforced";
          enforcementAdapterId = requested.adapter_id;
          enforcementContract = requested.contract_version;
          enforcementIdentity = requested.canonical_identity;
        }
        const active = this.activeLocks(resourceId, now);
        const conflicts = active.filter((lock) => {
          const bothShared = LOCK_READ_MODES.has(lock.mode) && LOCK_READ_MODES.has(mode);
          return !bothShared;
        });
        if (conflicts.length > 0) {
          throw new FederationError(
            "federation_lock_conflict",
            `resource is held by ${conflicts.map((lock) => `${lock.holder_node_id}/${lock.holder_agent_id}`).join(", ")}`,
          );
        }
        if (!this.ledger.fences[resourceId] && Object.keys(this.ledger.fences).length >= COORDINATION_MAX_RESOURCES) {
          throw new FederationError("federation_storage_limit", "resource fence ledger limit reached");
        }
        const fenceState = this.ledger.fences[resourceId] ?? { fence_high_water: 0, lease_generation_high_water: 0 };
        fenceState.fence_high_water += 1;
        fenceState.lease_generation_high_water += 1;
        this.ledger.fences[resourceId] = fenceState;
        const lock: CoordinationLockRecord = {
          schema: FEDERATION_COORDINATION_GRANT_SCHEMA,
          authority_node_id: this.authorityNodeId,
          authority_epoch: this.ledger.authority_epoch,
          workspace_id: this.workspaceId,
          canonical_resource_id: resourceId,
          lock_id: `lck_${ulid(now)}`,
          holder_node_id: requester,
          holder_agent_id: agentId,
          task_id: taskId,
          mode,
          fence: fenceState.fence_high_water,
          lease_generation: fenceState.lease_generation_high_water,
          status: "GRANTED",
          acquired_at: iso(now),
          expires_at: iso(now + leaseMs),
          expires_at_ms: now + leaseMs,
          lease_duration_ms: leaseMs,
          enforcement,
          fencing_note: enforcement === "enforced"
            ? `operator-registered adapter ${enforcementAdapterId} must reject stale fences at mutation time`
            : "mesh control-plane fencing only; real resource adapters must enforce the fence",
          enforcement_adapter_id: enforcementAdapterId,
          enforcement_contract_version: enforcementContract,
          enforcement_identity: enforcementIdentity,
          token_signature: "",
          renewals: 0,
          status_changed_at: iso(now),
          release_reason: null,
        };
        lock.token_signature = signNodePayload(fencingTokenSigningPayload(lock), this.identity);
        this.ledger.locks[lock.lock_id] = lock;
        if (Object.keys(this.ledger.locks).length > COORDINATION_MAX_LOCKS) {
          this.pruneOldLocks();
        }
        this.recordEvent("lock.granted", requester, {
          resource_id: resourceId,
          lock_id: lock.lock_id,
          fence: lock.fence,
          lease_generation: lock.lease_generation,
          mode,
          enforcement,
          enforcement_adapter_id: enforcementAdapterId,
        });
        return { result: { lock: clone(lock) } };
      }
      case "lock.renew": {
        const resourceId = this.resolveResourcePayload(p);
        const lockId = p.lock_id;
        const agentId = this.holderAgent(p);
        const leaseMs = this.lockLease(p);
        const fence = p.fence;
        if (typeof lockId !== "string" || !FEDERATION_COORDINATION_LOCK_ID_RE.test(lockId)) {
          throw new FederationError("federation_request_invalid", "lock_id is invalid");
        }
        const lock = this.ledger.locks[lockId];
        if (!lock || lock.canonical_resource_id !== resourceId) {
          throw new FederationError("federation_lock_not_held", "lock_id is not known for this resource");
        }
        if (lock.holder_node_id !== requester || lock.holder_agent_id !== agentId) {
          throw new FederationError("federation_lock_denied", "lock is held by another node/agent");
        }
        if (typeof fence !== "number" || !Number.isInteger(fence)) {
          throw new FederationError("federation_fence_stale", "fence is required");
        }
        if (fence < lock.fence || lock.status !== "GRANTED") {
          if (lock.status === "RELEASED") throw new FederationError("federation_lock_not_held", "lock was released");
          if (lock.status === "REVOKED") throw new FederationError("federation_lease_revoked", `lock was revoked: ${lock.release_reason ?? "revoked"}`);
          if (lock.status === "EXPIRED") throw new FederationError("federation_lock_expired", "lease expired; acquire a new lease");
          throw new FederationError("federation_fence_stale", "fence does not match the current lease");
        }
        if (fence > lock.fence || lock.expires_at_ms <= now) {
          if (lock.expires_at_ms <= now) throw new FederationError("federation_lock_expired", "lease expired; acquire a new lease");
          throw new FederationError("federation_fence_stale", "fence is not the current lease fence");
        }
        lock.expires_at_ms = now + leaseMs;
        lock.expires_at = iso(lock.expires_at_ms);
        lock.lease_duration_ms = leaseMs;
        lock.renewals += 1;
        this.recordEvent("lock.renewed", requester, {
          resource_id: resourceId,
          lock_id: lock.lock_id,
          fence: lock.fence,
        });
        return { result: { lock: clone(lock) } };
      }
      case "lock.release": {
        const resourceId = this.resolveResourcePayload(p);
        const lockId = p.lock_id;
        const agentId = this.holderAgent(p);
        if (typeof lockId !== "string" || !FEDERATION_COORDINATION_LOCK_ID_RE.test(lockId)) {
          throw new FederationError("federation_request_invalid", "lock_id is invalid");
        }
        const lock = this.ledger.locks[lockId];
        if (!lock || lock.canonical_resource_id !== resourceId) {
          throw new FederationError("federation_lock_not_held", "lock_id is not known for this resource");
        }
        if (lock.holder_node_id !== requester || lock.holder_agent_id !== agentId) {
          throw new FederationError("federation_lock_denied", "lock is held by another node/agent");
        }
        if (lock.status !== "GRANTED") {
          if (lock.status === "EXPIRED") throw new FederationError("federation_lock_expired", "lease already expired");
          if (lock.status === "REVOKED") throw new FederationError("federation_lease_revoked", "lease was revoked");
          throw new FederationError("federation_lock_not_held", "lock is not granted");
        }
        lock.status = "RELEASED";
        lock.status_changed_at = iso(now);
        lock.release_reason = typeof p.reason === "string" ? p.reason.slice(0, 200) : "RELEASED";
        this.recordEvent("lock.released", requester, {
          resource_id: resourceId,
          lock_id: lock.lock_id,
          fence: lock.fence,
        });
        return { result: { lock: clone(lock) } };
      }
      case "lock.inspect": {
        const resourceId = p.resource === undefined ? null : this.resolveResourcePayload(p);
        const active = Object.values(this.ledger.locks).filter(
          (lock) => lock.workspace_id === this.workspaceId
            && lock.status === "GRANTED"
            && lock.expires_at_ms > now
            && (resourceId === null || lock.canonical_resource_id === resourceId),
        );
        return {
          result: {
            locks: clone(active),
            fence_high_water: resourceId === null ? clone(this.ledger.fences) : (this.ledger.fences[resourceId] ?? null),
          },
        };
      }
      case "lock.revoke": {
        const resourceId = this.resolveResourcePayload(p);
        const lockId = typeof p.lock_id === "string" ? p.lock_id : null;
        const reason = typeof p.reason === "string" ? p.reason.slice(0, 200) : "OPERATOR_REVOKED";
        const revoked: string[] = [];
        for (const lock of this.activeLocks(resourceId, now)) {
          if (lockId !== null && lock.lock_id !== lockId) continue;
          lock.status = "REVOKED";
          lock.status_changed_at = iso(now);
          lock.release_reason = reason;
          revoked.push(lock.lock_id);
          this.recordEvent("lock.revoked", requester, {
            resource_id: resourceId,
            lock_id: lock.lock_id,
            fence: lock.fence,
            reason,
          });
        }
        return { result: { revoked_lock_ids: revoked, resource_id: resourceId } };
      }
      case "task.create": {
        if (Object.keys(this.ledger.tasks).length >= COORDINATION_MAX_TASKS) {
          throw new FederationError("federation_storage_limit", "task ledger limit reached");
        }
        if (!isSafeToken(p.title, 200)) throw new FederationError("federation_request_invalid", "title is required");
        const taskId = `task_${ulid(now)}`;
        const irreversible = p.irreversible === true;
        const requiredCapability = p.required_capability === undefined || p.required_capability === null
          ? null
          : p.required_capability;
        if (requiredCapability !== null && !isSafeToken(requiredCapability, 120)) {
          throw new FederationError("federation_request_invalid", "required_capability is invalid");
        }
        const task: CoordinationTaskRecord = {
          task_id: taskId,
          workspace_id: this.workspaceId,
          title: p.title,
          description: typeof p.description === "string" ? p.description.slice(0, 4000) : "",
          irreversible,
          required_capability: requiredCapability,
          state: "CREATED",
          version: 1,
          created_by_node_id: requester,
          created_by_agent_id: typeof p.agent_id === "string" && isSafeToken(p.agent_id, 200) ? p.agent_id : null,
          created_at: iso(now),
          updated_at: iso(now),
          assigned_node_id: null,
          assigned_agent_id: null,
          assignment_generation: 0,
          attempt_seq: 0,
          claim_fence_high_water: 0,
          attempt: null,
          last_attempt_id: null,
          handoff_count: 0,
          reconciliation_required: false,
          unknown_reason: null,
          terminal_at: null,
          result: null,
        };
        this.ledger.tasks[taskId] = task;
        this.recordEvent("task.created", requester, { task_id: taskId, irreversible });
        return { result: { task: clone(task) } };
      }
      case "task.assign": {
        const task = this.taskOrThrow(p.task_id);
        const expected = this.expectedVersion(p);
        this.checkVersion(task, expected);
        if (task.assigned_node_id !== null && ["ASSIGNED", "CLAIMED", "ACKNOWLEDGED", "IN_PROGRESS"].includes(task.state)) {
          throw new FederationError("federation_task_already_assigned", `task is already assigned to ${task.assigned_node_id}`);
        }
        if (task.state === "UNKNOWN" || task.state === "RECONCILIATION_REQUIRED") {
          throw new FederationError("federation_task_reconciliation_required", "task needs operator reconciliation before reassignment");
        }
        if (!["CREATED", "QUEUED"].includes(task.state)) {
          throw new FederationError("federation_task_invalid_transition", `cannot assign from ${task.state}`);
        }
        const assigneeNode = p.assignee_node_id;
        const assigneeAgent = p.assignee_agent_id;
        if (typeof assigneeNode !== "string" || typeof assigneeAgent !== "string" || !isSafeToken(assigneeAgent, 200)) {
          throw new FederationError("federation_request_invalid", "assignee_node_id/assignee_agent_id are required");
        }
        const resolution = this.resolveRequester(assigneeNode);
        if (!resolution.ok || !resolution.publicKey) {
          throw new FederationError(resolution.code ?? "federation_not_paired", resolution.detail ?? "assignee is not authorized");
        }
        task.assigned_node_id = assigneeNode;
        task.assigned_agent_id = assigneeAgent;
        task.assignment_generation += 1;
        task.attempt = null;
        task.state = "ASSIGNED";
        task.updated_at = iso(now);
        task.version += 1;
        this.recordEvent("task.assigned", requester, {
          task_id: task.task_id,
          assignee_node_id: assigneeNode,
          assignee_agent_id: assigneeAgent,
        });
        return { result: { task: clone(task) } };
      }
      case "task.claim": {
        const task = this.taskOrThrow(p.task_id);
        const expected = this.expectedVersion(p);
        this.checkVersion(task, expected);
        if (task.state !== "ASSIGNED" || task.assigned_node_id === null || task.assigned_agent_id === null) {
          throw new FederationError("federation_task_invalid_transition", `cannot claim from ${task.state}`);
        }
        const agentId = this.holderAgent(p);
        if (requester !== task.assigned_node_id || agentId !== task.assigned_agent_id) {
          throw new FederationError("federation_lock_denied", "claim must come from the assigned node and agent");
        }
        if (task.attempt && task.attempt.claim_expires_at_ms > now) {
          throw new FederationError("federation_task_invalid_transition", "task already has an active claim");
        }
        const leaseMs = Math.min(COORDINATION_MAX_CLAIM_LEASE_MS, Math.max(50, normalizeLeaseMs(p.lease_ms, COORDINATION_DEFAULT_CLAIM_LEASE_MS)));
        task.attempt_seq += 1;
        task.claim_fence_high_water += 1;
        const attemptId = `att_${ulid(now)}`;
        task.attempt = {
          attempt_id: attemptId,
          attempt_seq: task.attempt_seq,
          claim_fence: task.claim_fence_high_water,
          node_id: requester,
          agent_id: agentId,
          state: "ACTIVE",
          claimed_at: iso(now),
          claim_expires_at: iso(now + leaseMs),
          claim_expires_at_ms: now + leaseMs,
          acknowledged_at: null,
          started_at: null,
          last_progress_at: null,
          progress_count: 0,
          irreversible_started: false,
        };
        task.state = "CLAIMED";
        task.updated_at = iso(now);
        task.version += 1;
        this.recordEvent("task.claimed", requester, {
          task_id: task.task_id,
          attempt_id: attemptId,
          attempt_seq: task.attempt_seq,
          claim_fence: task.attempt.claim_fence,
        });
        return { result: { task: clone(task), attempt: clone(task.attempt) } };
      }
      case "task.acknowledge":
      case "task.progress":
      case "task.renew": {
        const task = this.taskOrThrow(p.task_id);
        const expected = this.expectedVersion(p);
        this.checkVersion(task, expected);
        const attempt = this.requireAttempt(task, p, requester, now);
        if (request.action === "task.acknowledge") {
          if (task.state !== "CLAIMED") {
            throw new FederationError("federation_task_invalid_transition", `cannot acknowledge from ${task.state}`);
          }
          task.state = "ACKNOWLEDGED";
          attempt.state = "ACKNOWLEDGED";
          attempt.acknowledged_at = iso(now);
        } else if (request.action === "task.progress") {
          if (!["CLAIMED", "ACKNOWLEDGED", "IN_PROGRESS"].includes(task.state)) {
            throw new FederationError("federation_task_invalid_transition", `cannot progress from ${task.state}`);
          }
          if (p.irreversible_action_started === true) {
            if (!task.irreversible) {
              throw new FederationError("federation_request_invalid", "irreversible action is not declared on this task");
            }
            attempt.irreversible_started = true;
          }
          if (task.state !== "IN_PROGRESS") {
            task.state = "IN_PROGRESS";
            attempt.started_at = iso(now);
          }
          attempt.state = task.attempt?.state === "ACKNOWLEDGED" || attempt.state === "ACTIVE" ? "IN_PROGRESS" : attempt.state;
          attempt.progress_count += 1;
          attempt.last_progress_at = iso(now);
        }
        const leaseMs = Math.min(COORDINATION_MAX_CLAIM_LEASE_MS, Math.max(50, normalizeLeaseMs(p.lease_ms, COORDINATION_DEFAULT_CLAIM_LEASE_MS)));
        attempt.claim_expires_at_ms = now + leaseMs;
        attempt.claim_expires_at = iso(attempt.claim_expires_at_ms);
        task.updated_at = iso(now);
        task.version += 1;
        this.recordEvent(request.action === "task.progress" ? "task.progressed" : `task.${request.action.split(".")[1]}`, requester, {
          task_id: task.task_id,
          attempt_id: attempt.attempt_id,
          claim_fence: attempt.claim_fence,
        });
        return { result: { task: clone(task), attempt: clone(attempt) } };
      }
      case "task.complete": {
        const task = this.taskOrThrow(p.task_id);
        const expected = this.expectedVersion(p);
        this.checkVersion(task, expected);
        const attempt = this.requireAttempt(task, p, requester, now);
        if (!["ACKNOWLEDGED", "IN_PROGRESS"].includes(task.state)) {
          throw new FederationError("federation_task_invalid_transition", `cannot complete from ${task.state}`);
        }
        attempt.state = "COMPLETED";
        task.state = "COMPLETED";
        task.terminal_at = iso(now);
        task.result = isRecord(p.result) ? clone(p.result) : null;
        task.attempt = null;
        task.last_attempt_id = attempt.attempt_id;
        task.updated_at = iso(now);
        task.version += 1;
        const revoked = this.revokeTaskLocks(task.task_id, now, "TASK_COMPLETED", requester);
        this.recordEvent("task.completed", requester, {
          task_id: task.task_id,
          attempt_id: attempt.attempt_id,
          claim_fence: attempt.claim_fence,
          revoked_lock_ids: revoked,
        });
        return { result: { task: clone(task), attempt: clone(attempt), revoked_lock_ids: revoked } };
      }
      case "task.fail": {
        const task = this.taskOrThrow(p.task_id);
        const expected = this.expectedVersion(p);
        this.checkVersion(task, expected);
        const attempt = this.requireAttempt(task, p, requester, now);
        if (!["CLAIMED", "ACKNOWLEDGED", "IN_PROGRESS"].includes(task.state)) {
          throw new FederationError("federation_task_invalid_transition", `cannot fail from ${task.state}`);
        }
        const uncertain = p.uncertain === true
          || (task.irreversible && attempt.irreversible_started && p.uncertain !== false);
        attempt.state = uncertain ? "UNKNOWN" : "FAILED";
        task.last_attempt_id = attempt.attempt_id;
        task.attempt = null;
        task.result = isRecord(p.result) ? clone(p.result) : null;
        task.updated_at = iso(now);
        let revoked: string[] = [];
        if (uncertain) {
          task.state = "UNKNOWN";
          task.reconciliation_required = true;
          task.unknown_reason = "ambiguous_irreversible_outcome";
          this.recordEvent("task.unknown", requester, {
            task_id: task.task_id,
            attempt_id: attempt.attempt_id,
            reason: "ambiguous_irreversible_outcome",
          });
        } else {
          task.state = "FAILED";
          task.terminal_at = iso(now);
          revoked = this.revokeTaskLocks(task.task_id, now, "TASK_FAILED", requester);
          this.recordEvent("task.failed", requester, {
            task_id: task.task_id,
            attempt_id: attempt.attempt_id,
            revoked_lock_ids: revoked,
          });
        }
        task.version += 1;
        return { result: { task: clone(task), attempt: clone(attempt), revoked_lock_ids: revoked } };
      }
      case "task.cancel": {
        const task = this.taskOrThrow(p.task_id);
        if (task.state === "CANCELLED") {
          return { result: { task: clone(task), revoked_lock_ids: [], already_cancelled: true } };
        }
        if (["COMPLETED", "FAILED"].includes(task.state)) {
          throw new FederationError("federation_task_invalid_transition", `cannot cancel terminal task in ${task.state}`);
        }
        if (task.state === "UNKNOWN" || task.state === "RECONCILIATION_REQUIRED") {
          throw new FederationError("federation_task_reconciliation_required", "ambiguous task must be reconciled, not cancelled");
        }
        if (task.attempt) {
          task.last_attempt_id = task.attempt.attempt_id;
          task.attempt.state = "CANCELLED";
          task.attempt = null;
        }
        task.state = "CANCELLED";
        task.terminal_at = iso(now);
        task.reconciliation_required = false;
        task.updated_at = iso(now);
        task.version += 1;
        const revoked = this.revokeTaskLocks(task.task_id, now, "TASK_CANCELLED", requester);
        this.recordEvent("task.cancelled", requester, {
          task_id: task.task_id,
          revoked_lock_ids: revoked,
        });
        return { result: { task: clone(task), revoked_lock_ids: revoked, already_cancelled: false } };
      }
      case "task.handoff": {
        const task = this.taskOrThrow(p.task_id);
        const expected = this.expectedVersion(p);
        this.checkVersion(task, expected);
        if (task.assigned_node_id === null || task.assigned_node_id !== requester) {
          throw new FederationError("federation_lock_denied", "handoff must come from the current assigned node");
        }
        if (task.state === "UNKNOWN" || task.state === "RECONCILIATION_REQUIRED") {
          throw new FederationError("federation_task_reconciliation_required", "ambiguous task must be reconciled before handoff");
        }
        if (!["ASSIGNED", "CLAIMED", "ACKNOWLEDGED", "IN_PROGRESS"].includes(task.state)) {
          throw new FederationError("federation_task_invalid_transition", `cannot hand off from ${task.state}`);
        }
        const toNode = p.to_node_id;
        const toAgent = p.to_agent_id;
        if (typeof toNode !== "string" || typeof toAgent !== "string" || !isSafeToken(toAgent, 200) || toNode === requester) {
          throw new FederationError("federation_request_invalid", "to_node_id/to_agent_id are invalid");
        }
        const resolution = this.resolveRequester(toNode);
        if (!resolution.ok || !resolution.publicKey) {
          throw new FederationError(resolution.code ?? "federation_not_paired", resolution.detail ?? "handoff target is not authorized");
        }
        if (task.attempt) {
          task.last_attempt_id = task.attempt.attempt_id;
          task.attempt.state = "HANDED_OFF";
          task.attempt = null;
        }
        task.assigned_node_id = toNode;
        task.assigned_agent_id = toAgent;
        task.assignment_generation += 1;
        task.handoff_count += 1;
        task.state = "ASSIGNED";
        task.updated_at = iso(now);
        task.version += 1;
        const revoked = this.revokeTaskLocks(task.task_id, now, "TASK_HANDOFF", requester);
        this.recordEvent("task.handed_off", requester, {
          task_id: task.task_id,
          to_node_id: toNode,
          to_agent_id: toAgent,
          revoked_lock_ids: revoked,
        });
        return { result: { task: clone(task), revoked_lock_ids: revoked } };
      }
      case "task.reconcile": {
        const task = this.taskOrThrow(p.task_id);
        const expected = this.expectedVersion(p);
        this.checkVersion(task, expected);
        if (!["UNKNOWN", "RECONCILIATION_REQUIRED"].includes(task.state)) {
          throw new FederationError("federation_task_invalid_transition", `task is not awaiting reconciliation (${task.state})`);
        }
        const decision = p.decision;
        if (decision !== "COMPLETED" && decision !== "FAILED" && decision !== "REQUEUE") {
          throw new FederationError("federation_request_invalid", "reconcile decision must be COMPLETED, FAILED or REQUEUE");
        }
        task.reconciliation_required = false;
        task.unknown_reason = null;
        task.updated_at = iso(now);
        let revoked: string[] = [];
        if (decision === "REQUEUE") {
          task.assigned_node_id = null;
          task.assigned_agent_id = null;
          task.attempt = null;
          task.state = "QUEUED";
          revoked = this.revokeTaskLocks(task.task_id, now, "TASK_RECONCILED_REQUEUE", requester);
        } else {
          task.state = decision;
          task.terminal_at = iso(now);
          task.attempt = null;
          revoked = this.revokeTaskLocks(task.task_id, now, `TASK_RECONCILED_${decision}`, requester);
        }
        task.version += 1;
        this.recordEvent("task.reconciled", requester, {
          task_id: task.task_id,
          decision,
          revoked_lock_ids: revoked,
        });
        return { result: { task: clone(task), revoked_lock_ids: revoked } };
      }
      case "task.inspect": {
        const task = this.taskOrThrow(p.task_id);
        return { result: { task: clone(task) } };
      }
      case "coordination.sync": {
        const locks = this.activeLocksForNode(requester, now);
        const tasks = Object.values(this.ledger.tasks).filter(
          (task) => task.workspace_id === this.workspaceId
            && task.assigned_node_id === requester
            && !COORDINATION_TASK_TERMINAL.includes(task.state),
        );
        return {
          result: {
            authority_epoch: this.ledger.authority_epoch,
            locks: clone(locks),
            tasks: clone(tasks),
            fences: clone(this.ledger.fences),
          },
        };
      }
      default:
        throw new FederationError("federation_request_invalid", "unsupported coordination action");
    }
  }

  private requireAttempt(
    task: CoordinationTaskRecord,
    payload: Record<string, unknown>,
    requester: string,
    now: number,
  ): CoordinationTaskAttempt {
    if (!task.attempt) {
      throw new FederationError("federation_task_stale_attempt", "task has no active attempt");
    }
    const attemptId = payload.attempt_id;
    if (typeof attemptId !== "string" || !FEDERATION_COORDINATION_ATTEMPT_ID_RE.test(attemptId)) {
      throw new FederationError("federation_request_invalid", "attempt_id is invalid");
    }
    if (task.attempt.attempt_id !== attemptId) {
      throw new FederationError("federation_task_stale_attempt", "attempt_id is not the current attempt");
    }
    if (payload.claim_fence !== undefined) {
      if (typeof payload.claim_fence !== "number" || payload.claim_fence !== task.attempt.claim_fence) {
        throw new FederationError("federation_task_fence_stale", "claim_fence does not match the current attempt");
      }
    }
    if (task.attempt.node_id !== requester) {
      throw new FederationError("federation_lock_denied", "attempt is owned by another node");
    }
    if (payload.agent_id !== undefined
      && (typeof payload.agent_id !== "string" || payload.agent_id !== task.attempt.agent_id)) {
      throw new FederationError("federation_lock_denied", "attempt is owned by another agent");
    }
    if (task.attempt.claim_expires_at_ms <= now) {
      throw new FederationError("federation_task_claim_expired", "claim lease expired");
    }
    return task.attempt;
  }

  private pruneOldLocks(): void {
    const finished = Object.values(this.ledger.locks)
      .filter((lock) => lock.status !== "GRANTED")
      .sort((a, b) => Date.parse(a.status_changed_at) - Date.parse(b.status_changed_at));
    while (Object.keys(this.ledger.locks).length > COORDINATION_MAX_LOCKS && finished.length > 0) {
      const victim = finished.shift();
      if (victim) delete this.ledger.locks[victim.lock_id];
    }
  }

  /**
   * Revoke everything held by a node (local revocation broadcast or operator
   * action). The revoked node cannot acquire, renew, claim or complete after
   * this; its queued authority responses are not resent.
   */
  applyRevocation(nodeId: string, reason = "NODE_REVOKED"): { revoked_lock_ids: string[]; affected_task_ids: string[] } {
    const now = this.effectiveNow();
    this.sweep(now);
    const revokedLocks: string[] = [];
    for (const lock of Object.values(this.ledger.locks)) {
      if (lock.status !== "GRANTED" || lock.holder_node_id !== nodeId) continue;
      lock.status = "REVOKED";
      lock.status_changed_at = iso(now);
      lock.release_reason = reason;
      revokedLocks.push(lock.lock_id);
      this.recordEvent("lock.revoked", nodeId, {
        resource_id: lock.canonical_resource_id,
        lock_id: lock.lock_id,
        fence: lock.fence,
        reason,
      });
    }
    const affectedTasks: string[] = [];
    for (const task of Object.values(this.ledger.tasks)) {
      if (task.assigned_node_id !== nodeId) continue;
      if (COORDINATION_TASK_TERMINAL.includes(task.state)) continue;
      if (task.state === "UNKNOWN" || task.state === "RECONCILIATION_REQUIRED") {
        affectedTasks.push(task.task_id);
        continue;
      }
      const irreversibleStarted = task.attempt?.irreversible_started && task.irreversible;
      if (task.attempt) {
        task.last_attempt_id = task.attempt.attempt_id;
        task.attempt.state = "EXPIRED";
        task.attempt = null;
      }
      task.assigned_node_id = null;
      task.assigned_agent_id = null;
      task.attempt = null;
      task.updated_at = iso(now);
      if (irreversibleStarted) {
        task.state = "UNKNOWN";
        task.reconciliation_required = true;
        task.unknown_reason = "node_revoked_after_irreversible_start";
        this.recordEvent("task.unknown", nodeId, {
          task_id: task.task_id,
          reason: "node_revoked_after_irreversible_start",
        });
      } else {
        task.state = "QUEUED";
        this.recordEvent("task.requeued", nodeId, {
          task_id: task.task_id,
          reason,
        });
      }
      task.version += 1;
      this.revokeTaskLocks(task.task_id, now, reason, nodeId);
      affectedTasks.push(task.task_id);
    }
    this.recordEvent("node.revoked", nodeId, {
      revoked_lock_ids: revokedLocks,
      affected_task_ids: affectedTasks,
      reason,
    });
    this.persist();
    return { revoked_lock_ids: revokedLocks, affected_task_ids: affectedTasks };
  }

  snapshot(): Record<string, unknown> {
    const now = this.effectiveNow();
    this.sweep(now);
    this.persist();
    return {
      schema: "usb-mesh-coordination-authority-snapshot/v1",
      workspace_id: this.workspaceId,
      authority_node_id: this.authorityNodeId,
      authority_epoch: this.ledger.authority_epoch,
      clock: {
        effective_now: iso(now),
        last_observed_at_ms: this.ledger.last_observed_at_ms,
        rollback_detected: this.clockRollbackObserved,
      },
      fences: clone(this.ledger.fences),
      active_locks: clone(Object.values(this.ledger.locks).filter((lock) => lock.status === "GRANTED")),
      lock_count: Object.keys(this.ledger.locks).length,
      tasks: clone(Object.values(this.ledger.tasks)),
      request_high_water: clone(this.ledger.request_high_water),
      recent_events: clone(this.ledger.events.slice(-64)),
    };
  }
}

function actionNeedsOperator(action: CoordinationAction): CoordinationOperatorScope["action"] | null {
  if (action === "lock.revoke") return "coordination.lock_revoke";
  if (action === "task.cancel") return "coordination.task_cancel";
  if (action === "task.reconcile") return "coordination.task_reconcile";
  return null;
}

function operatorTarget(request: CoordinationRequest): string {
  if (request.action === "lock.revoke") return canonicalCoordinationResource(request.payload.resource);
  const taskId = request.payload.task_id;
  if (typeof taskId !== "string") throw new FederationError("federation_request_invalid", "task_id is required");
  return taskId;
}

/* ------------------------------------------------------------------ */
/* Node-side coordinator                                               */
/* ------------------------------------------------------------------ */

export interface CoordinatorLocalPermissionInput {
  taskId: string;
  agentId: string;
  requiredCapability: string | null;
  operation: "claim" | "acknowledge" | "progress" | "complete" | "fail";
}

export interface CoordinatorLocalPermissionDecision {
  ok: boolean;
  detail?: string;
}

export interface FederationCoordinatorOptions {
  node: import("./node.js").FederationNode;
  workspaceId: string;
  designation: CoordinationAuthorityDesignation;
  localAuthority?: CoordinationAuthority | null;
  now?: () => number;
  timeoutMs?: number;
  /** Local execution permission. Default denies: an assignment is not permission. */
  authorizeLocalAgent?: (input: CoordinatorLocalPermissionInput) => CoordinatorLocalPermissionDecision;
  /** Test/embedding override; defaults to this node's operator or a workspace-pinned operator key. */
  isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
}

interface PendingRequest {
  resolve: (response: CoordinationResponse) => void;
  reject: (error: FederationError) => void;
  timer: NodeJS.Timeout;
  e2eKey: E2eKeyEntry;
  expected: {
    authorityNodeId: string;
    authorityPublicKey: string;
    workspaceId: string;
    requesterNodeId: string;
    requestId: string;
    requestSeq: number;
    action: CoordinationAction;
  };
}

/**
 * Node-side coordinator: signs requests with the node key, sends them through
 * the relay (or directly to a local authority), verifies every signed
 * response, and pins authority epoch + resource fence high-water locally so a
 * rolled-back authority cannot make an old token look new.
 */
export class FederationCoordinator {
  readonly node: import("./node.js").FederationNode;
  readonly workspaceId: string;
  readonly designation: CoordinationAuthorityDesignation;
  readonly localAuthority: CoordinationAuthority | null;
  private readonly now: () => number;
  private readonly timeoutMs: number;
  private readonly authorizeLocalAgent: (input: CoordinatorLocalPermissionInput) => CoordinatorLocalPermissionDecision;
  private readonly pending = new Map<string, PendingRequest>();
  private readonly client: CoordinationClientState;
  private readonly knownTasks = new Map<string, { requiredCapability: string | null; title: string }>();
  private readonly unsubscribeRevocation: () => void;
  private closed = false;

  constructor(options: FederationCoordinatorOptions) {
    this.node = options.node;
    this.workspaceId = options.workspaceId;
    this.designation = options.designation;
    this.localAuthority = options.localAuthority ?? null;
    this.now = options.now ?? Date.now;
    this.timeoutMs = Math.max(100, options.timeoutMs ?? 5_000);
    this.authorizeLocalAgent = options.authorizeLocalAgent ?? (() => ({
      ok: false,
      detail: "local execution policy is not configured; assignment is not permission",
    }));
    if (this.designation.workspace_id !== options.workspaceId) {
      throw new FederationError("federation_workspace_mismatch", "authority designation is for another workspace");
    }
    if (typeof this.designation.authority_e2e_public_key !== "string"
      || typeof this.designation.authority_e2e_key_id !== "string") {
      throw new FederationError(
        "federation_coordination_e2e_required",
        "authority designation lacks a coordination E2E key; re-issue the operator-signed designation",
      );
    }
    if (coordinationE2eKeyId(this.designation.authority_e2e_public_key) !== this.designation.authority_e2e_key_id) {
      throw new FederationError("federation_coordination_e2e_key_mismatch", "authority designation E2E key id is invalid");
    }
    const existing = readCoordinationClientState(this.node.stateRoot);
    if (existing) {
      if (existing.workspace_id !== options.workspaceId || existing.node_id !== this.node.identity.node_id) {
        throw new FederationError("federation_authority_rollback", "coordination client state belongs to another node/workspace");
      }
      this.client = existing;
    } else {
      this.client = {
        schema: FEDERATION_COORDINATION_CACHE_SCHEMA,
        workspace_id: options.workspaceId,
        node_id: this.node.identity.node_id,
        authority_node_id: this.designation.authority_node_id,
        next_request_seq: 1,
        authority_epoch_high_water: 0,
        fence_high_water: {},
        task_claim_fence_high_water: {},
        last_sync_at: null,
        checkpoint_seq_high_water: 0,
        checkpoint_hash: null,
      };
    }
    this.client.checkpoint_seq_high_water = this.client.checkpoint_seq_high_water ?? 0;
    this.client.checkpoint_hash = this.client.checkpoint_hash ?? null;

    const federationState = this.node.store.load();
    const operatorAuthorized = options.isOperatorAuthorized ?? ((publicKey: string) => {
      if (this.node.operator?.public_key === publicKey) return true;
      return federationState !== null && isOperatorPinned(federationState, publicKey, options.workspaceId);
    });
    const observedHighWater = this.client.authority_epoch_high_water > 0
      || Object.keys(this.client.fence_high_water).length > 0
      || Object.keys(this.client.task_claim_fence_high_water).length > 0
      || (this.client.checkpoint_seq_high_water ?? 0) > 0;
    const sameAuthority = this.client.authority_node_id === this.designation.authority_node_id;

    if (this.localAuthority) {
      if (this.localAuthority.authorityNodeId !== this.designation.authority_node_id
        || this.localAuthority.workspaceId !== options.workspaceId) {
        throw new FederationError("federation_authority_rollback", "local authority does not match the designation");
      }
      // The authority node trusts its own durable ledger (the source of
      // truth); it does not need an external checkpoint to seed itself.
      this.client.authority_node_id = this.designation.authority_node_id;
      this.client.authority_epoch_high_water = Math.max(
        this.client.authority_epoch_high_water,
        this.localAuthority.ledger.authority_epoch,
      );
      for (const [resource, value] of Object.entries(this.localAuthority.ledger.fences)) {
        this.client.fence_high_water[resource] = Math.max(
          this.client.fence_high_water[resource] ?? 0,
          value.fence_high_water,
        );
      }
      for (const task of Object.values(this.localAuthority.ledger.tasks)) {
        this.client.task_claim_fence_high_water[task.task_id] = Math.max(
          this.client.task_claim_fence_high_water[task.task_id] ?? 0,
          task.claim_fence_high_water,
        );
      }
    } else {
      const checkpointRaw = readCoordinationCheckpointConfig(this.node.stateRoot);
      let checkpoint: CoordinationCheckpoint | null = null;
      if (checkpointRaw !== null) {
        const verified = verifyCoordinationCheckpoint(checkpointRaw, {
          expectedWorkspaceId: options.workspaceId,
          expectedAuthorityNodeId: this.designation.authority_node_id,
          expectedAuthorityPublicKey: this.designation.authority_public_key,
          expectedAuthorityEpoch: this.designation.epoch,
          expectedAuthorityGenesisPublicKey: this.designation.authority_genesis_public_key,
          expectedAuthorityKeyGeneration: this.designation.authority_key_generation,
          expectedAuthorityRotationChain: this.designation.authority_rotation_chain,
          isOperatorAuthorized: operatorAuthorized,
        });
        if (!verified.ok || !verified.checkpoint) {
          throw new FederationError(
            verified.code ?? "federation_authority_checkpoint_invalid",
            verified.detail,
          );
        }
        checkpoint = verified.checkpoint;
      }
      if ((this.designation.authority_rotation_chain?.length ?? 0) > 0 && !checkpoint) {
        throw new FederationError(
          "federation_authority_bootstrap_required",
          "a rotated authority key requires an operator-signed checkpoint before use",
        );
      }
      if (!sameAuthority) {
        // An operator may re-designate another authority node, but only with
        // a fresh operator-signed checkpoint for that authority. Old fence
        // high-water belongs to the old authority's key namespace.
        if (!checkpoint) {
          throw new FederationError(
            "federation_authority_bootstrap_required",
            "a new authority node requires an operator-signed bootstrap checkpoint",
          );
        }
        this.client.authority_node_id = this.designation.authority_node_id;
        this.client.authority_epoch_high_water = checkpoint.authority_epoch;
        this.client.fence_high_water = { ...checkpoint.fence_high_water };
        this.client.task_claim_fence_high_water = { ...checkpoint.task_claim_fence_high_water };
        this.client.checkpoint_seq_high_water = checkpoint.checkpoint_seq;
        this.client.checkpoint_hash = coordinationCheckpointHash(checkpoint);
        // Request sequence high-water belongs to the previous authority's
        // namespace; the new authority starts its own sequence window.
        this.client.next_request_seq = 1;
        this.client.last_sync_at = null;
      } else if (checkpoint) {
        this.applyCheckpoint(checkpoint);
      } else if (!observedHighWater) {
        // A brand-new client has no external witness; accept no authority
        // response until the operator supplies a fresh signed checkpoint.
        throw new FederationError(
          "federation_authority_bootstrap_required",
          "a fresh client requires an operator-signed authority checkpoint before coordination can be used",
        );
      }
    }

    // A designation may move the authority only by explicit operator action;
    // a client state carrying a higher epoch than the designation is rollback.
    if (this.client.authority_epoch_high_water > this.designation.epoch) {
      throw new FederationError("federation_authority_rollback", "authority designation epoch is below the pinned client high-water");
    }
    writeCoordinationClientState(this.node.stateRoot, this.client);
    this.node.setCoordinationHandler((message) => {
      this.handleMessage(message);
    });
    this.unsubscribeRevocation = this.node.onRevocation((nodeId) => {
      if (nodeId === this.node.identity.node_id) {
        this.failPending(new FederationError("federation_revoked", "this node was revoked"));
      }
    });
  }

  private applyCheckpoint(checkpoint: CoordinationCheckpoint): void {
    const hash = coordinationCheckpointHash(checkpoint);
    const storedSeq = this.client.checkpoint_seq_high_water ?? 0;
    const storedHash = this.client.checkpoint_hash ?? null;
    if (storedSeq > 0) {
      if (checkpoint.checkpoint_seq < storedSeq) {
        throw new FederationError("federation_authority_checkpoint_rollback", "authority checkpoint sequence regressed");
      }
      if (checkpoint.checkpoint_seq === storedSeq) {
        if (hash !== storedHash) {
          throw new FederationError("federation_authority_checkpoint_rollback", "authority checkpoint hash differs at the same sequence");
        }
      } else if (checkpoint.checkpoint_seq !== storedSeq + 1
        || checkpoint.previous_checkpoint_hash !== storedHash) {
        throw new FederationError("federation_authority_checkpoint_rollback", "authority checkpoint chain continuity is broken");
      }
    }
    // For a pre-7.4 client (observed high-water, no stored checkpoint) the
    // operator-signed checkpoint is the first external anchor; for a fresh
    // client it is the bootstrap anchor. Never lower a local high-water.
    if (checkpoint.authority_epoch < this.client.authority_epoch_high_water) {
      throw new FederationError("federation_authority_rollback", "authority checkpoint epoch regressed below the client high-water");
    }
    this.client.authority_epoch_high_water = Math.max(
      this.client.authority_epoch_high_water,
      checkpoint.authority_epoch,
    );
    for (const [resource, fence] of Object.entries(checkpoint.fence_high_water)) {
      this.client.fence_high_water[resource] = Math.max(this.client.fence_high_water[resource] ?? 0, fence);
    }
    for (const [taskId, fence] of Object.entries(checkpoint.task_claim_fence_high_water)) {
      this.client.task_claim_fence_high_water[taskId] = Math.max(
        this.client.task_claim_fence_high_water[taskId] ?? 0,
        fence,
      );
    }
    if (checkpoint.checkpoint_seq >= storedSeq) {
      this.client.checkpoint_seq_high_water = checkpoint.checkpoint_seq;
      this.client.checkpoint_hash = hash;
    }
  }

  private handleMessage(message: unknown): void {
    if (this.closed) return;
    const type = isRecord(message) ? message.type : null;
    if (type === "coordination.request") {
      const request = (message as { request?: unknown }).request;
      if (!this.localAuthority) {
        // Not the authority configured for this workspace: send no forged
        // response. The requester times out fail-closed.
        return;
      }
      let response: CoordinationResponse;
      try {
        response = this.localAuthority.handleRequest(request, { requireE2e: true });
      } catch {
        // Fail closed: a malformed protected request produces no forged or
        // plaintext response. The requester times out and cannot assume a grant.
        return;
      }
      if (this.node.sendFrame({
        type: "coordination.response",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        response,
      })) return;
      return;
    }
    if (type === "coordination.response") {
      const response = (message as { response?: unknown }).response;
      if (!isRecord(response) || typeof response.request_id !== "string") return;
      const pending = this.pending.get(response.request_id);
      if (!pending) return;
      const verified = verifyCoordinationResponse(response, pending.expected);
      if (!verified.ok || !verified.response) {
        this.pending.delete(response.request_id);
        clearTimeout(pending.timer);
        pending.reject(new FederationError(verified.code ?? "federation_signature_invalid", verified.detail));
        return;
      }
      let opened: CoordinationResponse;
      try {
        opened = this.openResponse(verified.response, pending.e2eKey);
      } catch (error) {
        this.pending.delete(response.request_id);
        clearTimeout(pending.timer);
        pending.reject(error instanceof FederationError
          ? error
          : new FederationError("federation_decrypt_failed", "coordination response E2E open failed"));
        return;
      }
      const accepted = this.acceptResponse(opened);
      this.pending.delete(response.request_id);
      clearTimeout(pending.timer);
      if (!accepted.ok) {
        pending.reject(new FederationError(accepted.code ?? "federation_authority_rollback", accepted.detail));
        return;
      }
      pending.resolve(opened);
    }
  }

  private openResponse(response: CoordinationResponse, e2eKey: E2eKeyEntry): CoordinationResponse {
    const envelope = response.result_e2e;
    if (!envelope) {
      throw new FederationError(
        "federation_coordination_e2e_required",
        "coordination response is not E2E-protected; refusing a silent plaintext downgrade",
      );
    }
    const plaintext = decryptCoordinationE2ePayload({
      envelope,
      kind: "response",
      context: responseE2eContext(response),
      recipient: e2eKey,
      expectedSenderPublicKey: this.designation.authority_e2e_public_key,
      expectedSenderKeyId: this.designation.authority_e2e_key_id,
    });
    let inner: unknown;
    try {
      inner = JSON.parse(plaintext.toString("utf8"));
    } catch {
      throw new FederationError("federation_decrypt_failed", "coordination response E2E plaintext is not valid JSON");
    }
    if (!isRecord(inner) || typeof inner.ok !== "boolean"
      || (inner.result !== null && !isRecord(inner.result))
      || (inner.error !== null && !isRecord(inner.error))) {
      throw new FederationError("federation_decrypt_failed", "coordination response E2E inner shape is invalid");
    }
    const opened: CoordinationResponse = {
      ...response,
      ok: inner.ok,
      result: inner.result as Record<string, unknown> | null,
      error: inner.error as { code: string; detail: string } | null,
    };
    delete opened.result_e2e;
    return opened;
  }

  private acceptResponse(response: CoordinationResponse): { ok: boolean; code?: FederationErrorCode; detail?: string } {
    if (response.authority_epoch < this.client.authority_epoch_high_water) {
      return { ok: false, code: "federation_authority_rollback", detail: "authority epoch regressed" };
    }
    if (response.authority_epoch > this.client.authority_epoch_high_water) {
      this.client.authority_epoch_high_water = response.authority_epoch;
    }
    const task = isRecord(response.result) && isRecord(response.result.task)
      ? response.result.task as unknown as CoordinationTaskRecord
      : null;
    if (task && typeof task.task_id === "string") {
      this.knownTasks.set(task.task_id, {
        requiredCapability: typeof task.required_capability === "string" ? task.required_capability : null,
        title: task.title,
      });
      if (typeof task.claim_fence_high_water === "number") {
        const seen = this.client.task_claim_fence_high_water[task.task_id] ?? 0;
        if (task.claim_fence_high_water < seen) {
          return { ok: false, code: "federation_task_fence_stale", detail: "task claim fence regressed" };
        }
        this.client.task_claim_fence_high_water[task.task_id] = task.claim_fence_high_water;
      }
    }
    const lock = isRecord(response.result) && isRecord(response.result.lock)
      ? response.result.lock as unknown as CoordinationLockRecord
      : null;
    if (lock && typeof lock.canonical_resource_id === "string" && typeof lock.fence === "number") {
      const seen = this.client.fence_high_water[lock.canonical_resource_id] ?? 0;
      if (lock.fence < seen) {
        return { ok: false, code: "federation_authority_rollback", detail: "lock fence regressed below the pinned high-water" };
      }
      this.client.fence_high_water[lock.canonical_resource_id] = lock.fence;
    }
    writeCoordinationClientState(this.node.stateRoot, this.client);
    return { ok: true };
  }

  private failPending(error: FederationError): void {
    for (const [id, pending] of this.pending) {
      clearTimeout(pending.timer);
      pending.reject(error);
      this.pending.delete(id);
    }
  }

  private requestPayload(action: CoordinationAction, payload: Record<string, unknown>): Record<string, unknown> {
    return { ...payload };
  }

  private authorityE2eKey(): { public_key: string; key_id: string } {
    return {
      public_key: this.designation.authority_e2e_public_key as string,
      key_id: this.designation.authority_e2e_key_id as string,
    };
  }

  private ensureOperational(): void {
    if (this.closed) throw new FederationError("federation_invalid_message", "coordinator is closed");
    const state = this.node.store.load();
    if (!state) throw new FederationError("federation_not_initialized", "federation is not initialized");
    if (state.state === "REVOKED" || state.revocations.some((entry) => entry.node_id === this.node.identity.node_id)) {
      throw new FederationError("federation_revoked", "this node is revoked");
    }
    if (state.workspace_id && state.workspace_id !== this.workspaceId) {
      throw new FederationError("federation_workspace_mismatch", "federation state is bound to another workspace");
    }
  }

  async execute(action: CoordinationAction, payload: Record<string, unknown>, options: { operator?: { action: CoordinationOperatorScope["action"]; targetId: string }; bypassRequestTimeout?: boolean } = {}): Promise<CoordinationResponse> {
    this.ensureOperational();
    const now = this.now();
    const requestId = `cr_${ulid(now)}`;
    const requestSeq = this.client.next_request_seq;
    let plaintextPayload = this.requestPayload(action, payload);
    if (options.operator) {
      const operator = this.node.operator;
      if (!operator) throw new FederationError("federation_operator_required", "operator identity is required for this action");
      const operatorAuth: CoordinationOperatorAuthorization = createCoordinationOperatorAuthorization({
        operator,
        workspaceId: this.workspaceId,
        authorityNodeId: this.designation.authority_node_id,
        action: options.operator.action,
        targetId: options.operator.targetId,
        requestId,
        now,
      });
      plaintextPayload = { ...plaintextPayload, operator_authorization: operatorAuth };
    }
    const metadata: Omit<CoordinationRequest, "signature" | "payload_e2e"> = {
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: requestId,
      request_seq: requestSeq,
      workspace_id: this.workspaceId,
      authority_node_id: this.designation.authority_node_id,
      requester_node_id: this.node.identity.node_id,
      action,
      payload: {},
      issued_at: iso(now),
      expires_at: iso(now + 60_000),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    };
    const authorityKey = this.authorityE2eKey();
    const e2eKey = generateCoordinationE2eKeyEntry(now);
    const envelope = encryptCoordinationE2ePayload({
      kind: "request",
      context: requestE2eContext(metadata),
      sender: e2eKey,
      recipientPublicKey: authorityKey.public_key,
      recipientKeyId: authorityKey.key_id,
      plaintext: canonicalJson(plaintextPayload),
      now,
    });
    const request = signCoordinationRequest({ ...metadata, payload_e2e: envelope }, this.node.identity);
    return this.sendRequest(request, action, now, e2eKey);
  }

  private async sendRequest(request: CoordinationRequest, action: CoordinationAction, now: number, e2eKey: E2eKeyEntry): Promise<CoordinationResponse> {
    this.client.next_request_seq = Math.max(this.client.next_request_seq + 1, request.request_seq + 1);
    writeCoordinationClientState(this.node.stateRoot, this.client);
    if (this.localAuthority) {
      const response = this.localAuthority.handleRequest(request);
      const pendingBase = {
        authorityNodeId: this.designation.authority_node_id,
        authorityPublicKey: this.designation.authority_public_key,
        workspaceId: this.workspaceId,
        requesterNodeId: this.node.identity.node_id,
        requestId: request.request_id,
        requestSeq: request.request_seq,
        action,
        ...((this.designation.authority_rotation_chain?.length ?? 0) > 0
          ? { authorityKeyring: authorityCurrentKeyring(this.designation) } : {}),
      };
      const verified = verifyCoordinationResponse(response, pendingBase);
      if (!verified.ok || !verified.response) {
        throw new FederationError(verified.code ?? "federation_signature_invalid", verified.detail);
      }
      const opened = this.openResponse(verified.response, e2eKey);
      const accepted = this.acceptResponse(opened);
      if (!accepted.ok) throw new FederationError(accepted.code ?? "federation_authority_rollback", accepted.detail);
      return opened;
    }
    if (!this.node.connected) {
      throw new FederationError("federation_authority_unavailable", "authority is unreachable; no cross-node grant was issued");
    }
    return new Promise<CoordinationResponse>((resolve, reject) => {
      const expected = {
        authorityNodeId: this.designation.authority_node_id,
        authorityPublicKey: this.designation.authority_public_key,
        workspaceId: this.workspaceId,
        requesterNodeId: this.node.identity.node_id,
        requestId: request.request_id,
        requestSeq: request.request_seq,
        action,
        ...((this.designation.authority_rotation_chain?.length ?? 0) > 0
          ? { authorityKeyring: authorityCurrentKeyring(this.designation) } : {}),
      };
      const timer = setTimeout(() => {
        if (!this.pending.has(request.request_id)) return;
        this.pending.delete(request.request_id);
        reject(new FederationError("federation_authority_unavailable", "authority did not answer; no grant can be assumed"));
      }, this.timeoutMs);
      timer.unref?.();
      this.pending.set(request.request_id, { resolve, reject, timer, expected, e2eKey });
      const sent = this.node.sendFrame({
        type: "coordination.request",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        request,
      });
      if (!sent) {
        clearTimeout(timer);
        this.pending.delete(request.request_id);
        reject(new FederationError("federation_authority_unavailable", "authority link is not open"));
      }
    });
  }

  private async call(action: CoordinationAction, payload: Record<string, unknown>, options: { operator?: { action: CoordinationOperatorScope["action"]; targetId: string } } = {}): Promise<Record<string, unknown>> {
    const response = await this.execute(action, payload, options);
    if (!response.ok) {
      throw new FederationError(
        (response.error?.code ?? "federation_request_invalid") as FederationErrorCode,
        response.error?.detail ?? "coordination request was rejected",
      );
    }
    return response.result ?? {};
  }

  async acquireLock(input: {
    resource: string;
    mode: LockMode;
    agentId: string;
    leaseMs?: number;
    taskId?: string | null;
    enforcement?: CoordinationEnforcementRequest;
  }): Promise<Record<string, unknown>> {
    return this.call("lock.acquire", {
      resource: input.resource,
      mode: input.mode,
      agent_id: input.agentId,
      lease_ms: input.leaseMs,
      task_id: input.taskId ?? null,
      ...(input.enforcement ? { enforcement: input.enforcement } : {}),
    });
  }

  async renewLock(input: { resource: string; lockId: string; fence: number; agentId: string; leaseMs?: number }): Promise<Record<string, unknown>> {
    return this.call("lock.renew", {
      resource: input.resource,
      lock_id: input.lockId,
      fence: input.fence,
      agent_id: input.agentId,
      lease_ms: input.leaseMs,
    });
  }

  async releaseLock(input: { resource: string; lockId: string; agentId: string; reason?: string }): Promise<Record<string, unknown>> {
    return this.call("lock.release", {
      resource: input.resource,
      lock_id: input.lockId,
      agent_id: input.agentId,
      reason: input.reason,
    });
  }

  async inspectLock(input: { resource?: string } = {}): Promise<Record<string, unknown>> {
    return this.call("lock.inspect", input.resource === undefined ? {} : { resource: input.resource });
  }

  async forceUnlock(input: { resource: string; lockId?: string; reason?: string }): Promise<Record<string, unknown>> {
    const resource = canonicalCoordinationResource(input.resource);
    return this.call("lock.revoke", {
      resource,
      lock_id: input.lockId,
      reason: input.reason,
    }, { operator: { action: "coordination.lock_revoke", targetId: resource } });
  }

  private requireLocalPermission(input: CoordinatorLocalPermissionInput): void {
    const decision = this.authorizeLocalAgent(input);
    if (!decision.ok) {
      throw new FederationError("federation_permission_required", decision.detail ?? "local execution permission denied");
    }
  }

  async createTask(input: {
    title: string;
    description?: string;
    irreversible?: boolean;
    requiredCapability?: string | null;
    agentId?: string;
  }): Promise<Record<string, unknown>> {
    return this.call("task.create", {
      title: input.title,
      description: input.description,
      irreversible: input.irreversible === true,
      required_capability: input.requiredCapability ?? null,
      agent_id: input.agentId,
    });
  }

  async assignTask(input: { taskId: string; assigneeNodeId: string; assigneeAgentId: string; expectedVersion: number }): Promise<Record<string, unknown>> {
    return this.call("task.assign", {
      task_id: input.taskId,
      assignee_node_id: input.assigneeNodeId,
      assignee_agent_id: input.assigneeAgentId,
      expected_version: input.expectedVersion,
    });
  }

  async claimTask(input: { taskId: string; agentId: string; expectedVersion: number; leaseMs?: number }): Promise<Record<string, unknown>> {
    const known = await this.ensureTaskMeta(input.taskId);
    this.requireLocalPermission({
      taskId: input.taskId,
      agentId: input.agentId,
      requiredCapability: known.requiredCapability,
      operation: "claim",
    });
    return this.call("task.claim", {
      task_id: input.taskId,
      agent_id: input.agentId,
      expected_version: input.expectedVersion,
      lease_ms: input.leaseMs,
    });
  }

  private attemptPayload(taskId: string, attemptId: string, claimFence: number, expectedVersion: number, extra: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      task_id: taskId,
      attempt_id: attemptId,
      claim_fence: claimFence,
      expected_version: expectedVersion,
      ...extra,
    };
  }

  private taskMeta(taskId: string): { requiredCapability: string | null } {
    return { requiredCapability: this.knownTasks.get(taskId)?.requiredCapability ?? null };
  }

  /**
   * Learn the task's required capability from the authority before applying
   * the local execution policy. A restart therefore cannot silently bypass a
   * capability check just because the local task cache is empty.
   */
  private async ensureTaskMeta(taskId: string): Promise<{ requiredCapability: string | null }> {
    if (!this.knownTasks.has(taskId)) {
      await this.inspectTask({ taskId });
    }
    return this.taskMeta(taskId);
  }

  async acknowledgeTask(input: { taskId: string; agentId: string; attemptId: string; claimFence: number; expectedVersion: number; leaseMs?: number }): Promise<Record<string, unknown>> {
    const meta = await this.ensureTaskMeta(input.taskId);
    this.requireLocalPermission({
      taskId: input.taskId,
      agentId: input.agentId,
      requiredCapability: meta.requiredCapability,
      operation: "acknowledge",
    });
    return this.call("task.acknowledge", this.attemptPayload(input.taskId, input.attemptId, input.claimFence, input.expectedVersion, { agent_id: input.agentId, lease_ms: input.leaseMs }));
  }

  async progressTask(input: { taskId: string; agentId: string; attemptId: string; claimFence: number; expectedVersion: number; leaseMs?: number; irreversibleActionStarted?: boolean }): Promise<Record<string, unknown>> {
    const meta = await this.ensureTaskMeta(input.taskId);
    this.requireLocalPermission({
      taskId: input.taskId,
      agentId: input.agentId,
      requiredCapability: meta.requiredCapability,
      operation: "progress",
    });
    return this.call("task.progress", this.attemptPayload(input.taskId, input.attemptId, input.claimFence, input.expectedVersion, {
      agent_id: input.agentId,
      lease_ms: input.leaseMs,
      irreversible_action_started: input.irreversibleActionStarted === true,
    }));
  }

  async renewTaskClaim(input: { taskId: string; agentId: string; attemptId: string; claimFence: number; expectedVersion: number; leaseMs?: number }): Promise<Record<string, unknown>> {
    return this.call("task.renew", this.attemptPayload(input.taskId, input.attemptId, input.claimFence, input.expectedVersion, { agent_id: input.agentId, lease_ms: input.leaseMs }));
  }

  async completeTask(input: { taskId: string; agentId: string; attemptId: string; claimFence: number; expectedVersion: number; result?: Record<string, unknown> }): Promise<Record<string, unknown>> {
    const meta = await this.ensureTaskMeta(input.taskId);
    this.requireLocalPermission({
      taskId: input.taskId,
      agentId: input.agentId,
      requiredCapability: meta.requiredCapability,
      operation: "complete",
    });
    return this.call("task.complete", this.attemptPayload(input.taskId, input.attemptId, input.claimFence, input.expectedVersion, {
      agent_id: input.agentId,
      result: input.result,
    }));
  }

  async failTask(input: { taskId: string; agentId: string; attemptId: string; claimFence: number; expectedVersion: number; uncertain?: boolean; result?: Record<string, unknown> }): Promise<Record<string, unknown>> {
    const meta = await this.ensureTaskMeta(input.taskId);
    this.requireLocalPermission({
      taskId: input.taskId,
      agentId: input.agentId,
      requiredCapability: meta.requiredCapability,
      operation: "fail",
    });
    return this.call("task.fail", this.attemptPayload(input.taskId, input.attemptId, input.claimFence, input.expectedVersion, {
      agent_id: input.agentId,
      uncertain: input.uncertain === true,
      result: input.result,
    }));
  }

  async cancelTask(input: { taskId: string; reason?: string }): Promise<Record<string, unknown>> {
    return this.call("task.cancel", { task_id: input.taskId, reason: input.reason }, {
      operator: { action: "coordination.task_cancel", targetId: input.taskId },
    });
  }

  async handoffTask(input: { taskId: string; toNodeId: string; toAgentId: string; expectedVersion: number; reason?: string }): Promise<Record<string, unknown>> {
    return this.call("task.handoff", {
      task_id: input.taskId,
      to_node_id: input.toNodeId,
      to_agent_id: input.toAgentId,
      expected_version: input.expectedVersion,
      reason: input.reason,
    });
  }

  async reconcileTask(input: { taskId: string; decision: "COMPLETED" | "FAILED" | "REQUEUE"; expectedVersion: number; reason?: string }): Promise<Record<string, unknown>> {
    return this.call("task.reconcile", {
      task_id: input.taskId,
      decision: input.decision,
      expected_version: input.expectedVersion,
      reason: input.reason,
    }, { operator: { action: "coordination.task_reconcile", targetId: input.taskId } });
  }

  async inspectTask(input: { taskId: string }): Promise<Record<string, unknown>> {
    return this.call("task.inspect", { task_id: input.taskId });
  }

  /** Reconnect reconciliation: pull authoritative holdings and drop stale local knowledge. */
  async reconcile(): Promise<Record<string, unknown>> {
    const result = await this.call("coordination.sync", {});
    this.client.last_sync_at = iso(this.now());
    if (isRecord(result.fences)) {
      for (const [resource, value] of Object.entries(result.fences)) {
        if (!isRecord(value) || typeof value.fence_high_water !== "number") continue;
        const seen = this.client.fence_high_water[resource] ?? 0;
        if (value.fence_high_water > seen) this.client.fence_high_water[resource] = value.fence_high_water;
      }
    }
    writeCoordinationClientState(this.node.stateRoot, this.client);
    return result;
  }

  pendingRequestIds(): string[] {
    return [...this.pending.keys()];
  }

  /** Read-only client retention diagnostics for soak/memory measurement. */
  diagnostics(): {
    pending: number;
    known_tasks: number;
    fence_high_water_entries: number;
    task_claim_fence_high_water_entries: number;
    next_request_seq: number;
  } {
    return {
      pending: this.pending.size,
      known_tasks: this.knownTasks.size,
      fence_high_water_entries: Object.keys(this.client.fence_high_water).length,
      task_claim_fence_high_water_entries: Object.keys(this.client.task_claim_fence_high_water).length,
      next_request_seq: this.client.next_request_seq,
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubscribeRevocation();
    this.node.setCoordinationHandler(null);
    this.failPending(new FederationError("federation_authority_unavailable", "coordinator closed"));
  }
}

export function coordinationTaskIsTerminal(task: Pick<CoordinationTaskRecord, "state">): boolean {
  return COORDINATION_TASK_TERMINAL.includes(task.state);
}

export { TASK_STATES as COORDINATION_TASK_STATES };
