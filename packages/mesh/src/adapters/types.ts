/**
 * Agent adapter contract (phase 6, adapters.md §2–§4, design-brief D6).
 *
 * An adapter is an agent connector, never an install target, launcher,
 * permission grant or execution path. This module fixes the vocabulary phase 6
 * verifies: three capability states, a reason, an evidence string ("how was
 * this verified?"), the four adapter families and the signed
 * `usb-mesh-adapter/v1` manifest.
 *
 * These types are additive: `identity/manifest.ts` keeps the phase-1 verification
 * shape untouched, and the names here are deliberately `V1`-suffixed so both can
 * be exported from the package index without collision (D11).
 */

export const ADAPTER_MANIFEST_V1_SCHEMA = "usb-mesh-adapter/v1";
export const EVIDENCE_SCHEMA = "usb-mesh-evidence/v1";
export const EVIDENCE_CHECKSUMS_SCHEMA = "usb-mesh-evidence-checksums/v1";
export const ADAPTER_BINDING_SCHEMA = "usb-mesh-adapter-binding/v1";

/** Lower-case states in prose, manifests and the registry. */
export const CAPABILITY_STATES = ["supported", "degraded", "unsupported"] as const;
export type CapabilityState = (typeof CAPABILITY_STATES)[number];

/**
 * `RUNTIME_OBSERVED` is the only method that may justify `supported`.
 * `DECLARED` means a verified manifest asserts it; `UNVERIFIED` means the
 * manifest is local and unsigned; `FIXTURE`/`SIMULATED` prove contract only.
 */
export const CAPABILITY_VERIFICATION_METHODS = [
  "RUNTIME_OBSERVED",
  "DECLARED",
  "FIXTURE",
  "UNVERIFIED",
] as const;
export type CapabilityVerificationMethod = (typeof CAPABILITY_VERIFICATION_METHODS)[number];

/**
 * The four families from adapters.md §7. They are descriptive of the transport
 * an adapter uses; family membership never implies a capability state.
 */
export const ADAPTER_FAMILIES = {
  A: "config-bound MCP",
  B: "SDK/socket",
  C: "MCP-polling-only",
  D: "one-shot CLI",
} as const;
export type AdapterFamily = keyof typeof ADAPTER_FAMILIES;

/** Closed capability vocabulary (adapters.md §4). Unknown ids are errors. */
export const CAPABILITY_IDS = [
  "presence",
  "messaging.direct",
  "messaging.team",
  "events.publish",
  "events.subscribe",
  "resources.lock",
  "tasks.claim",
  "tasks.report",
  "tasks.handoff",
  "observation.file_write",
  "observation.process",
  "identity.attestation",
] as const;
export type CapabilityId = (typeof CAPABILITY_IDS)[number];

export function isCapabilityId(value: unknown): value is CapabilityId {
  return typeof value === "string" && (CAPABILITY_IDS as readonly string[]).includes(value);
}

export function isCapabilityState(value: unknown): value is CapabilityState {
  return typeof value === "string" && (CAPABILITY_STATES as readonly string[]).includes(value);
}

/** One capability declaration inside a manifest. */
export interface CapabilityDeclaration {
  state: CapabilityState;
  /** Required for `degraded` and `unsupported`; also required for `supported`? No: evidence is. */
  reason?: string;
  /** How was this verified? Required for `supported` and `degraded`. */
  evidence?: string;
}

/**
 * Permission vocabulary. It borrows the plugin baseline's least-privilege shape
 * without becoming the plugin validator. `execute` and `remediation` can only be
 * `false`; `true` is a manifest error, not a default.
 */
export interface AdapterPermissions {
  filesystem?: "none" | "read-only";
  network?: false | "loopback";
  execute?: false;
  remediation?: false;
  /** Mesh scopes the adapter may request; intersected with operator approval. */
  mesh?: string[];
}

export const MESH_PERMISSION_SCOPES = [
  "register",
  "heartbeat",
  "message:direct",
  "message:team",
  "message:task",
  "task:read",
  "task:write",
  "decision:read",
  "decision:propose",
  "resource:lock",
  "mcp:tools",
] as const;
export type MeshPermissionScope = (typeof MESH_PERMISSION_SCOPES)[number];

/** The signed adapter manifest (adapters.md §4). */
export interface AdapterManifestV1 {
  schema: typeof ADAPTER_MANIFEST_V1_SCHEMA | string;
  adapter_id: string;
  adapter_version: string;
  supported_agents: string[];
  supported_protocol_versions: string[];
  capabilities: Record<string, CapabilityDeclaration>;
  required_permissions: AdapterPermissions;
  entrypoint: string;
  /** SHA-256 over the adapter's files (see `computeArtifactIntegrityHash`). */
  integrity_hash: string;
  /** Key id in the pinned trust bundle (`ed25519:<base32>`). */
  publisher_identity: string;
  /** base64url Ed25519 over the canonical document excluding `signature`. */
  signature?: string | null;
  not_before?: string;
  expires_at?: string;
}

/** A capability after normalization: state + reason + evidence + how verified. */
export interface CapabilityView {
  capability: CapabilityId;
  state: CapabilityState;
  reason: string | null;
  evidence: string | null;
  verification: CapabilityVerificationMethod;
}

/** Stable refusal codes (adapters.md §3.4, plus the window error). */
export const ADAPTER_REFUSAL_CODES = [
  "E_MANIFEST_SIGNATURE",
  "E_MANIFEST_INTEGRITY",
  "E_MANIFEST_SCHEMA",
  "E_MANIFEST_WINDOW",
  "E_PROTOCOL_VERSION",
  "E_CAPABILITY_UNDECLARED",
  "E_CAPABILITY_UNSUPPORTED",
  "E_TRUST_INSUFFICIENT",
  "E_SCOPE_VIOLATION",
  "E_REPLAY",
] as const;
export type AdapterRefusalCode = (typeof ADAPTER_REFUSAL_CODES)[number];

export class AdapterRefusal extends Error {
  readonly code: AdapterRefusalCode;
  readonly detail: string;

  constructor(code: AdapterRefusalCode, detail: string) {
    super(`${code}: ${detail}`);
    this.name = "AdapterRefusal";
    this.code = code;
    this.detail = detail;
  }
}

/** One evidence bundle operation (registration, heartbeat, round trip, lock/task). */
export interface EvidenceOperation {
  verified_at: string;
  detail: string;
  message_id?: string;
  task_id?: string;
  lock_id?: string;
  /** For a round trip: the id of the reply. */
  reply_message_id?: string;
}

/** `evidence.json` inside an evidence bundle. */
export interface EvidenceRecord {
  schema: typeof EVIDENCE_SCHEMA | string;
  adapter_id: string;
  /**
   * `runtime_observed` is the only class that can justify `supported`.
   * A `fixture` or `simulated` bundle proves contract conformance only and is
   * capped at `degraded` by `verifyEvidence`.
   */
  evidence_class: "runtime_observed" | "fixture" | "simulated";
  session_id: string;
  agent_id?: string;
  agent_version: string;
  adapter_version: string;
  protocol_version: string;
  os: string;
  node?: string;
  recorded_at: string;
  manifest_hash?: string;
  operations: {
    registration: EvidenceOperation;
    heartbeat: EvidenceOperation;
    message_round_trip: EvidenceOperation;
    task_or_lock: EvidenceOperation;
  };
  event_log_excerpt: string;
  audit_chain_segment: string;
  notes?: string;
}

export const EVIDENCE_REQUIRED_FILES = [
  "manifest.json",
  "evidence.json",
  "checksums.json",
  "events.jsonl",
  "audit.jsonl",
] as const;
export type EvidenceRequiredFile = (typeof EVIDENCE_REQUIRED_FILES)[number];

export const EVIDENCE_REQUIRED_OPERATIONS = [
  "registration",
  "heartbeat",
  "message_round_trip",
  "task_or_lock",
] as const;

export type EvidenceCapabilityState = "supported" | "degraded" | "unsupported";

export interface EvidenceVerification {
  adapter_id: string;
  evidence_dir: string;
  /** True only when every structural check passed. */
  structural_ok: boolean;
  /** The capability state the evidence justifies. Never `supported` on incomplete data. */
  state: EvidenceCapabilityState;
  reason: string;
  checks: string[];
  missing: string[];
  manifest_hash: string | null;
  evidence_class: string | null;
}

/** One row of the honest compatibility matrix (adapters.md §6). */
export interface AdapterMatrixRow {
  adapter_id: string;
  /** The exact first-column label in docs/agent-mesh/adapters.md §6. */
  doc_label: string;
  display_name: string;
  family: AdapterFamily;
  supported_agents: string[];
  /** The integration mechanism that actually exists in this repository. */
  integration_surface: string;
  capabilities: Record<CapabilityId, CapabilityView>;
  trust_ceiling: "TRUSTED" | "VERIFIED" | "RESTRICTED" | "UNTRUSTED";
  verification_status: string;
  /** Why a row is not `supported`; `null` only when a verified bundle exists. */
  evidence_pending: string | null;
  notes?: string;
}
