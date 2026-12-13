/**
 * Capability negotiation against the surface the daemon actually exposes
 * (adapters.md §3.2–§3.4, protocol.md §10.3).
 *
 * The negotiation is fail-closed: a manifest must verify before any session
 * exists, protocol ranges must overlap, permissions are intersected with the
 * operator's approval instead of widened, and a capability the runtime cannot
 * map to a real route/tool is recorded `unsupported` — never silently granted.
 * Unknown capabilities are refused. An `unsupported` capability can never be
 * "invoked"; `degraded` is visible to the caller so a limitation is never
 * mistaken for parity.
 */
import { canonicalJson } from "../protocol/canonical.js";
import { MESH_PROTOCOL_VERSION } from "../protocol/constants.js";
import type { TrustLevel } from "../protocol/enums.js";
import {
  AdapterRefusal,
  CAPABILITY_IDS,
  MESH_PERMISSION_SCOPES,
  type AdapterFamily,
  type AdapterManifestV1,
  type AdapterPermissions,
  type AdapterRefusalCode,
  type CapabilityId,
  type CapabilityView,
} from "./types.js";
import {
  adapterManifestHash,
  verifyAdapterManifestV1,
  type AdapterManifestVerification,
  type ManifestVerifyOptions,
  type TrustedPublisherKeys,
} from "./manifest.js";

/** The `mesh_*` tool surface that exists after phases 1–4 (protocol.md §10.3). */
export const MCP_MESH_TOOLS = [
  "mesh_register",
  "mesh_heartbeat",
  "mesh_send",
  "mesh_inbox",
  "mesh_read",
  "mesh_ack",
  "mesh_lock",
  "mesh_unlock",
  "mesh_task_create",
  "mesh_task_assign",
  "mesh_task_update",
  "mesh_task_list",
  "mesh_decision_propose",
  "mesh_decision_respond",
  "mesh_decision_read",
  "mesh_state",
] as const;

/** Capabilities the MCP surface can actually serve. Everything else is refused. */
export const MCP_SURFACE_CAPABILITY_IDS: readonly CapabilityId[] = [
  "presence",
  "messaging.direct",
  "messaging.team",
  "events.publish",
  "resources.lock",
  "tasks.claim",
  "tasks.report",
  "tasks.handoff",
];

/** The WebSocket surface additionally supports a server-push subscription. */
export const WEBSOCKET_SURFACE_CAPABILITY_IDS: readonly CapabilityId[] = [
  ...MCP_SURFACE_CAPABILITY_IDS,
  "events.subscribe",
];

export interface RuntimeSurface {
  protocol_version: string;
  minimum_protocol_version: string;
  maximum_protocol_version: string;
  transport: "mcp" | "websocket";
  capability_ids: readonly CapabilityId[];
  approved_permissions: AdapterPermissions;
  trust_level: TrustLevel;
}

/**
 * Least-privilege default: no filesystem, no network, no mesh scopes until an
 * operator approves them. Tests and adapters pass explicit approvals.
 */
export function defaultRuntimeSurface(overrides: Partial<RuntimeSurface> = {}): RuntimeSurface {
  const transport = overrides.transport ?? "mcp";
  return {
    protocol_version: MESH_PROTOCOL_VERSION,
    minimum_protocol_version: MESH_PROTOCOL_VERSION,
    maximum_protocol_version: MESH_PROTOCOL_VERSION,
    transport,
    capability_ids: transport === "websocket"
      ? WEBSOCKET_SURFACE_CAPABILITY_IDS
      : MCP_SURFACE_CAPABILITY_IDS,
    approved_permissions: {
      filesystem: "none",
      network: false,
      execute: false,
      remediation: false,
      mesh: [],
    },
    trust_level: "RESTRICTED",
    ...overrides,
  };
}

type Version = readonly [number, number];

const WIRE_VERSION_RE = /^usb-mesh-protocol\/v(\d+)$/;
const PLAIN_VERSION_RE = /^(\d+)(?:\.(\d+))?(?:\.\d+)?$/;

function parseVersion(text: string): Version | null {
  const wire = WIRE_VERSION_RE.exec(text);
  if (wire) return [Number(wire[1]), 0];
  const plain = PLAIN_VERSION_RE.exec(text);
  if (plain) return [Number(plain[1]), Number(plain[2] ?? 0)];
  return null;
}

interface VersionSpec {
  min: Version | null;
  minExclusive: boolean;
  max: Version | null;
  maxExclusive: boolean;
}

function compareVersion(a: Version, b: Version): number {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
  return 0;
}

/** Parse `1.0`, `usb-mesh-protocol/v1`, `^1.0`, `~1.0`, `>=1.0 <2.0`. */
function parseVersionSpec(spec: string): VersionSpec | null {
  const text = spec.trim();
  if (text.length === 0) return null;
  const exact = parseVersion(text);
  if (exact) {
    return { min: exact, minExclusive: false, max: exact, maxExclusive: false };
  }
  if (text.startsWith("^")) {
    const version = parseVersion(text.slice(1).trim());
    if (!version) return null;
    return { min: version, minExclusive: false, max: [version[0] + 1, 0], maxExclusive: true };
  }
  if (text.startsWith("~")) {
    const version = parseVersion(text.slice(1).trim());
    if (!version) return null;
    return { min: version, minExclusive: false, max: [version[0], version[1] + 1], maxExclusive: true };
  }
  const specParts = text.split(/\s+/);
  let min: Version | null = null;
  let max: Version | null = null;
  let minExclusive = false;
  let maxExclusive = false;
  for (const part of specParts) {
    const match = /^(>=|>|<=|<)(.+)$/.exec(part);
    if (!match) return null;
    const version = parseVersion(match[2].trim());
    if (!version) return null;
    if (match[1] === ">=") {
      min = version;
      minExclusive = false;
    } else if (match[1] === ">") {
      min = version;
      minExclusive = true;
    } else if (match[1] === "<=") {
      max = version;
      maxExclusive = false;
    } else {
      max = version;
      maxExclusive = true;
    }
  }
  if (!min && !max) return null;
  return { min, minExclusive, max, maxExclusive };
}

function specContains(spec: VersionSpec, version: Version): boolean {
  if (spec.min) {
    const order = compareVersion(version, spec.min);
    if (order < 0 || (order === 0 && spec.minExclusive)) return false;
  }
  if (spec.max) {
    const order = compareVersion(version, spec.max);
    if (order > 0 || (order === 0 && spec.maxExclusive)) return false;
  }
  return true;
}

/** True when `version` (wire or numeric form) falls inside any declared spec. */
export function protocolVersionSupported(
  specs: readonly string[],
  version: string,
): boolean {
  if (typeof version !== "string") return false;
  const parsed = parseVersion(version);
  if (!parsed) return false;
  for (const spec of specs) {
    const parsedSpec = parseVersionSpec(spec);
    if (!parsedSpec) continue;
    if (specContains(parsedSpec, parsed)) return true;
  }
  return false;
}

/**
 * A declared version string we cannot parse is not a version we support: the
 * manifest is refused rather than guessed at (adapters.md §3.3).
 */
export function declaredProtocolsParseable(specs: readonly string[]): boolean {
  return specs.length > 0 && specs.every((spec) => parseVersionSpec(spec) !== null);
}

export interface NegotiationInput {
  manifest: unknown;
  /** Capabilities the caller must have; defaults to the required AgentAdapter methods. */
  requiredCapabilities?: readonly CapabilityId[];
  /** Capabilities the caller is asking for beyond the required set. */
  requestedCapabilities?: readonly CapabilityId[];
  surface?: Partial<RuntimeSurface>;
  verify?: Omit<ManifestVerifyOptions, "trustedPublishers"> & { trustedPublishers?: TrustedPublisherKeys };
  now?: number;
}

export interface NegotiatedSession {
  schema: "usb-mesh-adapter-session/v1";
  adapter_id: string;
  adapter_version: string;
  family: AdapterFamily;
  protocol_version: string;
  transport: "mcp" | "websocket";
  manifest_hash: string;
  verification: "VERIFIED";
  capabilities: CapabilityView[];
  unsupported: CapabilityView[];
  negotiated_capability_ids: CapabilityId[];
  granted_permissions: AdapterPermissions;
  approval_intersection: string[];
  trust_level: TrustLevel;
  negotiated_at: string;
}

export type NegotiationResult =
  | { ok: true; session: NegotiatedSession }
  | { ok: false; code: AdapterRefusalCode; reason: string };

export const DEFAULT_REQUIRED_CAPABILITIES: readonly CapabilityId[] = [
  "presence",
  "messaging.direct",
  "resources.lock",
];

const FAMILY_BY_TRANSPORT: Record<RuntimeSurface["transport"], AdapterFamily> = {
  mcp: "A",
  websocket: "B",
};

function refusal(code: AdapterRefusalCode, reason: string): NegotiationResult {
  return { ok: false, code, reason };
}

function manifestVerifiedOrRefusal(
  verification: AdapterManifestVerification,
): {
  ok: true;
  manifest: AdapterManifestV1 & { signature: string };
  manifest_hash: string;
  capabilities: CapabilityView[];
} | { ok: false; result: NegotiationResult } {
  if (!verification.ok) {
    return { ok: false, result: refusal(verification.code, verification.reason) };
  }
  return {
    ok: true,
    manifest: verification.manifest,
    manifest_hash: verification.manifest_hash,
    capabilities: verification.capabilities,
  };
}

function intersectPermissions(
  requested: AdapterPermissions,
  approved: AdapterPermissions,
): { ok: true; granted: AdapterPermissions; notes: string[] } | { ok: false; reason: string } {
  const notes: string[] = [];
  const granted: AdapterPermissions = {
    filesystem: "none",
    network: false,
    execute: false,
    remediation: false,
    mesh: [],
  };

  const approvedFilesystem = approved.filesystem ?? "none";
  const requestedFilesystem = requested.filesystem ?? "none";
  if (requestedFilesystem === "read-only") {
    if (approvedFilesystem !== "read-only") {
      return { ok: false, reason: "permission_not_approved:filesystem=read-only" };
    }
    granted.filesystem = "read-only";
    notes.push("filesystem:read-only");
  }

  const requestedNetwork = requested.network ?? false;
  if (requestedNetwork === "loopback") {
    if (approved.network !== "loopback") {
      return { ok: false, reason: "permission_not_approved:network=loopback" };
    }
    granted.network = "loopback";
    notes.push("network:loopback");
  }

  const rawPermissions = requested as { execute?: boolean; remediation?: boolean };
  if (rawPermissions.execute === true) return { ok: false, reason: "permission_forbidden:execute" };
  if (rawPermissions.remediation === true) return { ok: false, reason: "permission_forbidden:remediation" };

  const approvedScopes = new Set((approved.mesh ?? []).filter(
    (scope): scope is (typeof MESH_PERMISSION_SCOPES)[number] =>
      (MESH_PERMISSION_SCOPES as readonly string[]).includes(scope),
  ));
  for (const scope of requested.mesh ?? []) {
    if (!approvedScopes.has(scope as (typeof MESH_PERMISSION_SCOPES)[number])) {
      return { ok: false, reason: `permission_not_approved:mesh:${scope}` };
    }
    granted.mesh?.push(scope);
    notes.push(`mesh:${scope}`);
  }
  return { ok: true, granted, notes };
}

/**
 * Handshake capability negotiation. The manifest is verified first; no session
 * exists before that. Required capabilities that the manifest declares
 * `unsupported`, or that the runtime surface cannot serve, refuse the handshake.
 */
export function negotiateAdapter(input: NegotiationInput): NegotiationResult {
  const surface = defaultRuntimeSurface(input.surface ?? {});
  const verifyOptions: ManifestVerifyOptions = {
    ...(input.verify ?? {}),
    trustedPublishers: input.verify?.trustedPublishers,
  };
  const verification = verifyAdapterManifestV1(input.manifest, verifyOptions);
  const verified = manifestVerifiedOrRefusal(verification);
  if (!verified.ok) return verified.result;
  const manifest = verified.manifest;

  if (!declaredProtocolsParseable(manifest.supported_protocol_versions)) {
    return refusal(
      "E_PROTOCOL_VERSION",
      `adapter_declares_unparseable_protocol_version:${manifest.supported_protocol_versions.join(",")}`,
    );
  }
  if (!protocolVersionSupported(manifest.supported_protocol_versions, surface.protocol_version)) {
    return refusal(
      "E_PROTOCOL_VERSION",
      `no_common_protocol_version:adapter=${manifest.supported_protocol_versions.join(",")}`
        + ` runtime=${surface.protocol_version} min=${surface.minimum_protocol_version}`
        + ` max=${surface.maximum_protocol_version}`,
    );
  }

  const permissions = intersectPermissions(manifest.required_permissions, surface.approved_permissions);
  if (!permissions.ok) return refusal("E_SCOPE_VIOLATION", permissions.reason);

  const declared = new Map<CapabilityId, CapabilityView>();
  for (const view of verified.capabilities) declared.set(view.capability, view);

  const surfaceSet = new Set<CapabilityId>(surface.capability_ids);
  const required = [...new Set([
    ...(input.requiredCapabilities ?? DEFAULT_REQUIRED_CAPABILITIES),
  ])];
  const requested = [...new Set(input.requestedCapabilities ?? [])];

  for (const capability of [...required, ...requested]) {
    if (!(CAPABILITY_IDS as readonly string[]).includes(capability)) {
      return refusal("E_CAPABILITY_UNDECLARED", `capability_unknown:${String(capability)}`);
    }
  }
  for (const capability of required) {
    if (!declared.has(capability)) {
      return refusal("E_CAPABILITY_UNDECLARED", `required_capability_undeclared:${capability}`);
    }
    const view = declared.get(capability) as CapabilityView;
    if (!surfaceSet.has(capability)) {
      return refusal("E_CAPABILITY_UNSUPPORTED", `surface_unavailable:${capability}`);
    }
    if (view.state === "unsupported") {
      return refusal(
        "E_CAPABILITY_UNSUPPORTED",
        `required_capability_unsupported:${capability}:${view.reason ?? "no_reason"}`,
      );
    }
  }
  for (const capability of requested) {
    if (!declared.has(capability)) {
      return refusal("E_CAPABILITY_UNDECLARED", `capability_undeclared:${capability}`);
    }
  }

  const capabilities: CapabilityView[] = [];
  const unsupported: CapabilityView[] = [];
  for (const view of declared.values()) {
    const declaredView = view;
    if (declaredView.state === "unsupported" || !surfaceSet.has(declaredView.capability)) {
      const reason = !surfaceSet.has(declaredView.capability)
        ? `${declaredView.reason ? `${declaredView.reason}; ` : ""}surface_unavailable:${surface.transport}`
        : declaredView.reason;
      const capped: CapabilityView = {
        ...declaredView,
        state: "unsupported",
        reason: reason ?? "surface_unavailable",
      };
      unsupported.push(capped);
      continue;
    }
    capabilities.push(declaredView);
  }

  const session: NegotiatedSession = {
    schema: "usb-mesh-adapter-session/v1",
    adapter_id: manifest.adapter_id,
    adapter_version: manifest.adapter_version,
    family: FAMILY_BY_TRANSPORT[surface.transport],
    protocol_version: surface.protocol_version,
    transport: surface.transport,
    manifest_hash: verified.manifest_hash,
    verification: "VERIFIED",
    capabilities,
    unsupported,
    negotiated_capability_ids: capabilities.map((view) => view.capability),
    granted_permissions: permissions.granted,
    approval_intersection: permissions.notes,
    trust_level: surface.trust_level,
    negotiated_at: new Date(input.now ?? Date.now()).toISOString(),
  };
  return { ok: true, session };
}

/**
 * Ask a negotiated session for a capability. Unknown → refused; unsupported →
 * refused with the recorded reason; degraded → returned so the caller reports
 * the limitation instead of treating it as parity.
 */
export function requireCapability(session: NegotiatedSession, capability: CapabilityId): CapabilityView {
  const view = session.capabilities.find((entry) => entry.capability === capability)
    ?? session.unsupported.find((entry) => entry.capability === capability);
  if (!view) {
    throw new AdapterRefusal("E_CAPABILITY_UNDECLARED", `capability_undeclared:${capability}`);
  }
  if (view.state === "unsupported") {
    throw new AdapterRefusal(
      "E_CAPABILITY_UNSUPPORTED",
      `capability_unsupported:${capability}:${view.reason ?? "no_reason"}`,
    );
  }
  return view;
}

/** Short, stable description of a negotiated session for the audit/event record. */
export function describeSession(session: NegotiatedSession): Record<string, unknown> {
  return {
    adapter_id: session.adapter_id,
    adapter_version: session.adapter_version,
    family: session.family,
    protocol_version: session.protocol_version,
    transport: session.transport,
    manifest_hash: session.manifest_hash,
    capabilities: session.capabilities.map((view) => ({
      id: view.capability,
      state: view.state,
      reason: view.reason,
    })),
    unsupported: session.unsupported.map((view) => ({
      id: view.capability,
      state: "unsupported",
      reason: view.reason,
    })),
    granted_permissions: session.granted_permissions,
    trust_level: session.trust_level,
  };
}

/** Canonical form used when a negotiated session must be recorded verbatim. */
export function canonicalSession(session: NegotiatedSession): string {
  return canonicalJson(session);
}
