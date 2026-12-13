/**
 * Signed `usb-mesh-adapter/v1` manifest: canonical serialization, Ed25519
 * verification, artifact integrity, validity window and the honesty rules.
 *
 * Trust is never established from the manifest itself: the publisher key id is
 * resolved through a caller-pinned map (the trust-bundle convention). A local
 * manifest with no signature is explicit `UNVERIFIED` and no capability on it is
 * ever treated as `supported`, let alone negotiated as such.
 */
import crypto from "node:crypto";
import { canonicalJson } from "../protocol/canonical.js";
import { BASE64URL_RE } from "../protocol/ids.js";
import { publicKeyFromRaw } from "../identity/keys.js";
import { verifyBytes } from "../identity/signing.js";
import {
  ADAPTER_MANIFEST_V1_SCHEMA,
  CAPABILITY_IDS,
  MESH_PERMISSION_SCOPES,
  type AdapterManifestV1,
  type AdapterPermissions,
  type AdapterRefusalCode,
  type CapabilityDeclaration,
  type CapabilityId,
  type CapabilityView,
} from "./types.js";

export type TrustedPublisherKeys = Map<string, string> | Record<string, string>;

const ADAPTER_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const AGENT_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const ISO_INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const KEY_ID_RE = /^ed25519:[A-Z2-7]{52}$/;
const ENTRYPOINT_RE = /^(?![\\/])(?!.*\.\.)[A-Za-z0-9 _.:\-/]+$/;

/**
 * Evidence words that prove nothing. A `supported` capability resting on one of
 * these is refused at manifest validation (adapters.md §3.1, D10).
 */
const NON_EVIDENCE_TOKENS = [
  "mock",
  "fixture",
  "simulated",
  "assumed",
  "placeholder",
  "todo",
  "upstream docs",
  "per upstream",
  "from docs",
  "declared",
];

export function isRuntimeEvidence(evidence: string | null | undefined): boolean {
  if (typeof evidence !== "string") return false;
  const value = evidence.trim();
  if (value.length < 8) return false;
  const lowered = value.toLowerCase();
  if (NON_EVIDENCE_TOKENS.some((token) => lowered.includes(token))) return false;
  return true;
}

export interface ArtifactHash {
  path: string;
  sha256: string;
}

/** SHA-256 over the adapter's files, sorted by path (adapters.md §4). */
export function computeArtifactIntegrityHash(entries: readonly ArtifactHash[]): string {
  const sorted = [...entries]
    .map((entry) => {
      if (typeof entry.path !== "string" || entry.path.length === 0) {
        throw new TypeError("artifact path must be a non-empty string");
      }
      if (!SHA256_HEX_RE.test(entry.sha256)) {
        throw new TypeError(`artifact ${entry.path} has an invalid sha256`);
      }
      return { path: entry.path.replaceAll("\\", "/"), sha256: entry.sha256.toLowerCase() };
    })
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return crypto.createHash("sha256").update(canonicalJson(sorted), "utf8").digest("hex");
}

/** The document that is signed: everything except `signature`. */
export function adapterManifestPayload(manifest: AdapterManifestV1): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...manifest };
  delete copy.signature;
  return copy;
}

/** Hash of the whole manifest document (used to bind evidence to a manifest). */
export function adapterManifestHash(manifest: AdapterManifestV1): string {
  return crypto.createHash("sha256").update(canonicalJson(manifest), "utf8").digest("hex");
}

export function adapterManifestPageHash(manifest: AdapterManifestV1): string {
  return crypto.createHash("sha256").update(canonicalJson(adapterManifestPayload(manifest)), "utf8").digest("hex");
}

function lookupPublisher(trusted: TrustedPublisherKeys | undefined, keyId: string): string | null {
  if (!trusted) return null;
  if (trusted instanceof Map) return trusted.get(keyId) ?? null;
  const value = (trusted as Record<string, string>)[keyId];
  return typeof value === "string" ? value : null;
}

function parseInstant(value: string): number | null {
  if (!ISO_INSTANT_RE.test(value)) return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

/** Structural validation. Returns an error detail or null. */
function validateShape(manifest: AdapterManifestV1): string | null {
  if (manifest.schema !== ADAPTER_MANIFEST_V1_SCHEMA) return "schema_unsupported";
  if (typeof manifest.adapter_id !== "string" || !ADAPTER_ID_RE.test(manifest.adapter_id)) {
    return "adapter_id_invalid";
  }
  if (typeof manifest.adapter_version !== "string" || !SEMVER_RE.test(manifest.adapter_version)) {
    return "adapter_version_invalid";
  }
  if (!Array.isArray(manifest.supported_agents) || manifest.supported_agents.length === 0) {
    return "supported_agents_required";
  }
  for (const agent of manifest.supported_agents) {
    if (agent === "*") return "supported_agents_wildcard_forbidden";
    if (typeof agent !== "string" || !AGENT_ID_RE.test(agent)) return "supported_agents_invalid";
  }
  if (!Array.isArray(manifest.supported_protocol_versions) || manifest.supported_protocol_versions.length === 0) {
    return "supported_protocol_versions_required";
  }
  for (const version of manifest.supported_protocol_versions) {
    if (typeof version !== "string" || version.length === 0 || version === "*") {
      return "supported_protocol_versions_invalid";
    }
  }

  if (typeof manifest.capabilities !== "object" || manifest.capabilities === null
    || Array.isArray(manifest.capabilities)) {
    return "capabilities_required";
  }
  const capabilityIds = Object.keys(manifest.capabilities);
  if (capabilityIds.length === 0) return "capabilities_required";
  for (const id of capabilityIds) {
    if (!(CAPABILITY_IDS as readonly string[]).includes(id)) {
      return `capability_unknown:${id}`;
    }
    const declaration = manifest.capabilities[id];
    if (typeof declaration !== "object" || declaration === null || Array.isArray(declaration)) {
      return `capability_invalid:${id}`;
    }
    const state = (declaration as CapabilityDeclaration).state;
    if (state !== "supported" && state !== "degraded" && state !== "unsupported") {
      return `capability_state_invalid:${id}`;
    }
    const reason = (declaration as CapabilityDeclaration).reason;
    if ((state === "degraded" || state === "unsupported")
      && (typeof reason !== "string" || reason.trim().length === 0)) {
      return `capability_reason_required:${id}`;
    }
    const evidence = (declaration as CapabilityDeclaration).evidence;
    if (state === "supported" && !isRuntimeEvidence(evidence)) {
      return `capability_evidence_required:${id}`;
    }
    if (evidence !== undefined && evidence !== null && typeof evidence !== "string") {
      return `capability_evidence_invalid:${id}`;
    }
  }

  if (typeof manifest.required_permissions !== "object" || manifest.required_permissions === null
    || Array.isArray(manifest.required_permissions)) {
    return "required_permissions_required";
  }
  const permissionError = validatePermissions(manifest.required_permissions);
  if (permissionError) return permissionError;

  if (typeof manifest.entrypoint !== "string" || manifest.entrypoint.length === 0
    || manifest.entrypoint.length > 200 || !ENTRYPOINT_RE.test(manifest.entrypoint)) {
    return "entrypoint_invalid";
  }
  if (typeof manifest.integrity_hash !== "string" || !SHA256_HEX_RE.test(manifest.integrity_hash)) {
    return "integrity_hash_invalid";
  }
  if (typeof manifest.publisher_identity !== "string" || !KEY_ID_RE.test(manifest.publisher_identity)) {
    return "publisher_identity_invalid";
  }
  for (const field of ["not_before", "expires_at"] as const) {
    const value = manifest[field];
    if (value !== undefined && (typeof value !== "string" || parseInstant(value) === null)) {
      return `${field}_invalid`;
    }
  }
  return null;
}

function validatePermissions(permissions: AdapterPermissions): string | null {
  const allowed = new Set(["filesystem", "network", "execute", "remediation", "mesh"]);
  for (const key of Object.keys(permissions)) {
    if (!allowed.has(key)) return `permission_unknown:${key}`;
  }
  if (permissions.filesystem !== undefined
    && permissions.filesystem !== "none"
    && permissions.filesystem !== "read-only") {
    return `permission_forbidden:filesystem=${String(permissions.filesystem)}`;
  }
  if (permissions.network !== undefined && permissions.network !== false && permissions.network !== "loopback") {
    return `permission_forbidden:network=${String(permissions.network)}`;
  }
  if (permissions.execute !== undefined && permissions.execute !== false) {
    return "permission_forbidden:execute";
  }
  if (permissions.remediation !== undefined && permissions.remediation !== false) {
    return "permission_forbidden:remediation";
  }
  if (permissions.mesh !== undefined) {
    if (!Array.isArray(permissions.mesh)) return "permission_invalid:mesh";
    for (const scope of permissions.mesh) {
      if (typeof scope !== "string" || !(MESH_PERMISSION_SCOPES as readonly string[]).includes(scope)) {
        return `permission_unknown:mesh:${String(scope)}`;
      }
    }
  }
  return null;
}

/** Public shape check used by the recorder and the registry. */
export function validateAdapterManifestShape(manifest: AdapterManifestV1): { ok: true } | { ok: false; reason: string } {
  const reason = validateShape(manifest);
  return reason === null ? { ok: true } : { ok: false, reason };
}

export function checkManifestWindow(
  manifest: Pick<AdapterManifestV1, "not_before" | "expires_at">,
  now: number = Date.now(),
): { ok: true } | { ok: false; reason: string } {
  if (manifest.not_before !== undefined) {
    const notBefore = parseInstant(manifest.not_before);
    if (notBefore === null) return { ok: false, reason: "not_before_invalid" };
    if (now < notBefore) return { ok: false, reason: `not_yet_valid_until:${manifest.not_before}` };
  }
  if (manifest.expires_at !== undefined) {
    const expiresAt = parseInstant(manifest.expires_at);
    if (expiresAt === null) return { ok: false, reason: "expires_at_invalid" };
    if (now >= expiresAt) return { ok: false, reason: `expired_at:${manifest.expires_at}` };
  }
  return { ok: true };
}

/**
 * Normalize declared capabilities into the matrix view. `supported` is only
 * preserved when the document is verified (signed) and the evidence string is
 * real; an unsigned local manifest downgrades every `supported` to `degraded`.
 */
export function normalizeCapabilities(
  capabilities: Record<string, CapabilityDeclaration>,
  options: { verified: boolean; verification?: CapabilityView["verification"] },
): CapabilityView[] {
  const verification = options.verified
    ? options.verification ?? "DECLARED"
    : "UNVERIFIED";
  const views: CapabilityView[] = [];
  for (const id of CAPABILITY_IDS) {
    const declaration = capabilities[id];
    if (!declaration) continue;
    let state = declaration.state;
    let reason = declaration.reason ?? null;
    let evidence = declaration.evidence ?? null;
    if (!options.verified && state === "supported") {
      state = "degraded";
      reason = reason
        ? `${reason}; manifest_unverified`
        : "manifest_unverified: local unsigned manifest can never be supported";
      evidence = null;
    }
    views.push({
      capability: id as CapabilityId,
      state,
      reason,
      evidence,
      verification,
    });
  }
  return views;
}

export interface ManifestVerifyOptions {
  trustedPublishers?: TrustedPublisherKeys;
  /** SHA-256 over the running adapter's files; required unless `requireIntegrity` is false. */
  integrityHash?: string;
  artifacts?: readonly ArtifactHash[];
  now?: number;
  requireIntegrity?: boolean;
}

export type AdapterManifestVerification =
  | {
    ok: true;
    manifest: AdapterManifestV1 & { signature: string };
    manifest_hash: string;
    integrity_hash: string;
    capabilities: CapabilityView[];
  }
  | { ok: false; code: AdapterRefusalCode; reason: string };

/**
 * Verify a signed manifest: shape/vocabulary/permissions, validity window,
 * artifact integrity, then the Ed25519 signature against a pinned publisher
 * key. Every failure is fail-closed and names a stable code.
 */
export function verifyAdapterManifestV1(
  input: unknown,
  options: ManifestVerifyOptions = {},
): AdapterManifestVerification {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    return { ok: false, code: "E_MANIFEST_SCHEMA", reason: "manifest_not_an_object" };
  }
  const manifest = input as AdapterManifestV1;
  const shapeError = validateShape(manifest);
  if (shapeError) {
    // Unknown capability/permission and structure are the same class of schema error.
    return { ok: false, code: "E_MANIFEST_SCHEMA", reason: shapeError };
  }

  const now = options.now ?? Date.now();
  const windowResult = checkManifestWindow(manifest, now);
  if (!windowResult.ok) {
    return { ok: false, code: "E_MANIFEST_WINDOW", reason: windowResult.reason };
  }

  const expectedIntegrity = options.integrityHash
    ?? (options.artifacts ? computeArtifactIntegrityHash(options.artifacts) : undefined);
  if (expectedIntegrity === undefined) {
    if (options.requireIntegrity !== false) {
      return {
        ok: false,
        code: "E_MANIFEST_INTEGRITY",
        reason: "artifact_integrity_not_supplied",
      };
    }
  } else if (!SHA256_HEX_RE.test(expectedIntegrity) || expectedIntegrity !== manifest.integrity_hash) {
    return {
      ok: false,
      code: "E_MANIFEST_INTEGRITY",
      reason: `integrity_hash_mismatch:manifest=${manifest.integrity_hash}`,
    };
  }

  const signature = manifest.signature;
  if (typeof signature !== "string" || !BASE64URL_RE.test(signature) || signature.length < 40) {
    return { ok: false, code: "E_MANIFEST_SIGNATURE", reason: "signature_required" };
  }
  const publisherKey = lookupPublisher(options.trustedPublishers, manifest.publisher_identity);
  if (!publisherKey) {
    return {
      ok: false,
      code: "E_MANIFEST_SIGNATURE",
      reason: `publisher_not_trusted:${manifest.publisher_identity}`,
    };
  }
  let keyObject: crypto.KeyObject;
  try {
    keyObject = publicKeyFromRaw(Buffer.from(publisherKey, "base64url"));
  } catch {
    return { ok: false, code: "E_MANIFEST_SIGNATURE", reason: "publisher_key_invalid" };
  }
  if (!verifyBytes(canonicalJson(adapterManifestPayload(manifest)), signature, keyObject)) {
    return { ok: false, code: "E_MANIFEST_SIGNATURE", reason: "signature_invalid" };
  }

  return {
    ok: true,
    manifest: manifest as AdapterManifestV1 & { signature: string },
    manifest_hash: adapterManifestHash(manifest),
    integrity_hash: manifest.integrity_hash,
    capabilities: normalizeCapabilities(manifest.capabilities, { verified: true }),
  };
}

export interface LocalManifestResult {
  manifest: AdapterManifestV1;
  verification: "UNVERIFIED";
  reason: "unsigned_local_manifest";
  manifest_hash: string;
  capabilities: CapabilityView[];
}

/**
 * Normalize a local (unsigned) manifest. It is deliberately usable — an operator
 * needs to see what an adapter declares — but every `supported` is downgraded and
 * the result can never enter a session (see `negotiate.ts`).
 */
export function readLocalAdapterManifestV1(input: unknown):
  { ok: true; value: LocalManifestResult } | { ok: false; reason: string } {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    return { ok: false, reason: "manifest_not_an_object" };
  }
  const manifest = input as AdapterManifestV1;
  const shapeError = validateShape({ ...manifest, signature: manifest.signature ?? undefined });
  if (shapeError) return { ok: false, reason: shapeError };
  if (typeof manifest.signature === "string" && manifest.signature.length > 0) {
    return { ok: false, reason: "signed_manifest_requires_verification" };
  }
  return {
    ok: true,
    value: {
      manifest,
      verification: "UNVERIFIED",
      reason: "unsigned_local_manifest",
      manifest_hash: adapterManifestHash(manifest),
      capabilities: normalizeCapabilities(manifest.capabilities, { verified: false }),
    },
  };
}

export interface ManifestSigner {
  key_id: string;
  privateKey: crypto.KeyObject;
}

/** Build a signed manifest. Used by `usb mesh adapters record` and tests. */
export function createSignedAdapterManifestV1(
  input: Omit<AdapterManifestV1, "signature">,
  signer: ManifestSigner,
): AdapterManifestV1 & { signature: string } {
  if (!KEY_ID_RE.test(signer.key_id)) throw new Error("signer key_id is not an Ed25519 key id");
  const payload = adapterManifestPayload(input);
  const signature = crypto.sign(null, Buffer.from(canonicalJson(payload), "utf8"), signer.privateKey)
    .toString("base64url");
  return { ...input, signature };
}

export function createUnsignedAdapterManifestV1(
  input: Omit<AdapterManifestV1, "signature">,
): AdapterManifestV1 {
  return { ...input };
}
