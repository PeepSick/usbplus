/**
 * Signed adapter manifest verification shape (design-brief D4/D6, schema.md §3.3).
 *
 * Phase 1 verifies the manifest; it ships **no adapter implementation**. The
 * shape is fixed now so phase 6 adapters cannot invent their own trust rules.
 * A capability is `SUPPORTED`, `DEGRADED` (with a reason) or `UNSUPPORTED`; a
 * claimed capability without evidence stays unsupported, never silently upgraded.
 *
 * No permission in this vocabulary conveys execution, authorization or
 * remediation authority (D11). A manifest that asks for one is refused.
 */
import crypto from "node:crypto";
import { canonicalJson } from "../protocol/canonical.js";
import type { CapabilityStatus } from "../protocol/enums.js";
import { CAPABILITY_STATUSES } from "../protocol/enums.js";
import { KEY_ID_RE } from "../protocol/ids.js";
import { verifyBytes } from "./signing.js";

export const ADAPTER_MANIFEST_SCHEMA = "usb-adapter-manifest/v1";

export interface AdapterCapability {
  name: string;
  status: CapabilityStatus;
  reason?: string;
}

export interface AdapterManifest {
  schema: typeof ADAPTER_MANIFEST_SCHEMA;
  name: string;
  vendor: string;
  version: string;
  publisher_key_id: string;
  capabilities: AdapterCapability[];
  required_permissions: string[];
  /** sha256 over canonical(manifest without integrity_hash), hex. */
  integrity_hash: string;
  issued_at?: string;
}

export interface SignedAdapterManifest {
  manifest: AdapterManifest;
  signature: {
    alg: "Ed25519";
    key_id: string;
    value: string;
  };
}

/** The complete permission vocabulary. Nothing here runs code or remediates. */
export const ALLOWED_ADAPTER_PERMISSIONS = [
  "mesh:register",
  "mesh:heartbeat",
  "mesh:message:direct",
  "mesh:message:team",
  "mesh:message:task",
  "mesh:task:read",
  "mesh:task:write",
  "mesh:decision:read",
  "mesh:decision:propose",
  "mesh:resource:lock",
  "filesystem:read",
  "network:loopback",
  "mcp:tools",
] as const;

const FORBIDDEN_PERMISSIONS = [
  "execute",
  "execution",
  "remediate",
  "remediation",
  "authorize",
  "authorization",
  "shell",
  "process:spawn",
] as const;

type TrustedPublisherKeys = Map<string, string>;

export type ManifestVerification = {
  ok: true;
  manifestHash: string;
  manifest: AdapterManifest;
} | {
  ok: false;
  reason: string;
};

export function manifestIntegrityHash(manifest: Omit<AdapterManifest, "integrity_hash"> | AdapterManifest): string {
  const copy: Record<string, unknown> = { ...manifest };
  delete copy.integrity_hash;
  return crypto.createHash("sha256").update(canonicalJson(copy), "utf8").digest("hex");
}

export function manifestHash(manifest: AdapterManifest): string {
  return crypto.createHash("sha256").update(canonicalJson(manifest), "utf8").digest("hex");
}

/**
 * Verify a signed adapter manifest against caller-pinned publisher keys.
 * Trust is never established from the manifest itself: the key comes from
 * `trustedPublishers` (key_id -> base64url raw Ed25519 public key).
 */
export function verifySignedAdapterManifest(
  input: unknown,
  trustedPublishers: TrustedPublisherKeys,
): ManifestVerification {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    return { ok: false, reason: "manifest_not_an_object" };
  }
  const envelope = input as Record<string, unknown>;
  const manifest = envelope.manifest;
  const signature = envelope.signature;
  if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest)) {
    return { ok: false, reason: "manifest_missing" };
  }
  if (typeof signature !== "object" || signature === null || Array.isArray(signature)) {
    return { ok: false, reason: "signature_missing" };
  }
  const record = manifest as Record<string, unknown>;
  const sig = signature as Record<string, unknown>;

  if (record.schema !== ADAPTER_MANIFEST_SCHEMA) return { ok: false, reason: "schema_unsupported" };
  for (const field of ["name", "vendor", "version", "publisher_key_id", "integrity_hash"] as const) {
    if (typeof record[field] !== "string" || (record[field] as string).length === 0) {
      return { ok: false, reason: `${field}_required` };
    }
  }
  if (!KEY_ID_RE.test(record.publisher_key_id as string)) {
    return { ok: false, reason: "publisher_key_id_invalid" };
  }
  if (sig.alg !== "Ed25519") return { ok: false, reason: "signature_alg_invalid" };
  if (sig.key_id !== record.publisher_key_id) return { ok: false, reason: "publisher_key_mismatch" };
  if (typeof sig.value !== "string" || sig.value.length < 40) {
    return { ok: false, reason: "signature_value_invalid" };
  }

  if (!Array.isArray(record.capabilities)) return { ok: false, reason: "capabilities_required" };
  for (const capability of record.capabilities) {
    if (typeof capability !== "object" || capability === null) {
      return { ok: false, reason: "capability_invalid" };
    }
    const cap = capability as Record<string, unknown>;
    if (typeof cap.name !== "string" || cap.name.length === 0) {
      return { ok: false, reason: "capability_name_required" };
    }
    if (typeof cap.status !== "string" || !(CAPABILITY_STATUSES as readonly string[]).includes(cap.status)) {
      return { ok: false, reason: "capability_status_invalid" };
    }
    if ((cap.status === "DEGRADED" || cap.status === "UNSUPPORTED")
      && (typeof cap.reason !== "string" || cap.reason.length === 0)) {
      return { ok: false, reason: "capability_reason_required" };
    }
  }

  if (!Array.isArray(record.required_permissions)) {
    return { ok: false, reason: "required_permissions_required" };
  }
  for (const permission of record.required_permissions) {
    if (typeof permission !== "string") return { ok: false, reason: "permission_invalid" };
    if ((FORBIDDEN_PERMISSIONS as readonly string[]).includes(permission)) {
      return { ok: false, reason: `permission_forbidden:${permission}` };
    }
    if (!(ALLOWED_ADAPTER_PERMISSIONS as readonly string[]).includes(permission)) {
      return { ok: false, reason: `permission_unknown:${permission}` };
    }
  }

  const typedManifest = manifest as unknown as AdapterManifest;
  const expectedIntegrity = manifestIntegrityHash(typedManifest);
  if (expectedIntegrity !== typedManifest.integrity_hash) {
    return { ok: false, reason: "integrity_hash_mismatch" };
  }

  const publisherKey = trustedPublishers.get(typedManifest.publisher_key_id);
  if (!publisherKey) return { ok: false, reason: "publisher_not_trusted" };

  let keyObject: crypto.KeyObject;
  try {
    const raw = Buffer.from(publisherKey, "base64url");
    keyObject = crypto.createPublicKey({
      key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]),
      format: "der",
      type: "spki",
    });
  } catch {
    return { ok: false, reason: "publisher_key_invalid" };
  }

  if (!verifyBytes(canonicalJson(typedManifest), sig.value as string, keyObject)) {
    return { ok: false, reason: "signature_invalid" };
  }

  return { ok: true, manifestHash: manifestHash(typedManifest), manifest: typedManifest };
}

/** Build the signed form for tests/adapters. Not used by the runtime. */
export function createSignedAdapterManifest(
  manifestWithoutIntegrity: Omit<AdapterManifest, "integrity_hash">,
  identity: { key_id: string; privateKey: crypto.KeyObject },
): SignedAdapterManifest {
  const manifest: AdapterManifest = {
    ...manifestWithoutIntegrity,
    integrity_hash: manifestIntegrityHash(manifestWithoutIntegrity),
  };
  const value = crypto.sign(null, Buffer.from(canonicalJson(manifest), "utf8"), identity.privateKey)
    .toString("base64url");
  return {
    manifest,
    signature: { alg: "Ed25519", key_id: identity.key_id, value },
  };
}
