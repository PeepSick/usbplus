/**
 * Phase 7.4.4 — real multi-machine qualification evidence validator.
 *
 * Same-host loopback, container-on-one-host and physical/independent-host
 * evidence are different classes. Only a bundle that proves distinct
 * non-loopback host identities, Windows/Linux/macOS coverage, all required
 * scenarios and no secret leakage can produce gate PASS. A fixture bundle is
 * never accepted as real evidence outside unit tests (`allowFixture`).
 */
import { FederationError } from "./protocol.js";

export const FEDERATION_QUALIFICATION_SCHEMA = "usb-mesh-federation-qualification/v1";

export const REQUIRED_QUALIFICATION_SCENARIOS = [
  "identity-pairing-revocation",
  "direct-e2e",
  "replicated-events-receipts",
  "concurrent-lock",
  "distributed-task",
  "partition-reconnect-revocation",
  "restart-continuity",
  "authority-bootstrap-checkpoint",
] as const;

export type QualificationClassification =
  | "same_host_loopback"
  | "container_single_host"
  | "independent_hosts"
  | "physical_multi_machine";

export type QualificationGate = "PASS" | "NOT_RUN" | "INVALID";

export interface QualificationHost {
  host_id: string;
  host_fingerprint: string;
  os: "windows" | "linux" | "darwin" | string;
  os_version: string;
  arch: string;
  non_loopback_address: string;
  node_id: string;
  node_key_fingerprint: string;
}

export interface QualificationScenario {
  id: string;
  status: "PASS" | "FAIL" | "NOT_RUN";
  runtime_observed: boolean;
  observed_at: string;
  summary: string;
  evidence_refs: string[];
}

export interface FederationQualificationEvidence {
  schema: typeof FEDERATION_QUALIFICATION_SCHEMA;
  generated_at: string;
  evidence_kind: "runtime_observed" | "fixture";
  fixture: boolean;
  classification: QualificationClassification;
  hosts: QualificationHost[];
  relay: {
    relay_url: string;
    relay_host_id: string;
    relay_host_fingerprint: string;
  };
  scenarios: QualificationScenario[];
  secrets: {
    private_keys_in_bundle: boolean;
    tokens_in_bundle: boolean;
    pairing_codes_in_bundle: boolean;
  };
  collected_by: string;
  notes?: string;
}

export interface QualificationValidation {
  gate: QualificationGate;
  classification: QualificationClassification | null;
  reasons: string[];
  physical_multi_machine: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isLoopbackAddress(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return normalized === "localhost"
    || normalized === "::1"
    || normalized === "0.0.0.0"
    || normalized === "::"
    || /^127\./.test(normalized);
}

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * Validate a qualification evidence bundle. Never returns PASS for loopback,
 * container, fixture, missing-scenario or secret-containing evidence.
 */
export function validateFederationQualification(
  input: unknown,
  options: { allowFixture?: boolean } = {},
): QualificationValidation {
  const reasons: string[] = [];
  const failure = (gate: QualificationGate, classification: QualificationClassification | null = null): QualificationValidation => ({
    gate,
    classification,
    reasons,
    physical_multi_machine: classification === "physical_multi_machine" || classification === "independent_hosts",
  });
  if (!isRecord(input)) return failure("INVALID", null);
  if (input.schema !== FEDERATION_QUALIFICATION_SCHEMA) {
    reasons.push("qualification_schema_invalid");
    return failure("INVALID", null);
  }
  const classification = typeof input.classification === "string"
    ? input.classification as QualificationClassification
    : null;
  if (!classification) {
    reasons.push("classification_missing");
    return failure("INVALID", null);
  }
  if (!["same_host_loopback", "container_single_host", "independent_hosts", "physical_multi_machine"].includes(classification)) {
    reasons.push("classification_unknown");
    return failure("INVALID", classification);
  }
  if (input.evidence_kind !== "runtime_observed") reasons.push("evidence_kind_not_runtime_observed");
  if (input.fixture === true && options.allowFixture !== true) reasons.push("fixture_not_qualification_evidence");
  if (!nonEmpty(input.generated_at) || !nonEmpty(input.collected_by)) reasons.push("provenance_fields_missing");
  if (!isRecord(input.secrets)) {
    reasons.push("secrets_scan_missing");
  } else if (input.secrets.private_keys_in_bundle !== false
    || input.secrets.tokens_in_bundle !== false
    || input.secrets.pairing_codes_in_bundle !== false) {
    reasons.push("secrets_present_in_bundle");
  }
  if (classification === "same_host_loopback" || classification === "container_single_host") {
    reasons.push(`${classification}_is_not_physical_or_independent_host_evidence`);
  }

  const hosts = Array.isArray(input.hosts) ? input.hosts : [];
  if (hosts.length < 3) reasons.push("fewer_than_three_hosts");
  const hostIds = new Set<string>();
  const hostFingerprints = new Set<string>();
  const nodeIds = new Set<string>();
  const nodeFingerprints = new Set<string>();
  const osSet = new Set<string>();
  for (const host of hosts) {
    if (!isRecord(host)
      || !nonEmpty(host.host_id) || !nonEmpty(host.host_fingerprint) || !nonEmpty(host.os)
      || !nonEmpty(host.os_version) || !nonEmpty(host.arch) || !nonEmpty(host.non_loopback_address)
      || !nonEmpty(host.node_id) || !nonEmpty(host.node_key_fingerprint)) {
      reasons.push("host_attestation_fields_invalid");
      continue;
    }
    if (isLoopbackAddress(host.non_loopback_address)) reasons.push("host_address_is_loopback");
    if (hostIds.has(host.host_id)) reasons.push("duplicate_host_id");
    if (hostFingerprints.has(host.host_fingerprint)) reasons.push("duplicate_host_fingerprint");
    if (nodeIds.has(host.node_id)) reasons.push("duplicate_node_id");
    if (nodeFingerprints.has(host.node_key_fingerprint)) reasons.push("duplicate_node_key_fingerprint");
    hostIds.add(host.host_id);
    hostFingerprints.add(host.host_fingerprint);
    nodeIds.add(host.node_id);
    nodeFingerprints.add(host.node_key_fingerprint);
    osSet.add(String(host.os).toLowerCase());
  }
  for (const requiredOs of ["windows", "linux", "darwin"]) {
    if (!osSet.has(requiredOs)) reasons.push(`missing_os:${requiredOs}`);
  }
  if (!isRecord(input.relay)) {
    reasons.push("relay_attestation_missing");
  } else {
    if (typeof input.relay.relay_url !== "string" || !/^wss:\/\//.test(input.relay.relay_url)) {
      reasons.push("relay_url_must_be_wss");
    }
    if (!nonEmpty(input.relay.relay_host_id) || !nonEmpty(input.relay.relay_host_fingerprint)) {
      reasons.push("relay_host_attestation_missing");
    }
    if (typeof input.relay.relay_url === "string") {
      const hostPart = input.relay.relay_url.replace(/^wss:\/\//, "").split("/")[0].split(":")[0];
      if (isLoopbackAddress(hostPart)) reasons.push("relay_url_is_loopback");
    }
  }

  const scenarios = Array.isArray(input.scenarios) ? input.scenarios : [];
  const byId = new Map<string, QualificationScenario>();
  for (const scenario of scenarios) {
    if (!isRecord(scenario) || !nonEmpty(scenario.id) || typeof scenario.status !== "string") {
      reasons.push("scenario_fields_invalid");
      continue;
    }
    if (byId.has(scenario.id)) reasons.push(`duplicate_scenario:${scenario.id}`);
    byId.set(scenario.id, scenario as unknown as QualificationScenario);
  }
  for (const required of REQUIRED_QUALIFICATION_SCENARIOS) {
    const scenario = byId.get(required);
    if (!scenario) {
      reasons.push(`missing_scenario:${required}`);
      continue;
    }
    if (scenario.status !== "PASS") reasons.push(`scenario_not_pass:${required}:${scenario.status}`);
    if (scenario.runtime_observed !== true) reasons.push(`scenario_not_runtime_observed:${required}`);
    if (!Array.isArray(scenario.evidence_refs) || scenario.evidence_refs.length === 0) {
      reasons.push(`scenario_missing_evidence_refs:${required}`);
    }
  }

  if (reasons.length > 0) return failure("NOT_RUN", classification);
  return {
    gate: "PASS",
    classification,
    reasons: [],
    physical_multi_machine: classification === "physical_multi_machine" || classification === "independent_hosts",
  };
}

/** Internal guard for future runners: throw instead of returning a misleading PASS. */
export function assertQualificationPass(input: unknown, options: { allowFixture?: boolean } = {}): void {
  const result = validateFederationQualification(input, options);
  if (result.gate !== "PASS") {
    throw new FederationError("federation_qualification_not_passed", `qualification is not PASS: ${result.reasons.join(", ")}`);
  }
}
