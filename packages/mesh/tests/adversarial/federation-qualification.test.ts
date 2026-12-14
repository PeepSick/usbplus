/**
 * Adversarial suite (phase 7.4.4): multi-machine qualification evidence rules.
 * Fixtures are explicitly labelled and accepted only with allowFixture=true;
 * loopback/container/incomplete/secret-containing bundles never receive PASS.
 */
import { describe, expect, it } from "vitest";
import {
  FEDERATION_QUALIFICATION_SCHEMA,
  REQUIRED_QUALIFICATION_SCENARIOS,
  assertQualificationPass,
  validateFederationQualification,
} from "../../dist/index.js";

const HOSTS = [
  { host_id: "win-node", host_fingerprint: "win-host-fp-1", os: "windows", os_version: "11", arch: "x64", non_loopback_address: "192.0.2.10", node_id: "usb-mesh-node:WIN", node_key_fingerprint: "win-node-key-fp" },
  { host_id: "mac-node", host_fingerprint: "mac-host-fp-1", os: "darwin", os_version: "15", arch: "arm64", non_loopback_address: "192.0.2.11", node_id: "usb-mesh-node:MAC", node_key_fingerprint: "mac-node-key-fp" },
  { host_id: "linux-node", host_fingerprint: "linux-host-fp-1", os: "linux", os_version: "24.04", arch: "x64", non_loopback_address: "192.0.2.12", node_id: "usb-mesh-node:LINUX", node_key_fingerprint: "linux-node-key-fp" },
];

function evidence(overrides: Record<string, unknown> = {}) {
  return {
    schema: FEDERATION_QUALIFICATION_SCHEMA,
    generated_at: new Date().toISOString(),
    evidence_kind: "runtime_observed",
    fixture: true,
    classification: "independent_hosts",
    hosts: HOSTS.map((host) => ({ ...host })),
    relay: {
      relay_url: "wss://relay.example.test:8787",
      relay_host_id: "relay-host",
      relay_host_fingerprint: "relay-host-fp",
    },
    scenarios: REQUIRED_QUALIFICATION_SCENARIOS.map((id) => ({
      id,
      status: "PASS",
      runtime_observed: true,
      observed_at: new Date().toISOString(),
      summary: `fixture: ${id}`,
      evidence_refs: [`fixtures/${id}.json`],
    })),
    secrets: {
      private_keys_in_bundle: false,
      tokens_in_bundle: false,
      pairing_codes_in_bundle: false,
    },
    collected_by: "fixture-test",
    ...overrides,
  };
}

describe("phase 7.4.4 real multi-machine qualification", () => {
  it("accepts only a complete independent-host fixture in test mode, never as real evidence", () => {
    const valid = evidence();
    expect(validateFederationQualification(valid).gate).toBe("NOT_RUN");
    expect(validateFederationQualification(valid).reasons).toContain("fixture_not_qualification_evidence");
    const accepted = validateFederationQualification(valid, { allowFixture: true });
    expect(accepted.gate).toBe("PASS");
    expect(accepted.physical_multi_machine).toBe(true);
    expect(accepted.reasons).toEqual([]);
    expect(() => assertQualificationPass(valid)).toThrowError(/fixture_not_qualification_evidence/);
  });

  it("never passes same-host loopback or container-single-host evidence", () => {
    for (const classification of ["same_host_loopback", "container_single_host"]) {
      const result = validateFederationQualification(evidence({ classification }), { allowFixture: true });
      expect(result.gate).toBe("NOT_RUN");
      expect(result.physical_multi_machine).toBe(false);
      expect(result.reasons.some((reason) => reason.includes("not_physical_or_independent_host_evidence"))).toBe(true);
    }
  });

  it("requires three distinct non-loopback hosts and Windows/Linux/macOS coverage", () => {
    const twoHosts = validateFederationQualification(evidence({ hosts: HOSTS.slice(0, 2) }), { allowFixture: true });
    expect(twoHosts.gate).toBe("NOT_RUN");
    expect(twoHosts.reasons).toContain("fewer_than_three_hosts");
    expect(twoHosts.reasons).toContain("missing_os:linux");

    const noLinux = validateFederationQualification(evidence({ hosts: [HOSTS[0], HOSTS[1], HOSTS[1]] }), { allowFixture: true });
    expect(noLinux.gate).toBe("NOT_RUN");
    expect(noLinux.reasons.some((reason) => reason.includes("duplicate_host"))).toBe(true);

    const loopback = validateFederationQualification(evidence({
      hosts: HOSTS.map((host) => ({ ...host, non_loopback_address: "127.0.0.1" })),
    }), { allowFixture: true });
    expect(loopback.gate).toBe("NOT_RUN");
    expect(loopback.reasons).toContain("host_address_is_loopback");

    const loopbackRelay = validateFederationQualification(evidence({
      relay: { relay_url: "wss://127.0.0.1:8787", relay_host_id: "relay", relay_host_fingerprint: "relay-fp" },
    }), { allowFixture: true });
    expect(loopbackRelay.gate).toBe("NOT_RUN");
    expect(loopbackRelay.reasons).toContain("relay_url_is_loopback");
    const wsRelay = validateFederationQualification(evidence({
      relay: { relay_url: "ws://relay.example.test:8787", relay_host_id: "relay", relay_host_fingerprint: "relay-fp" },
    }), { allowFixture: true });
    expect(wsRelay.gate).toBe("NOT_RUN");
    expect(wsRelay.reasons).toContain("relay_url_must_be_wss");
  });

  it("requires every scenario to be runtime-observed PASS with evidence references", () => {
    const missing = validateFederationQualification(evidence({
      scenarios: REQUIRED_QUALIFICATION_SCENARIOS.slice(0, -1).map((id) => ({
        id, status: "PASS", runtime_observed: true, observed_at: new Date().toISOString(), summary: "x", evidence_refs: ["x"],
      })),
    }), { allowFixture: true });
    expect(missing.gate).toBe("NOT_RUN");
    expect(missing.reasons).toContain("missing_scenario:authority-bootstrap-checkpoint");

    const failed = validateFederationQualification(evidence({
      scenarios: REQUIRED_QUALIFICATION_SCENARIOS.map((id) => ({
        id, status: id === "concurrent-lock" ? "FAIL" : "PASS", runtime_observed: true,
        observed_at: new Date().toISOString(), summary: "x", evidence_refs: ["x"],
      })),
    }), { allowFixture: true });
    expect(failed.gate).toBe("NOT_RUN");
    expect(failed.reasons).toContain("scenario_not_pass:concurrent-lock:FAIL");

    const notObserved = validateFederationQualification(evidence({
      scenarios: REQUIRED_QUALIFICATION_SCENARIOS.map((id) => ({
        id, status: "PASS", runtime_observed: id !== "direct-e2e",
        observed_at: new Date().toISOString(), summary: "x", evidence_refs: ["x"],
      })),
    }), { allowFixture: true });
    expect(notObserved.gate).toBe("NOT_RUN");
    expect(notObserved.reasons).toContain("scenario_not_runtime_observed:direct-e2e");

    const noRefs = validateFederationQualification(evidence({
      scenarios: REQUIRED_QUALIFICATION_SCENARIOS.map((id) => ({
        id, status: "PASS", runtime_observed: true,
        observed_at: new Date().toISOString(), summary: "x", evidence_refs: [],
      })),
    }), { allowFixture: true });
    expect(noRefs.gate).toBe("NOT_RUN");
    expect(noRefs.reasons).toContain("scenario_missing_evidence_refs:identity-pairing-revocation");
  });

  it("rejects secret-containing, malformed and non-runtime evidence", () => {
    const secret = validateFederationQualification(evidence({
      secrets: { private_keys_in_bundle: true, tokens_in_bundle: false, pairing_codes_in_bundle: false },
    }), { allowFixture: true });
    expect(secret.gate).toBe("NOT_RUN");
    expect(secret.reasons).toContain("secrets_present_in_bundle");

    const fixtureKind = validateFederationQualification(evidence({ evidence_kind: "fixture" }), { allowFixture: true });
    expect(fixtureKind.gate).toBe("NOT_RUN");
    expect(fixtureKind.reasons).toContain("evidence_kind_not_runtime_observed");

    expect(validateFederationQualification(null).gate).toBe("INVALID");
    expect(validateFederationQualification({ schema: "wrong" }).gate).toBe("INVALID");
  });
});
