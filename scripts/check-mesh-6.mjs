#!/usr/bin/env node
/**
 * USB Agent Mesh — phase 6 adapter-ecosystem suite (offline, sandboxed HOME).
 *
 * Asserts the phase-6 bullets in plan.md and the honesty rules in adapters.md:
 *
 *   - capability negotiation per family A/B/C/D, including degraded and
 *     unsupported outcomes — an unsupported capability is never silently granted;
 *   - a signed `usb-mesh-adapter/v1` manifest verifies; tampered, expired,
 *     not-yet-valid, unknown-capability, unknown-permission and unsigned
 *     manifests are refused with stable codes;
 *   - an unsigned local manifest is explicitly UNVERIFIED and none of its
 *     capabilities is ever treated as `supported`;
 *   - incomplete evidence downgrades to degraded/unsupported; a complete but
 *     fixture-labelled bundle is still capped at degraded, never `supported`;
 *   - binding writes the expected project-scope config for Claude Code, Codex
 *     (TOML) and OpenCode (JSON), is idempotent and refuses a foreign entry;
 *   - `usb mesh adapters record` writes manifest.json + checksums.json and the
 *     CLI `verify` exit codes are honest;
 *   - no row in docs/agent-mesh/adapters.md §6 or the code matrix claims
 *     `supported` without a matching evidence/<adapter>/<date>/ bundle.
 *
 * Every bundle this suite writes lives in the sandbox temp directory and is
 * labelled `fixture` on purpose: it proves the verifier and the honesty guard,
 * not agent support. No vendor agent is launched, no browser is touched, no
 * network call is made.
 *
 * Run: node scripts/check-mesh-6.mjs
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const distIndex = path.join(pkg, "dist", "index.js");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
const docsPath = path.join(root, "docs", "agent-mesh", "adapters.md");

const failures = [];
let checkCount = 0;

function check(name, ok, detail = "") {
  checkCount += 1;
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function build() {
  const result = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], {
    encoding: "utf8",
  });
  if (result.status !== 0) {
    console.error(result.stdout || "", result.stderr || "");
    throw new Error("could not build packages/mesh");
  }
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-6-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
process.env.HOME = home;
process.env.USERPROFILE = home;
process.env.USB_MESH_HOME = path.join(home, ".usb-mesh");
const evidenceRoot = path.join(sandbox, "evidence");

function cliRun(args) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    cwd: sandbox,
    env: { ...process.env, USB_MESH_HOME: process.env.USB_MESH_HOME, HOME: home, USERPROFILE: home },
  });
}

function writeFile(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

/** Minimal well-formed audit-chain segment (hash-linked, two records). */
function auditSegment() {
  const first = sha256("audit-1");
  const second = sha256(`${first}:audit-2`);
  return [
    JSON.stringify({
      seq: 1,
      ts: new Date().toISOString(),
      action: "agent.register",
      actor: "agent",
      prev_hash: "0".repeat(64),
      hash: first,
    }),
    JSON.stringify({
      seq: 2,
      ts: new Date().toISOString(),
      action: "agent.heartbeat",
      actor: "agent",
      prev_hash: first,
      hash: second,
    }),
  ].join("\n") + "\n";
}

function eventSegment() {
  return [
    JSON.stringify({ seq: 1, type: "agent.registered", agent_id: "usb-mesh:FIXTURE" }),
    JSON.stringify({ seq: 2, type: "message.delivered", message_id: "msg_FIXTURE" }),
  ].join("\n") + "\n";
}

function evidencePayload(adapterId, { evidenceClass = "fixture", adapterVersion = "0.1.0", operations } = {}) {
  const nowIso = new Date().toISOString();
  const baseOperation = (detail, extra = {}) => ({ verified_at: nowIso, detail, ...extra });
  return {
    schema: "usb-mesh-evidence/v1",
    adapter_id: adapterId,
    evidence_class: evidenceClass,
    session_id: "ses_01J00000000000000000000000",
    agent_version: "0.1.0-fixture",
    adapter_version: adapterVersion,
    protocol_version: "usb-mesh-protocol/v1",
    os: `${os.platform()} (fixture sandbox)`,
    node: process.version,
    recorded_at: nowIso,
    operations: operations ?? {
      registration: baseOperation("fixture registration round trip", { agent_id: "usb-mesh:FIXTURE" }),
      heartbeat: baseOperation("fixture heartbeat acknowledged"),
      message_round_trip: baseOperation("fixture direct message and reply", {
        message_id: "msg_01J00000000000000000000001",
        reply_message_id: "msg_01J00000000000000000000002",
      }),
      task_or_lock: baseOperation("fixture exclusive lock granted and released", {
        lock_id: "lck_01J00000000000000000000001",
      }),
    },
    event_log_excerpt: "events.jsonl",
    audit_chain_segment: "audit.jsonl",
    notes: "FIXTURE bundle written by scripts/check-mesh-6.mjs; never evidence of agent support",
  };
}

/** Write the content files of a bundle (manifest/checksums are added by `record`). */
function writeBundle(dir, adapterId, options = {}) {
  fs.mkdirSync(dir, { recursive: true });
  writeFile(path.join(dir, "events.jsonl"), eventSegment());
  writeFile(path.join(dir, "audit.jsonl"), auditSegment());
  writeFile(path.join(dir, "evidence.json"), `${JSON.stringify(evidencePayload(adapterId, options), null, 2)}\n`);
  return dir;
}

function parseDocMatrix(text) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((line) => /^## 6\./.test(line));
  const end = lines.findIndex((line, index) => index > start && /^## 7\./.test(line));
  if (start === -1 || end === -1) return null;
  const rows = [];
  for (const line of lines.slice(start + 1, end)) {
    if (!line.trim().startsWith("|")) continue;
    const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
    if (cells.length === 0) continue;
    const label = cells[0].replaceAll("**", "").trim();
    if (label.length === 0 || label === "Agent" || /^-+$/.test(label) || /^:?-+:?$/.test(label)) continue;
    rows.push({ label, cells, line });
  }
  return rows;
}

async function main() {
  build();
  check("packages/mesh builds (dist emitted)", fs.existsSync(distIndex));
  const mesh = await import(pathToFileURL(distIndex).href);
  check(
    "phase-6 adapter exports exist",
    typeof mesh.negotiateAdapter === "function"
      && typeof mesh.verifyAdapterManifestV1 === "function"
      && typeof mesh.verifyEvidence === "function"
      && typeof mesh.resolveMatrix === "function"
      && Array.isArray(mesh.ADAPTER_MATRIX),
  );

  // Signing identity: a real local Ed25519 publisher key (test-scoped).
  const publisher = mesh.generateIdentity();
  const signer = { key_id: publisher.key_id, privateKey: publisher.privateKey };
  const trustedPublishers = new Map([[publisher.key_id, publisher.public_key]]);
  // The repository's family-B (WebSocket push) and family-C (HTTP poll) bundles
  // pin their public publisher key next to the evidence (publisher-key.json); the
  // private half is never in the repo.
  const repoEvidenceRoot = path.join(root, "evidence");
  const repoPublisherPin = (() => {
    const pins = new Map();
    for (const adapterId of ["custom-ws", "custom-mcp"]) {
      try {
        const pin = readJson(path.join(repoEvidenceRoot, adapterId, "2026-12-14", "publisher-key.json"));
        if (pin && typeof pin.key_id === "string" && typeof pin.public_key === "string") {
          pins.set(pin.key_id, pin.public_key);
        }
      } catch {
        // A missing pin just means that bundle cannot verify here.
      }
    }
    return pins;
  })();
  const allTrustedPublishers = new Map([...trustedPublishers, ...repoPublisherPin]);
  const repoVerified = (adapterId) => {
    const dirs = mesh.evidenceDirsFor(adapterId, repoEvidenceRoot);
    return dirs.length === 0
      ? { state: "unsupported", reason: "evidence_missing" }
      : mesh.verifyEvidence(adapterId, dirs[0], { trustedPublishers: allTrustedPublishers });
  };
  const ARTIFACTS = [{ path: "adapter/index.mjs", sha256: sha256("fixture adapter source") }];
  const integrity = mesh.computeArtifactIntegrityHash(ARTIFACTS);
  const PERMISSIONS = {
    filesystem: "read-only",
    network: false,
    execute: false,
    remediation: false,
    mesh: ["register", "heartbeat", "message:direct", "resource:lock", "mcp:tools"],
  };
  const APPROVED = {
    filesystem: "read-only",
    network: "loopback",
    execute: false,
    remediation: false,
    mesh: ["register", "heartbeat", "message:direct", "message:team", "resource:lock", "task:read", "task:write", "mcp:tools"],
  };

  function capabilitySet(overrides = {}) {
    return {
      presence: { state: "degraded", reason: "pull surface: heartbeat only on a tool call" },
      "messaging.direct": { state: "degraded", reason: "pull via mesh_inbox; latency >= poll interval" },
      "resources.lock": { state: "degraded", reason: "advisory to non-mesh tooling" },
      "events.subscribe": { state: "unsupported", reason: "no server push on the MCP surface" },
      "observation.file_write": { state: "unsupported", reason: "the adapter never sees the agent's writes" },
      ...overrides,
    };
  }

  function makeManifest({
    adapterId = "claude-code-mcp",
    adapterVersion = "0.1.0",
    capabilities = capabilitySet(),
    extra = {},
    unsigned = false,
    protocolVersions = ["usb-mesh-protocol/v1"],
  } = {}) {
    const base = {
      schema: mesh.ADAPTER_MANIFEST_V1_SCHEMA,
      adapter_id: adapterId,
      adapter_version: adapterVersion,
      supported_agents: ["claude-code"],
      supported_protocol_versions: protocolVersions,
      capabilities,
      required_permissions: PERMISSIONS,
      entrypoint: `usb mesh adapter run ${adapterId}`,
      integrity_hash: integrity,
      publisher_identity: publisher.key_id,
      ...extra,
    };
    if (unsigned) return mesh.createUnsignedAdapterManifestV1(base);
    return mesh.createSignedAdapterManifestV1(base, signer);
  }

  const verifyOptions = { trustedPublishers, artifacts: ARTIFACTS };
  const surface = mesh.defaultRuntimeSurface({ approved_permissions: APPROVED });

  // 1. Registry / matrix honesty state --------------------------------------
  check("code matrix has one row per documented adapter", mesh.ADAPTER_MATRIX.length === 11, `got ${mesh.ADAPTER_MATRIX.length}`);
  const supportedCells = mesh.ADAPTER_MATRIX.flatMap((row) =>
    mesh.supportedCapabilities(row).map((capability) => ({ row, capability })));
  check(
    "every supported matrix cell is backed by a verified in-repo runtime_observed bundle",
    supportedCells.every(({ row }) => repoVerified(row.adapter_id).state === "supported"),
    JSON.stringify(supportedCells.map(({ row, capability }) => `${row.adapter_id}/${capability.capability}`)),
  );
  const resolved = mesh.resolveMatrix({
    evidenceRoot: repoEvidenceRoot,
    trustedPublishers: allTrustedPublishers,
  });
  check(
    "resolveMatrix reports no unbacked supported claims",
    resolved.violations.length === 0,
    JSON.stringify(resolved.violations),
  );
  check(
    "every matrix row names its family and integration surface",
    mesh.ADAPTER_MATRIX.every((row) => ["A", "B", "C", "D"].includes(row.family) && row.integration_surface.length > 10),
  );

  // 2. Signed manifest verification ----------------------------------------
  const signed = makeManifest();
  const verified = mesh.verifyAdapterManifestV1(signed, verifyOptions);
  check("signed manifest verifies (integrity + Ed25519)", verified.ok === true, verified.ok ? "" : verified.reason);

  const tamperedBody = { ...signed, adapter_version: "9.9.9" };
  const tamperedBodyResult = mesh.verifyAdapterManifestV1(tamperedBody, verifyOptions);
  check(
    "tampered manifest body is refused (E_MANIFEST_SIGNATURE)",
    !tamperedBodyResult.ok && tamperedBodyResult.code === "E_MANIFEST_SIGNATURE",
    JSON.stringify(tamperedBodyResult),
  );

  const integrityResult = mesh.verifyAdapterManifestV1(signed, {
    trustedPublishers,
    integrityHash: sha256("different adapter bytes"),
  });
  check(
    "artifact integrity mismatch is refused (E_MANIFEST_INTEGRITY)",
    !integrityResult.ok && integrityResult.code === "E_MANIFEST_INTEGRITY",
    JSON.stringify(integrityResult),
  );

  const unknownPublisher = mesh.verifyAdapterManifestV1(signed, {
    trustedPublishers: new Map(),
    artifacts: ARTIFACTS,
  });
  check(
    "manifest from an unknown publisher key is refused (E_MANIFEST_SIGNATURE)",
    !unknownPublisher.ok
      && unknownPublisher.code === "E_MANIFEST_SIGNATURE"
      && unknownPublisher.reason.startsWith("publisher_not_trusted"),
    JSON.stringify(unknownPublisher),
  );

  const expiredManifest = makeManifest({
    extra: { expires_at: "2020-01-01T00:00:00.000Z", not_before: "2019-01-01T00:00:00.000Z" },
  });
  const expiredResult = mesh.verifyAdapterManifestV1(expiredManifest, verifyOptions);
  check(
    "expired manifest is refused (E_MANIFEST_WINDOW)",
    !expiredResult.ok && expiredResult.code === "E_MANIFEST_WINDOW",
    JSON.stringify(expiredResult),
  );
  const futureManifest = makeManifest({ extra: { not_before: "2999-01-01T00:00:00.000Z" } });
  const futureResult = mesh.verifyAdapterManifestV1(futureManifest, verifyOptions);
  check(
    "not-yet-valid manifest is refused (E_MANIFEST_WINDOW)",
    !futureResult.ok && futureResult.code === "E_MANIFEST_WINDOW",
    JSON.stringify(futureResult),
  );

  const unknownCapability = makeManifest({
    capabilities: { ...capabilitySet(), teleport: { state: "supported", evidence: "runtime:impossible" } },
  });
  const unknownCapabilityResult = mesh.verifyAdapterManifestV1(unknownCapability, verifyOptions);
  check(
    "unknown capability id is refused",
    !unknownCapabilityResult.ok && /capability_unknown:teleport/.test(unknownCapabilityResult.reason),
    JSON.stringify(unknownCapabilityResult),
  );

  const executePermission = makeManifest({ extra: { required_permissions: { ...PERMISSIONS, execute: true } } });
  const executeResult = mesh.verifyAdapterManifestV1(executePermission, verifyOptions);
  check(
    "execute permission is refused",
    !executeResult.ok && /permission_forbidden:execute/.test(executeResult.reason),
    JSON.stringify(executeResult),
  );
  const enginePermission = makeManifest({ extra: { required_permissions: { ...PERMISSIONS, engine: true } } });
  const engineResult = mesh.verifyAdapterManifestV1(enginePermission, verifyOptions);
  check(
    "unknown permission key is refused",
    !engineResult.ok && /permission_unknown:engine/.test(engineResult.reason),
    JSON.stringify(engineResult),
  );

  const mockEvidence = makeManifest({
    capabilities: capabilitySet({
      presence: { state: "supported", evidence: "mock:unit-test-without-a-process" },
    }),
  });
  const mockResult = mesh.verifyAdapterManifestV1(mockEvidence, verifyOptions);
  check(
    "supported capability resting on mock evidence is refused",
    !mockResult.ok && /capability_evidence_required:presence/.test(mockResult.reason),
    JSON.stringify(mockResult),
  );

  const missingReason = makeManifest({
    capabilities: capabilitySet({ "resources.lock": { state: "degraded" } }),
  });
  const missingReasonResult = mesh.verifyAdapterManifestV1(missingReason, verifyOptions);
  check(
    "degraded capability without a reason is refused",
    !missingReasonResult.ok && /capability_reason_required:resources\.lock/.test(missingReasonResult.reason),
    JSON.stringify(missingReasonResult),
  );

  // 3. Unsigned local manifests --------------------------------------------
  const unsigned = makeManifest({ unsigned: true });
  const unsignedNegotiation = mesh.negotiateAdapter({
    manifest: unsigned,
    surface,
    verify: verifyOptions,
  });
  check(
    "unsigned manifest cannot start a session (E_MANIFEST_SIGNATURE)",
    unsignedNegotiation.ok === false && unsignedNegotiation.code === "E_MANIFEST_SIGNATURE",
    JSON.stringify(unsignedNegotiation),
  );
  const local = mesh.readLocalAdapterManifestV1(unsigned);
  check(
    "unsigned local manifest is explicit UNVERIFIED",
    local.ok === true && local.value.verification === "UNVERIFIED" && local.value.reason === "unsigned_local_manifest",
    JSON.stringify(local),
  );
  check(
    "unsigned local manifest never reports supported",
    local.ok === true && local.value.capabilities.every((entry) => entry.state !== "supported"),
    JSON.stringify(local),
  );

  // 4. Negotiation per family ----------------------------------------------
  const familyA = mesh.negotiateAdapter({ manifest: signed, surface, verify: verifyOptions });
  check("family A (config-bound MCP) negotiates a session", familyA.ok === true, JSON.stringify(familyA));
  if (familyA.ok) {
    const presence = familyA.session.capabilities.find((entry) => entry.capability === "presence");
    check(
      "family A degraded presence stays degraded (not parity)",
      presence?.state === "degraded",
      JSON.stringify(presence),
    );
    check(
      "family A MCP surface refuses events.subscribe (unsupported, named)",
      familyA.session.unsupported.some((entry) => entry.capability === "events.subscribe" && entry.state === "unsupported"),
      JSON.stringify(familyA.session.unsupported),
    );
    let refusal = null;
    try {
      mesh.requireCapability(familyA.session, "events.subscribe");
    } catch (error) {
      refusal = error;
    }
    check(
      "unsupported capability call is refused (never silently succeeds)",
      refusal?.code === "E_CAPABILITY_UNSUPPORTED",
      String(refusal),
    );
  }

  const familyBManifest = makeManifest({
    adapterId: "custom-cli-socket",
    capabilities: capabilitySet({
      presence: { state: "supported", evidence: "runtime:custom-cli/0.1.0 ws-session 2026-12-14" },
      "events.subscribe": { state: "supported", evidence: "runtime:custom-cli/0.1.0 ws-subscribe 2026-12-14" },
    }),
  });
  const familyB = mesh.negotiateAdapter({
    manifest: familyBManifest,
    surface: mesh.defaultRuntimeSurface({ transport: "websocket", approved_permissions: APPROVED }),
    verify: verifyOptions,
  });
  check("family B (SDK/socket) negotiates a session", familyB.ok === true, JSON.stringify(familyB));
  if (familyB.ok) {
    check(
      "family B is the push-capable family (presence supported by the socket surface)",
      familyB.session.family === "B"
        && familyB.session.capabilities.some((entry) => entry.capability === "presence" && entry.state === "supported"),
      JSON.stringify(familyB.session.capabilities),
    );
  }

  const familyC = mesh.negotiateAdapter({
    manifest: signed,
    surface: mesh.defaultRuntimeSurface({ transport: "mcp", approved_permissions: APPROVED }),
    requestedCapabilities: ["events.subscribe"],
    verify: verifyOptions,
  });
  check("family C (MCP-polling-only) negotiates a session", familyC.ok === true, JSON.stringify(familyC));
  if (familyC.ok) {
    check(
      "family C cannot be granted push (events.subscribe listed unsupported)",
      familyC.session.unsupported.some((entry) => entry.capability === "events.subscribe"),
      JSON.stringify(familyC.session.unsupported),
    );
  }

  const familyDManifest = makeManifest({
    adapterId: "usb-mesh-cli",
    capabilities: capabilitySet({ "resources.lock": { state: "unsupported", reason: "one-shot CLI has no lease" } }),
  });
  const familyD = mesh.negotiateAdapter({ manifest: familyDManifest, surface, verify: verifyOptions });
  check(
    "family D refuses a required capability it declares unsupported",
    familyD.ok === false && familyD.code === "E_CAPABILITY_UNSUPPORTED",
    JSON.stringify(familyD),
  );

  const undeclaredManifest = makeManifest({
    adapterId: "one-way-adapter",
    capabilities: {
      presence: { state: "degraded", reason: "pull" },
      "messaging.direct": { state: "degraded", reason: "pull" },
    },
  });
  const undeclared = mesh.negotiateAdapter({ manifest: undeclaredManifest, surface, verify: verifyOptions });
  check(
    "undeclared required capability is refused (E_CAPABILITY_UNDECLARED)",
    undeclared.ok === false && undeclared.code === "E_CAPABILITY_UNDECLARED",
    JSON.stringify(undeclared),
  );

  const surfaceCapManifest = makeManifest({
    capabilities: capabilitySet({
      "observation.file_write": { state: "supported", evidence: "runtime:some-other-runtime 2026-12-14" },
    }),
  });
  const surfaceCap = mesh.negotiateAdapter({ manifest: surfaceCapManifest, surface, verify: verifyOptions });
  check(
    "a capability the runtime surface cannot serve is capped to unsupported",
    surfaceCap.ok === true
      && surfaceCap.session.unsupported.some((entry) => entry.capability === "observation.file_write"
        && entry.reason?.includes("surface_unavailable")),
    JSON.stringify(surfaceCap),
  );

  const belowManifest = makeManifest({ protocolVersions: ["usb-mesh-protocol/v0"] });
  const below = mesh.negotiateAdapter({ manifest: belowManifest, surface, verify: verifyOptions });
  check(
    "protocol version below the runtime minimum is refused",
    below.ok === false && below.code === "E_PROTOCOL_VERSION",
    JSON.stringify(below),
  );
  const aboveManifest = makeManifest({ protocolVersions: ["usb-mesh-protocol/v2"] });
  const above = mesh.negotiateAdapter({ manifest: aboveManifest, surface, verify: verifyOptions });
  check(
    "protocol version above the runtime maximum is refused",
    above.ok === false && above.code === "E_PROTOCOL_VERSION",
    JSON.stringify(above),
  );
  const unparseableManifest = makeManifest({ protocolVersions: ["whatever-version"] });
  const unparseable = mesh.negotiateAdapter({ manifest: unparseableManifest, surface, verify: verifyOptions });
  check(
    "unparseable protocol version is refused",
    unparseable.ok === false && unparseable.code === "E_PROTOCOL_VERSION",
    JSON.stringify(unparseable),
  );

  // Permission escalation is a scope violation, not a quiet intersection.
  const escalation = mesh.negotiateAdapter({
    manifest: makeManifest({ extra: { required_permissions: { ...PERMISSIONS, filesystem: "read-only" } } }),
    surface: mesh.defaultRuntimeSurface({ approved_permissions: { ...APPROVED, filesystem: "none" } }),
    verify: verifyOptions,
  });
  check(
    "a permission the operator did not approve is refused (E_SCOPE_VIOLATION)",
    escalation.ok === false && escalation.code === "E_SCOPE_VIOLATION",
    JSON.stringify(escalation),
  );

  // 5. Evidence bundles ----------------------------------------------------
  const missingEvidence = mesh.verifyEvidence("claude-code", path.join(evidenceRoot, "claude-code", "missing"));
  check(
    "missing evidence directory is unsupported (never supported)",
    missingEvidence.state === "unsupported" && missingEvidence.reason === "evidence_missing",
    JSON.stringify(missingEvidence),
  );

  const incompleteDir = path.join(evidenceRoot, "claude-code", "2026-12-14");
  fs.mkdirSync(incompleteDir, { recursive: true });
  writeFile(path.join(incompleteDir, "evidence.json"), `${JSON.stringify(evidencePayload("claude-code"), null, 2)}\n`);
  const incomplete = mesh.verifyEvidence("claude-code", incompleteDir, { trustedPublishers });
  check(
    "incomplete evidence downgrades to degraded (missing manifest/checksums/segments)",
    incomplete.state === "degraded" && incomplete.reason.startsWith("evidence_incomplete"),
    JSON.stringify(incomplete),
  );

  const supportedRow = {
    ...mesh.ADAPTER_MATRIX[0],
    capabilities: {
      ...mesh.ADAPTER_MATRIX[0].capabilities,
      presence: {
        capability: "presence",
        state: "supported",
        reason: null,
        evidence: "runtime:unit-test-resolver",
        verification: "UNVERIFIED",
      },
    },
    verification_status: "supported",
  };
  const backedResolution = mesh.resolveMatrixRows(
    [supportedRow],
    () => ({ ...incomplete, state: "supported", reason: "evidence_complete_signed_runtime_observed" }),
    evidenceRoot,
  );
  check(
    "matrix resolution keeps a supported claim only when the evidence resolver verifies",
    backedResolution.rows[0].capabilities.presence.state === "supported"
      && backedResolution.violations.length === 0,
    JSON.stringify(backedResolution),
  );
  const unbackedResolution = mesh.resolveMatrixRows([supportedRow], () => incomplete, evidenceRoot);
  check(
    "matrix resolution downgrades an unbacked supported claim and reports it",
    unbackedResolution.rows[0].capabilities.presence.state === "degraded"
      && unbackedResolution.violations.length === 1,
    JSON.stringify(unbackedResolution),
  );

  const fixtureDir = writeBundle(path.join(evidenceRoot, "opencode", "2026-12-14"), "opencode");
  const recorded = mesh.recordEvidenceBundle({ adapterId: "opencode", evidenceDir: fixtureDir });
  check(
    "record writes an unsigned manifest + checksums for a bundle",
    recorded.ok === true
      && fs.existsSync(path.join(fixtureDir, "manifest.json"))
      && fs.existsSync(path.join(fixtureDir, "checksums.json"))
      && recorded.value.verification === "UNVERIFIED",
    JSON.stringify(recorded),
  );
  const fixtureVerification = mesh.verifyEvidence("opencode", fixtureDir, { trustedPublishers });
  check(
    "complete unsigned fixture bundle is structurally complete but not supported",
    fixtureVerification.structural_ok === true && fixtureVerification.state === "degraded"
      && fixtureVerification.reason.includes("manifest_unverified"),
    JSON.stringify(fixtureVerification),
  );

  const signedDir = writeBundle(path.join(evidenceRoot, "codex", "2026-12-14"), "codex");
  const signedRecord = mesh.recordEvidenceBundle({ adapterId: "codex", evidenceDir: signedDir, signer });
  const signedVerification = mesh.verifyEvidence("codex", signedDir, { trustedPublishers });
  check(
    "signed complete bundle verifies, but fixture evidence is capped at degraded",
    signedRecord.ok === true
      && signedVerification.structural_ok === true
      && signedVerification.state === "degraded"
      && signedVerification.reason.startsWith("evidence_class:fixture"),
    JSON.stringify(signedVerification),
  );

  const tamperedDir = writeBundle(path.join(evidenceRoot, "gemini-cli", "2026-12-14"), "gemini-cli");
  mesh.recordEvidenceBundle({ adapterId: "gemini-cli", evidenceDir: tamperedDir });
  fs.appendFileSync(path.join(tamperedDir, "audit.jsonl"), `${JSON.stringify({ seq: 3 })}\n`);
  const tamperedVerification = mesh.verifyEvidence("gemini-cli", tamperedDir, { trustedPublishers });
  check(
    "tampered bundle (checksum mismatch) is downgraded/refused, never supported",
    tamperedVerification.state !== "supported"
      && tamperedVerification.missing.some((item) => item.startsWith("checksum_mismatch")),
    JSON.stringify(tamperedVerification),
  );

  // 6. The honesty guard on the docs + code matrix -------------------------
  const docText = fs.readFileSync(docsPath, "utf8");
  const docRows = parseDocMatrix(docText);
  check("docs matrix §6 parses", Array.isArray(docRows) && docRows.length >= 10, `rows=${docRows?.length ?? 0}`);

  const docClaims = (docRows ?? []).filter((row) => /\bsupported\b/.test(row.line));
  const unbackedDocClaims = docClaims.filter((row) => {
    const adapter = mesh.ADAPTER_MATRIX.find((entry) => entry.doc_label === row.label);
    if (!adapter) return true;
    return repoVerified(adapter.adapter_id).state !== "supported";
  });
  check(
    "no doc row claims supported without a matching evidence bundle",
    unbackedDocClaims.length === 0,
    JSON.stringify(unbackedDocClaims.map((row) => row.label)),
  );

  const codeViolations = mesh.findUnbackedSupportedClaims(mesh.ADAPTER_MATRIX, (adapterId) => repoVerified(adapterId));
  check(
    "no code-matrix row claims supported without a matching evidence bundle",
    codeViolations.length === 0,
    JSON.stringify(codeViolations),
  );

  const claimedRow = {
    ...mesh.ADAPTER_MATRIX[0],
    capabilities: {
      ...mesh.ADAPTER_MATRIX[0].capabilities,
      presence: { capability: "presence", state: "supported", reason: null, evidence: "runtime:claimed", verification: "UNVERIFIED" },
    },
    verification_status: "supported",
  };
  const syntheticViolations = mesh.findUnbackedSupportedClaims([claimedRow], () => incomplete);
  check(
    "the guard detects a synthetic supported claim with no valid bundle (guard is not vacuous)",
    syntheticViolations.length === 2,
    JSON.stringify(syntheticViolations),
  );

  const docLabels = new Set((docRows ?? []).map((row) => row.label));
  const missingDocRows = mesh.ADAPTER_MATRIX.filter((row) => !docLabels.has(row.doc_label));
  check(
    "every code-matrix row has a docs §6 row with the same label",
    missingDocRows.length === 0,
    JSON.stringify(missingDocRows.map((row) => row.doc_label)),
  );

  // 7. CLI `adapters` verbs ------------------------------------------------
  const repoPinEntry = [...repoPublisherPin.entries()][0] ?? null;
  const listArgs = ["adapters", "list", "--json"];
  if (repoPinEntry) listArgs.push("--publisher-key", `${repoPinEntry[0]}=${repoPinEntry[1]}`);
  const list = cliRun(listArgs);
  const listBody = list.status === 0 ? JSON.parse(list.stdout) : null;
  const customWsRow = listBody?.adapters?.find((row) => row.adapter_id === "custom-ws");
  const totalSupportedCells = (listBody?.adapters ?? []).reduce((sum, row) => sum + row.counts.supported, 0);
  check(
    "adapters list --json reports the honest matrix: one supported cell, fully backed",
    listBody !== null
      && listBody.adapter_count === 11
      && listBody.unbacked_supported_claims.length === 0
      && totalSupportedCells === 1
      && customWsRow?.capabilities?.["events.subscribe"]?.state === "supported"
      && customWsRow?.counts?.supported === 1,
    `${list.status} ${totalSupportedCells} ${JSON.stringify(customWsRow?.counts)} ${list.stderr}`,
  );

  const show = cliRun(["adapters", "show", "claude-code", "--json"]);
  const showBody = show.status === 0 ? JSON.parse(show.stdout) : null;
  check(
    "adapters show exposes per-capability states and reasons",
    showBody?.adapter?.adapter_id === "claude-code"
      && showBody.adapter.counts.supported === 0
      && showBody.adapter.capabilities.presence.state === "degraded"
      // A verified runtime bundle clears evidence_pending; every other row must name its gap.
      && (typeof showBody.adapter.evidence_pending === "string"
        || (showBody.adapter.evidence_pending === null
          && /\bruntime_observed\b/.test(showBody.adapter.verification_status))),
    `${show.status} ${show.stderr}`,
  );

  // 8. Binding (Claude / Codex / OpenCode), idempotent, foreign refused ------
  const claudeProject = path.join(sandbox, "project-claude");
  fs.mkdirSync(claudeProject, { recursive: true });
  const firstBind = cliRun([
    "adapters", "bind", "--agent", "claude-code", "--project", claudeProject,
    "--mesh-agent", "claude-main", "--json",
  ]);
  const claudeConfig = readJson(path.join(claudeProject, ".mcp.json"));
  const claudeEntry = claudeConfig?.mcpServers?.["usb-mesh"];
  const claudeTextAfterFirst = fs.readFileSync(path.join(claudeProject, ".mcp.json"), "utf8");
  check(
    "claude-code binding writes .mcp.json with the mesh entry",
    firstBind.status === 0
      && claudeEntry?.command === "usb"
      && JSON.stringify(claudeEntry.args) === JSON.stringify(["mesh", "mcp", "--agent", "claude-main"]),
    `${firstBind.status} ${firstBind.stderr}`,
  );
  const secondBind = cliRun([
    "adapters", "bind", "--agent", "claude-code", "--project", claudeProject,
    "--mesh-agent", "claude-main", "--json",
  ]);
  const secondBody = secondBind.status === 0 ? JSON.parse(secondBind.stdout) : null;
  check(
    "claude-code binding is idempotent (second run writes nothing)",
    secondBind.status === 0
      && secondBody.changed === false
      && fs.readFileSync(path.join(claudeProject, ".mcp.json"), "utf8") === claudeTextAfterFirst,
    `${secondBind.status} ${secondBind.stderr}`,
  );

  const codexProject = path.join(sandbox, "project-codex");
  fs.mkdirSync(codexProject, { recursive: true });
  const codexBind = cliRun(["adapters", "bind", "--agent", "codex", "--project", codexProject, "--json"]);
  const codexText = fs.readFileSync(path.join(codexProject, ".codex", "config.toml"), "utf8");
  check(
    "codex binding writes TOML [mcp_servers.usb-mesh] with the mesh entry",
    codexBind.status === 0
      && codexText.includes("[mcp_servers.usb-mesh]")
      && /args = \["mesh",\s*"mcp",\s*"--agent",\s*"codex"\]/.test(codexText),
    `${codexBind.status} ${codexBind.stderr}`,
  );
  const codexBindAgain = cliRun(["adapters", "bind", "--agent", "codex", "--project", codexProject, "--json"]);
  check(
    "codex binding is idempotent",
    codexBindAgain.status === 0 && JSON.parse(codexBindAgain.stdout).changed === false,
    `${codexBindAgain.status} ${codexBindAgain.stderr}`,
  );

  const opencodeProject = path.join(sandbox, "project-opencode");
  fs.mkdirSync(opencodeProject, { recursive: true });
  const opencodeBind = cliRun(["adapters", "bind", "--agent", "opencode", "--project", opencodeProject, "--json"]);
  const opencodeConfig = readJson(path.join(opencodeProject, "opencode.json"));
  const opencodeEntry = opencodeConfig?.mcp?.["usb-mesh"];
  check(
    "opencode binding writes JSON mcp entry with local argv",
    opencodeBind.status === 0
      && opencodeEntry?.type === "local"
      && JSON.stringify(opencodeEntry.command) === JSON.stringify(["usb", "mesh", "mcp", "--agent", "opencode"]),
    `${opencodeBind.status} ${opencodeBind.stderr}`,
  );
  const opencodeBindAgain = cliRun(["adapters", "bind", "--agent", "opencode", "--project", opencodeProject, "--json"]);
  check(
    "opencode binding is idempotent",
    opencodeBindAgain.status === 0 && JSON.parse(opencodeBindAgain.stdout).changed === false,
    `${opencodeBindAgain.status} ${opencodeBindAgain.stderr}`,
  );

  const foreignProject = path.join(sandbox, "project-foreign");
  fs.mkdirSync(foreignProject, { recursive: true });
  writeFile(
    path.join(foreignProject, ".mcp.json"),
    `${JSON.stringify({ mcpServers: { "usb-mesh": { command: "something-else", args: [] } } }, null, 2)}\n`,
  );
  const foreignText = fs.readFileSync(path.join(foreignProject, ".mcp.json"), "utf8");
  const foreignBind = cliRun(["adapters", "bind", "--agent", "claude-code", "--project", foreignProject]);
  check(
    "binding refuses a foreign usb-mesh entry and leaves it untouched",
    foreignBind.status === 2
      && fs.readFileSync(path.join(foreignProject, ".mcp.json"), "utf8") === foreignText,
    `${foreignBind.status} ${foreignBind.stderr}`,
  );

  // 9. CLI record + verify exit codes --------------------------------------
  const cliEvidenceDir = path.join(sandbox, "cli-evidence", "2026-12-14");
  writeBundle(cliEvidenceDir, "usb-mesh-cli");
  const cliRecord = cliRun(["adapters", "record", "--agent", "usb-mesh-cli", "--evidence", cliEvidenceDir, "--json"]);
  const cliRecordBody = cliRecord.status === 0 ? JSON.parse(cliRecord.stdout) : null;
  check(
    "CLI record writes manifest + checksums and reports UNVERIFIED without a key",
    cliRecordBody?.verification === "UNVERIFIED"
      && fs.existsSync(path.join(cliEvidenceDir, "manifest.json"))
      && fs.existsSync(path.join(cliEvidenceDir, "checksums.json")),
    `${cliRecord.status} ${cliRecord.stderr}`,
  );
  const cliVerifyRefused = cliRun(["adapters", "verify", "usb-mesh-cli", "--evidence", cliEvidenceDir]);
  check(
    "CLI verify exits 2 on evidence that is not supported",
    cliVerifyRefused.status === 2,
    `${cliVerifyRefused.status} ${cliVerifyRefused.stderr}`,
  );
  const cliVerifyAllowed = cliRun([
    "adapters", "verify", "usb-mesh-cli", "--evidence", cliEvidenceDir, "--allow-degraded", "--json",
  ]);
  const allowedBody = cliVerifyAllowed.status === 0 ? JSON.parse(cliVerifyAllowed.stdout) : null;
  check(
    "CLI verify --allow-degraded accepts a degraded bundle (still reports degraded)",
    cliVerifyAllowed.status === 0 && allowedBody.state === "degraded",
    `${cliVerifyAllowed.status} ${cliVerifyAllowed.stderr}`,
  );

  const identityFile = path.join(sandbox, "identity.json");
  fs.writeFileSync(identityFile, `${JSON.stringify(mesh.identityToFile(publisher), null, 2)}\n`, { mode: 0o600 });
  const signedCliDir = path.join(sandbox, "cli-signed", "2026-12-14");
  writeBundle(signedCliDir, "custom-ws");
  const signedCliRecord = cliRun([
    "adapters", "record", "--agent", "custom-ws", "--evidence", signedCliDir, "--key", identityFile, "--json",
  ]);
  const signedCliBody = signedCliRecord.status === 0 ? JSON.parse(signedCliRecord.stdout) : null;
  check(
    "CLI record --key writes a VERIFIED signature",
    signedCliBody?.verification === "VERIFIED",
    `${signedCliRecord.status} ${signedCliRecord.stderr}`,
  );
  const signedCliVerify = cliRun([
    "adapters", "verify", "custom-ws", "--evidence", signedCliDir,
    "--publisher-key", `${publisher.key_id}=${publisher.public_key}`, "--allow-degraded", "--json",
  ]);
  const signedCliBodyVerify = signedCliVerify.status === 0 ? JSON.parse(signedCliVerify.stdout) : null;
  check(
    "CLI verify of a signed fixture bundle stays degraded (fixture evidence is never support)",
    signedCliVerify.status === 0
      && signedCliBodyVerify.state === "degraded"
      && String(signedCliBodyVerify.reason).startsWith("evidence_class:fixture"),
    `${signedCliVerify.status} ${signedCliVerify.stderr}`,
  );

  // 10. In-repo evidence, if present, is a real runtime-observed bundle.
  // The original phase-6 suite asserted `evidence/` was empty (no session had
  // been run). Real family-A/B/D bundles now exist; keep the honesty bar by
  // requiring every in-repo bundle to be structurally complete and labelled
  // runtime_observed. Fixture/simulated bundles are never accepted here.
  if (!fs.existsSync(repoEvidenceRoot)) {
    check("no adapter evidence was created inside the repository (nothing to cite)", true);
  } else {
    const adapterDirs = fs.readdirSync(repoEvidenceRoot, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      // `evidence/federation/<date>` is phase-7.1 federation evidence, not adapter
      // support: it has its own schema and checksums and is verified below.
      .filter((entry) => entry.name !== "federation");
    check("repository evidence contains adapter directories", adapterDirs.length > 0);
    for (const entry of adapterDirs) {
      const dirs = mesh.evidenceDirsFor(entry.name, repoEvidenceRoot);
      check(`repository evidence for ${entry.name} has a dated bundle`, dirs.length > 0);
      for (const dir of dirs) {
        const verification = mesh.verifyEvidence(entry.name, dir);
        check(
          `repository evidence ${entry.name}/${path.basename(dir)} is complete runtime_observed (not fixture)`,
          verification.structural_ok === true && verification.evidence_class === "runtime_observed",
          JSON.stringify(verification),
        );
      }
    }
    // Phase-7.1 federation evidence is a different evidence class. It must be
    // structurally labelled (same-host loopback, not physical multi-machine) and
    // its checksums must match; it is never adapter support.
    const federationEvidence = path.join(repoEvidenceRoot, "federation", "2026-12-14", "evidence.json");
    const federationChecksums = path.join(repoEvidenceRoot, "federation", "2026-12-14", "checksums.json");
    const federationBody = fs.existsSync(federationEvidence) ? readJson(federationEvidence) : null;
    const federationSum = fs.existsSync(federationChecksums) ? readJson(federationChecksums) : null;
    const federationDigest = federationBody
      ? mesh.sha256Hex(fs.readFileSync(federationEvidence))
      : null;
    check(
      "federation evidence is labelled same-host loopback, not physical multi-machine",
      federationBody?.schema === "usb-mesh-federation-evidence/v1"
        && federationBody?.topology?.physical_multimachine === false
        && federationBody?.topology?.kind === "same_host_loopback"
        && Array.isArray(federationBody?.nodes) && federationBody.nodes.length === 2
        && federationBody?.pairing?.both_operators_approved === true
        && federationBody?.revocation?.revoked_node_reconnect_refused === true
        && federationBody?.secrets?.private_keys_in_bundle === false
        && federationBody?.secrets?.pairing_token_in_bundle === false,
      JSON.stringify(federationBody?.topology ?? null),
    );
    check(
      "federation evidence checksums match the committed files",
      federationSum?.algorithm === "sha256"
        && typeof federationSum.files?.["evidence.json"] === "string"
        && federationDigest !== null
        && federationSum.files["evidence.json"] === federationDigest,
    );
    // Phase-7.2 federation evidence (replicated events + E2E DIRECT). Same
    // honesty bar: labelled same-host loopback, destination receipts distinct
    // from relay receipts, no plaintext/keys in the bundle, checksums match.
    const federation72Dir = path.join(repoEvidenceRoot, "federation", "2026-12-14-7.2");
    const federation72Evidence = path.join(federation72Dir, "evidence.json");
    const federation72Checksums = path.join(federation72Dir, "checksums.json");
    const federation72Body = fs.existsSync(federation72Evidence) ? readJson(federation72Evidence) : null;
    const federation72Sum = fs.existsSync(federation72Checksums) ? readJson(federation72Checksums) : null;
    const federation72Text = federation72Body ? fs.readFileSync(federation72Evidence, "utf8") : "";
    check(
      "phase-7.2 federation evidence: same-host loopback, chained batches, distinct receipts, E2E capture without plaintext",
      federation72Body?.schema === "usb-mesh-federation-7.2-evidence/v1"
        && federation72Body?.topology?.physical_multimachine === false
        && federation72Body?.topology?.kind === "same_host_loopback"
        && federation72Body?.replication?.chain_prev_hash_matches === true
        && federation72Body?.replication?.destination?.no_duplicate_event_ids === true
        && federation72Body?.replication?.receipts?.relay_receipt_kind === "relay"
        && federation72Body?.replication?.receipts?.destination_receipt_kind === "destination"
        && federation72Body?.replication?.receipts?.all_sent_have_destination_receipt === true
        && federation72Body?.e2e?.plaintext_absent_in_relay_queue === true
        && federation72Body?.e2e?.plaintext_absent_in_relay_logs === true
        && federation72Body?.e2e?.recipient_decrypted_captured_envelope === true
        && federation72Body?.secrets?.private_keys_in_bundle === false
        && federation72Body?.secrets?.tokens_in_bundle === false
        && federation72Body?.secrets?.pairing_codes_in_bundle === false
        && federation72Body?.not_started?.phase_7_3_distributed_locks_tasks === true
        && !federation72Text.includes("PRIVATE KEY")
        && !federation72Text.includes("EVIDENCE-E2E-PLAINTEXT"),
      JSON.stringify(federation72Body?.topology ?? null),
    );
    check(
      "phase-7.2 federation evidence checksums match the committed files",
      federation72Sum?.algorithm === "sha256"
        && federation72Sum.files?.["evidence.json"] === mesh.sha256Hex(fs.readFileSync(federation72Evidence))
        && federation72Sum.files?.["README.md"] === mesh.sha256Hex(fs.readFileSync(path.join(federation72Dir, "README.md"))),
    );
    // Phase-7.3 federation evidence (distributed locks/tasks). The authority is
    // one operator-designated node, locks are advisory, the authority is never
    // failed over automatically, and the same-host limitation is explicit.
    const federation73Dir = path.join(repoEvidenceRoot, "federation", "2026-12-14-7.3");
    const federation73Evidence = path.join(federation73Dir, "evidence.json");
    const federation73Checksums = path.join(federation73Dir, "checksums.json");
    const federation73Body = fs.existsSync(federation73Evidence) ? readJson(federation73Evidence) : null;
    const federation73Sum = fs.existsSync(federation73Checksums) ? readJson(federation73Checksums) : null;
    const federation73Text = federation73Body ? fs.readFileSync(federation73Evidence, "utf8") : "";
    check(
      "phase-7.3 federation evidence: single authority, signed frames, advisory fencing, fail-closed outage/partition, live revocation",
      federation73Body?.schema === "usb-mesh-federation-7.3-evidence/v1"
        && federation73Body?.runtime_observed === true
        && federation73Body?.topology?.kind === "same_host_loopback"
        && federation73Body?.topology?.physical_multi_machine === false
        && federation73Body?.authority?.relay_is_transport_only === true
        && federation73Body?.authority?.automatic_failover === false
        && federation73Body?.authority?.global_ordering_claim === false
        && federation73Body?.authority?.exactly_once_claim === false
        && federation73Body?.authority?.designation_verified_on_peer === true
        && federation73Body?.authority?.bootstrap_checkpoint_seq === 1
        && federation73Body?.authority?.bootstrap_checkpoint_verified_on_peer === true
        && federation73Body?.locks?.enforcement === "advisory"
        && federation73Body?.locks?.alias_conflict_code === "federation_lock_conflict"
        && federation73Body?.locks?.renew_kept_fence === true
        && federation73Body?.locks?.replacement_fence > federation73Body?.locks?.fence
        && federation73Body?.tasks?.assignment_is_not_execution_permission === true
        && federation73Body?.tasks?.irreversible?.state_after_lease_expiry === "UNKNOWN"
        && federation73Body?.tasks?.irreversible?.reconciliation_required === true
        && federation73Body?.tasks?.irreversible?.operator_reconcile_state === "FAILED"
        && federation73Body?.outage_and_restart?.fence_not_reused === true
        && federation73Body?.asymmetric_partition?.winner_fence > federation73Body?.asymmetric_partition?.isolated_holder_fence
        && federation73Body?.asymmetric_partition?.expired_holder_lock_present_after_reconnect === false
        && federation73Body?.revocation?.revoked_node_state === "REVOKED"
        && federation73Body?.revocation?.next_fence > federation73Body?.revocation?.revoked_lease_fence
        && federation73Body?.secrets?.private_keys_in_bundle === false
        && federation73Body?.secrets?.tokens_in_bundle === false
        && federation73Body?.secrets?.pairing_codes_in_bundle === false
        && federation73Body?.not_started?.phase_7_4 === true
        && !federation73Text.includes("PRIVATE KEY"),
      JSON.stringify(federation73Body?.topology ?? null),
    );
    check(
      "phase-7.3 federation evidence checksums match the committed files",
      federation73Sum?.algorithm === "sha256"
        && federation73Sum.files?.["evidence.json"] === mesh.sha256Hex(fs.readFileSync(federation73Evidence))
        && federation73Sum.files?.["README.md"] === mesh.sha256Hex(fs.readFileSync(path.join(federation73Dir, "README.md"))),
    );
    const customWsVerification = repoVerified("custom-ws");
    check(
      "the family-B bundle verifies supported with its pinned publisher key",
      customWsVerification.state === "supported"
        && customWsVerification.reason === "evidence_complete_signed_runtime_observed",
      JSON.stringify(customWsVerification),
    );
    const customMcpVerification = repoVerified("custom-mcp");
    check(
      "the family-C bundle verifies supported with its pinned publisher key",
      customMcpVerification.state === "supported"
        && customMcpVerification.reason === "evidence_complete_signed_runtime_observed",
      JSON.stringify(customMcpVerification),
    );
    const familyCRow = mesh.adapterRow("custom-mcp");
    check(
      "family C stays honest: runtime_observed, no promoted cell, events.subscribe unsupported",
      familyCRow?.family === "C"
        && /\bruntime_observed\b/.test(familyCRow.verification_status)
        && familyCRow.evidence_pending === null
        && mesh.supportedCapabilities(familyCRow).length === 0
        && familyCRow.capabilities["events.subscribe"].state === "unsupported"
        && familyCRow.capabilities["messaging.direct"].state === "degraded"
        && /\bpoll\b/i.test(familyCRow.capabilities["messaging.direct"].reason ?? ""),
      JSON.stringify(familyCRow?.capabilities?.["events.subscribe"]),
    );
  }

  console.log("");
  console.log("USB Agent Mesh — phase 6 adapter ecosystem");
  console.log(`  checks     ${checkCount}`);
  console.log(`  failed     ${failures.length}`);
  if (failures.length > 0) {
    console.log(`  failed checks: ${failures.join("; ")}`);
  }
  console.log("  matrix     one supported cell (custom-ws/events.subscribe) backed by a");
  console.log("             real family-B push bundle; five other runtime bundles");
  console.log("             (Claude Code, Codex, OpenCode, the one-shot CLI and the");
  console.log("             family-C poll adapter) verify with a pinned publisher key and");
  console.log("             their cells stay degraded/unsupported — latency, at-least-once");
  console.log("             and no push are limits, so families A+B+C+D = 4/4 is not");
  console.log("             capability parity. Fixture bundles above are labelled fixture");
  console.log("             and are never evidence of support.");
  process.exitCode = failures.length === 0 ? 0 : 1;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
