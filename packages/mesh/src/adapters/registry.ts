/**
 * The honest adapter registry and capability matrix (adapters.md §6–§7).
 *
 * Two rules are enforced here, not just documented:
 *
 *  1. A capability may only be reported `supported` when a complete, signed,
 *     runtime-observed evidence bundle exists at
 *     `evidence/<adapter_id>/<date>/` (manifest, evidence, checksums, event-log
 *     excerpt, audit-chain segment, registration, heartbeat, one message round
 *     trip, one task or lock operation).
 *  2. Missing or incomplete evidence downgrades to `degraded` / `unsupported`.
 *     It never upgrades anything, and a fixture/simulated bundle is capped at
 *     `degraded` because it proves contract conformance only.
 *
 * The matrix below is the repository's claim. `resolveMatrix()` re-derives the
 * states from evidence on disk, and `findUnbackedSupportedClaims()` is the guard
 * the phase-6 suite runs over both this matrix and `docs/agent-mesh/adapters.md`.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { MESH_PROTOCOL_VERSION } from "../protocol/constants.js";
import {
  ADAPTER_MANIFEST_V1_SCHEMA,
  EVIDENCE_CHECKSUMS_SCHEMA,
  EVIDENCE_REQUIRED_FILES,
  EVIDENCE_REQUIRED_OPERATIONS,
  EVIDENCE_SCHEMA,
  type AdapterManifestV1,
  type AdapterMatrixRow,
  type CapabilityDeclaration,
  type CapabilityId,
  type CapabilityView,
  type EvidenceCapabilityState,
  type EvidenceRecord,
  type EvidenceVerification,
} from "./types.js";
import {
  adapterManifestHash,
  computeArtifactIntegrityHash,
  createSignedAdapterManifestV1,
  createUnsignedAdapterManifestV1,
  validateAdapterManifestShape,
  verifyAdapterManifestV1,
  type ArtifactHash,
  type ManifestSigner,
  type TrustedPublisherKeys,
} from "./manifest.js";
import { protocolVersionSupported } from "./negotiate.js";

function view(
  capability: CapabilityId,
  state: CapabilityView["state"],
  reason: string | null,
  evidence: string | null = null,
  verification: CapabilityView["verification"] = "UNVERIFIED",
): CapabilityView {
  return { capability, state, reason, evidence, verification };
}

/**
 * Family-A member capabilities. Everything is a pull surface: presence only
 * refreshes on a tool call, delivery latency is bounded below by the poll
 * interval, locks are advisory to non-mesh tooling, and the agent's own file
 * writes are never observed (D6).
 */
function mcpSurfaceCapabilities(extraPresenceReason?: string): Record<CapabilityId, CapabilityView> {
  const presenceReason = extraPresenceReason
    ? `heartbeat only while the agent calls a mesh tool; ${extraPresenceReason}`
    : "heartbeat only while the agent calls a mesh tool; no background presence";
  return {
    presence: view("presence", "degraded", presenceReason),
    "messaging.direct": view("messaging.direct", "degraded", "pull via mesh_inbox; latency >= poll interval"),
    "messaging.team": view("messaging.team", "degraded", "pull via mesh_inbox; latency >= poll interval"),
    "events.publish": view("events.publish", "degraded", "REPORT/ALERT via mesh_send when the agent calls it"),
    "events.subscribe": view("events.subscribe", "unsupported", "no server push on the MCP surface"),
    "resources.lock": view(
      "resources.lock",
      "degraded",
      "advisory to non-mesh tooling; only mesh-aware clients are refused at mesh_lock",
    ),
    "tasks.claim": view("tasks.claim", "degraded", "the agent must call mesh_task_assign/mesh_task_update"),
    "tasks.report": view("tasks.report", "degraded", "status advances only on an explicit tool call"),
    "tasks.handoff": view("tasks.handoff", "degraded", "message plus reassignment; no context transfer by the adapter"),
    "observation.file_write": view(
      "observation.file_write",
      "unsupported",
      "the agent's own writes are never seen by the adapter (D6)",
    ),
    "observation.process": view("observation.process", "unsupported", "no process observation surface"),
    "identity.attestation": view(
      "identity.attestation",
      "unsupported",
      "USB cannot attest the process holding the key (ADR-0005)",
    ),
  };
}

/** A row whose agent is not installed or has no fixture: nothing to verify. */
function unsupportedCapabilities(reason: string): Record<CapabilityId, CapabilityView> {
  const entries = {} as Record<CapabilityId, CapabilityView>;
  for (const capability of [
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
  ] as CapabilityId[]) {
    entries[capability] = view(capability, "unsupported", reason);
  }
  return entries;
}

/**
 * Family-D (one-shot CLI) capability cells. The real runtime bundle at
 * `evidence/usb-mesh-cli/2026-12-14/` observed registration, presence, one
 * message round trip and a WRITE lock (including lease-expiry reclaim), but a
 * one-shot process has no push, no subscription and no background heartbeat, so
 * every cell stays `degraded`/`unsupported`: observation confirms the limits, it
 * does not turn a command-per-call surface into parity.
 */
function cliOneShotCapabilities(): Record<CapabilityId, CapabilityView> {
  return {
    presence: view(
      "presence",
      "degraded",
      "one-shot commands only: presence is fresh only while `usb mesh heartbeat` or another command runs; no background heartbeat",
    ),
    "messaging.direct": view(
      "messaging.direct",
      "degraded",
      "one signed message per command; no push or reconnect inside the agent, so the peer must poll `usb mesh inbox`",
    ),
    "messaging.team": view(
      "messaging.team",
      "degraded",
      "one signed message per command; no push or reconnect inside the agent",
    ),
    "events.publish": view(
      "events.publish",
      "degraded",
      "REPORT/ALERT only via `usb mesh send --type`; no event stream",
    ),
    "events.subscribe": view(
      "events.subscribe",
      "unsupported",
      "no long-lived socket in a one-shot process, so there is no push subscription",
    ),
    "resources.lock": view(
      "resources.lock",
      "degraded",
      "advisory to non-mesh tooling; a one-shot holder leaves the lease until it expires or is explicitly released",
    ),
    "tasks.claim": view("tasks.claim", "degraded", "explicit `usb mesh task` calls only"),
    "tasks.report": view("tasks.report", "degraded", "explicit `usb mesh task status` call only"),
    "tasks.handoff": view(
      "tasks.handoff",
      "degraded",
      "ownership change plus a signed message; no context transfer by the CLI",
    ),
    "observation.file_write": view("observation.file_write", "unsupported", "no write interception (D6)"),
    "observation.process": view("observation.process", "unsupported", "no process observation surface"),
    "identity.attestation": view("identity.attestation", "unsupported", "no process attestation (ADR-0005)"),
  };
}

/**
 * Family-B (WebSocket push) capability cells. The real bundle at
 * `evidence/custom-ws/2026-12-14/` observed registration, heartbeat, a pushed
 * DIRECT message with an ACK, a cursor resume, and a WRITE lock + release. Only
 * `events.subscribe` is promoted to `supported`: it is the one capability the
 * push transport actually proves. Direct messaging stays `degraded` because
 * delivery is at-least-once and the adapter's bounded queue may drop the oldest
 * message under overflow; presence stays `degraded` because it dies with the
 * adapter process; locks stay advisory.
 */
function wsPushCapabilities(): Record<CapabilityId, CapabilityView> {
  const runtimeEvidence = "runtime:custom-ws/0.4.0 ws-session 2026-12-14";
  return {
    presence: view(
      "presence",
      "degraded",
      "heartbeat every 15 s only while the adapter process lives; a dead process is detected at the presence TTL",
      runtimeEvidence,
    ),
    "messaging.direct": view(
      "messaging.direct",
      "degraded",
      "real server push observed, but at-least-once delivery and a bounded queue can drop the oldest message on overflow (no exactly-once claim)",
      runtimeEvidence,
    ),
    "messaging.team": view(
      "messaging.team",
      "degraded",
      "same push transport as DIRECT; TEAM traffic was not exercised in the runtime bundle",
    ),
    "events.publish": view(
      "events.publish",
      "degraded",
      "REPORT/ALERT can be sent over the same socket; not exercised in the runtime bundle",
    ),
    "events.subscribe": view(
      "events.subscribe",
      "supported",
      null,
      runtimeEvidence,
      "RUNTIME_OBSERVED",
    ),
    "resources.lock": view(
      "resources.lock",
      "degraded",
      "advisory to non-mesh tooling; the bundle observed a WRITE lock and an explicit release",
      runtimeEvidence,
    ),
    "tasks.claim": view("tasks.claim", "unsupported", "not implemented by the family-B adapter"),
    "tasks.report": view("tasks.report", "unsupported", "not implemented by the family-B adapter"),
    "tasks.handoff": view("tasks.handoff", "unsupported", "not implemented by the family-B adapter"),
    "observation.file_write": view("observation.file_write", "unsupported", "no write interception (D6)"),
    "observation.process": view("observation.process", "unsupported", "no process observation surface"),
    "identity.attestation": view("identity.attestation", "unsupported", "no process attestation (ADR-0005)"),
  };
}

/**
 * Family-C (HTTP poll-only) capability cells. The real bundle at
 * `evidence/custom-mcp/2026-12-14/` observed registration, a heartbeat, a DIRECT
 * message delivered by polling (`delivery=replay`) and ACKed over HTTP, the
 * adapter's signed reply ACKed by the peer, a cursor resume across a process
 * restart, and a WRITE lock + release.
 *
 * **Nothing is promoted.** Polling proves the pull path; it cannot make a
 * capability `supported`, because the contract of every live cell includes being
 * *live*. `events.subscribe` stays `unsupported` (there is no server push to
 * subscribe to) and every other cell stays `degraded` with the measured limit:
 * latency is at least one poll interval, delivery is at-least-once, presence
 * dies with the process and locks are advisory. That is also why families A+B+C+D
 * reaching 4/4 is *not* capability parity.
 */
function pollOnlyCapabilities(): Record<CapabilityId, CapabilityView> {
  const runtimeEvidence = "runtime:custom-mcp/0.4.0 poll-session 2026-12-14";
  return {
    presence: view(
      "presence",
      "degraded",
      "HTTP heartbeat every 15 s only while the adapter process lives; a dead process is detected at the presence TTL",
      runtimeEvidence,
    ),
    "messaging.direct": view(
      "messaging.direct",
      "degraded",
      "pull delivery: GET /mesh/v1/messages?box=inbox plus an HTTP ACK; latency is at least one poll interval (the bundle records the measured distribution: ~0.1-0.2 s at a 300 ms interval) and delivery is at-least-once (an unacknowledged item is redelivered)",
      runtimeEvidence,
    ),
    "messaging.team": view(
      "messaging.team",
      "degraded",
      "same inbox poll as DIRECT; TEAM traffic was not exercised in the runtime bundle",
    ),
    "events.publish": view(
      "events.publish",
      "degraded",
      "REPORT/ALERT can be sent over POST /mesh/v1/messages; not exercised in the runtime bundle",
    ),
    "events.subscribe": view(
      "events.subscribe",
      "unsupported",
      "poll-only transport: the daemon cannot push a frame to this adapter, so there is no subscription cursor to keep live",
    ),
    "resources.lock": view(
      "resources.lock",
      "degraded",
      "advisory to non-mesh tooling; the bundle observed a WRITE lock and an explicit release over the adapter's HTTP session",
      runtimeEvidence,
    ),
    "tasks.claim": view("tasks.claim", "unsupported", "not implemented by the family-C poll adapter"),
    "tasks.report": view("tasks.report", "unsupported", "not implemented by the family-C poll adapter"),
    "tasks.handoff": view("tasks.handoff", "unsupported", "not implemented by the family-C poll adapter"),
    "observation.file_write": view("observation.file_write", "unsupported", "no write interception (D6)"),
    "observation.process": view("observation.process", "unsupported", "no process observation surface"),
    "identity.attestation": view("identity.attestation", "unsupported", "no process attestation (ADR-0005)"),
  };
}

/**
 * The repository's declared matrix. Phase 6 ran real, authenticated sessions on
 * this host: Claude Code 2.1.330, Codex 0.171.0 and OpenCode 2.1.4 each produced
 * a signed, runtime-observed bundle under `evidence/<adapter>/2026-12-14/`
 * (register, heartbeat, DIRECT round trip with ACK, WRITE lock + release), the
 * shipped one-shot CLI produced `evidence/usb-mesh-cli/2026-12-14/` the same
 * way (separate processes, a daemon restart, lock-expiry reclaim), the
 * family-B WebSocket adapter produced `evidence/custom-ws/2026-12-14/` with a
 * real pushed message + ACK and a cursor resume, and the family-C HTTP poll
 * adapter produced `evidence/custom-mcp/2026-12-14/` with a polled message +
 * ACK, pagination/cursor resume and a WRITE lock. Family A/C/D cells stay
 * `degraded`: a runtime-observed pull/one-shot surface is still not parity.
 * The family-B row promotes `events.subscribe` only, because real server push
 * was observed; every other cell names its limitation. `resolveMatrix()` stays
 * the guard and downgrades any supported cell without a verified bundle.
 */
export const ADAPTER_MATRIX: readonly AdapterMatrixRow[] = [
  {
    adapter_id: "claude-code",
    doc_label: "Claude Code",
    display_name: "Claude Code",
    family: "A",
    supported_agents: ["claude-code"],
    integration_surface: "shipped writer, project .mcp.json (mcpServers); no hook writer, no socket",
    capabilities: mcpSurfaceCapabilities("no background heartbeat"),
    trust_ceiling: "RESTRICTED",
    verification_status: "binding_verified; runtime_observed: evidence/claude-code/2026-12-14 (Claude Code 2.1.330)",
    evidence_pending: null,
    notes: "Real Claude Code 2.1.330 session (project .mcp.json, MCP tools only): mesh_register, mesh_heartbeat ONLINE, DIRECT message msg_01M9RYBRFEHAF7NZH19VK2BTXD acknowledged and answered by the peer, reply msg_01M9RYBS9B9VRYD302HX6W5Q0M acked by the agent, and WRITE lock lck_01M9RYC88N3SHNHKZ31WD3VK7X granted then released. Capability cells stay degraded because the surface is pull-based.",
  },
  {
    adapter_id: "codex",
    doc_label: "OpenAI Codex CLI",
    display_name: "OpenAI Codex CLI",
    family: "A",
    supported_agents: ["codex"],
    integration_surface: "shipped writer, project .codex/config.toml (TOML, trust-gated)",
    capabilities: mcpSurfaceCapabilities("inert unless the project is Codex-trusted"),
    trust_ceiling: "RESTRICTED",
    verification_status: "binding_verified; runtime_observed: evidence/codex/2026-12-14 (Codex CLI 0.171.0)",
    evidence_pending: null,
    notes: "Real Codex CLI 0.171.0 session (model gpt-6.2-astra, `codex mcp add` then removed): mesh_register, mesh_heartbeat ONLINE, DIRECT message msg_01M9RYEJSENT92WZ8A5MGK0QH8 acknowledged and answered (reply msg_01M9RYEK9RV453P08E5S893EKD acked), WRITE lock lck_01M9RYEJT39MMHKV4S965YKQ8Q granted then released, all in one mesh session.",
  },
  {
    adapter_id: "opencode",
    doc_label: "OpenCode",
    display_name: "OpenCode",
    family: "A",
    supported_agents: ["opencode"],
    integration_surface: "shipped writer, opencode.json (mcp, local argv)",
    capabilities: mcpSurfaceCapabilities(),
    trust_ceiling: "RESTRICTED",
    verification_status: "binding_verified; runtime_observed: evidence/opencode/2026-12-14 (OpenCode 2.1.4)",
    evidence_pending: null,
    notes: "Real OpenCode 2.1.4 session (model nvidia/nvidia/nemotron-3.5-lightning-30b-a3b; the default OpenCode Go subscription is expired): mesh_register, mesh_heartbeat ONLINE, DIRECT message msg_01M9RYG4JAQBAWJ8KP4EBQ5S95 acknowledged and answered (reply msg_01M9RYG5EJX2JVNFD0GJ3FJN9C acked), WRITE lock lck_01M9RYG5Q2EYD16AE75M3561JT granted then released, all in one mesh session.",
  },
  {
    adapter_id: "gemini-cli",
    doc_label: "Gemini CLI",
    display_name: "Gemini CLI",
    family: "A",
    supported_agents: ["gemini"],
    integration_surface: "shipped writer, .gemini/settings.json (mcpServers)",
    capabilities: unsupportedCapabilities("not_installed: Gemini CLI is not installed on the verification host"),
    trust_ceiling: "RESTRICTED",
    verification_status: "unsupported: agent_not_installed",
    evidence_pending: "unsupported: agent_not_installed (no gemini binary on the verification host)",
    notes: "The binding writer exists; the agent does not, so nothing could be observed.",
  },
  {
    adapter_id: "cursor",
    doc_label: "Cursor",
    display_name: "Cursor",
    family: "A",
    supported_agents: ["cursor"],
    integration_surface: "shipped writer, .cursor/mcp.json (mcpServers)",
    capabilities: unsupportedCapabilities("not_installed: Cursor is not installed on the verification host"),
    trust_ceiling: "RESTRICTED",
    verification_status: "unsupported: agent_not_installed",
    evidence_pending: "unsupported: agent_not_installed (no Cursor application on the verification host)",
    notes: "Opening Cursor would launch a browser/Electron UI; explicitly out of scope.",
  },
  {
    adapter_id: "copilot",
    doc_label: "GitHub Copilot",
    display_name: "GitHub Copilot",
    family: "A",
    supported_agents: ["vscode"],
    integration_surface: "editor surface only (.vscode/mcp.json, servers); no writer for the Copilot CLI or cloud agent",
    capabilities: unsupportedCapabilities(
      "no_usb_writer_for_the_copilot_agent: the editor MCP client is not the agent identity",
    ),
    trust_ceiling: "RESTRICTED",
    verification_status: "unsupported: no writer, no fixture",
    evidence_pending: "unsupported: no USB writer for the Copilot CLI/cloud agent and no fixture",
    notes: "The VS Code editor surface is writable, but it is not the Copilot agent.",
  },
  {
    adapter_id: "aider",
    doc_label: "Aider",
    display_name: "Aider",
    family: "D",
    supported_agents: ["aider"],
    integration_surface: "none — no MCP client USB targets, no writer; instructions-only is documentation, not binding",
    capabilities: unsupportedCapabilities("no_integration_surface: no MCP client USB targets and no writer"),
    trust_ceiling: "UNTRUSTED",
    verification_status: "unsupported: nothing to verify",
    evidence_pending: "unsupported: no integration surface; nothing to verify",
    notes: "Documented as unsupported; do not invent a fixture.",
  },
  {
    adapter_id: "continue",
    doc_label: "Continue",
    display_name: "Continue",
    family: "D",
    supported_agents: ["continue"],
    integration_surface: "no USB writer and no fixture; upstream MCP support exists but USB ships no writer",
    capabilities: unsupportedCapabilities("writer_gap: no USB writer and no fixture (not a protocol limit)"),
    trust_ceiling: "UNTRUSTED",
    verification_status: "unsupported: writer gap, no fixture",
    evidence_pending: "unsupported: writer_gap (no USB writer, no fixture)",
    notes: "The protocol could support it; this repository cannot verify it.",
  },
  {
    adapter_id: "custom-mcp",
    doc_label: "Custom MCP agents",
    display_name: "Custom MCP agents",
    family: "C",
    supported_agents: ["custom-mcp"],
    integration_surface: "HTTP poll-only adapter process (`mesh-poll-adapter.mjs`: GET /mesh/v1/messages?box=inbox&cursor=, HTTP ACK, heartbeat) over the same `AdapterCore` as family B",
    capabilities: pollOnlyCapabilities(),
    trust_ceiling: "RESTRICTED",
    verification_status: "runtime_observed: evidence/custom-mcp/2026-12-14 (real mesh-poll-adapter.mjs process, @peepsick/usb-mesh 0.4.0; register, heartbeat, polled DIRECT + ACK, pagination/cursor resume, WRITE lock + release)",
    evidence_pending: null,
    notes: "Real family-C process against an isolated daemon: Ed25519 HTTP registration, inbox polling with an opaque cursor (multi-page catch-up), a DIRECT message delivered as replay and ACKed over HTTP, a signed reply ACKed by a second real client, a cursor that survived a process restart, and a WRITE lock taken and released. No cell is promoted: polling proves the pull path, not parity — `events.subscribe` stays unsupported (no server push exists to subscribe to) and messaging stays degraded (latency >= one poll interval, at-least-once).",
  },
  {
    adapter_id: "custom-ws",
    doc_label: "Custom CLI agents (family B)",
    display_name: "Custom CLI agents (family B)",
    family: "B",
    supported_agents: ["custom-ws"],
    integration_surface: "@peepsick/usb-mesh adapter SDK (TransportAdapter + AdapterCore) over the daemon WebSocket — the push-capable family",
    capabilities: wsPushCapabilities(),
    trust_ceiling: "VERIFIED",
    verification_status: "runtime_observed: evidence/custom-ws/2026-12-14 (real mesh-ws-adapter.mjs process, @peepsick/usb-mesh 0.4.0; register, heartbeat, pushed DIRECT + ACK, cursor resume, WRITE lock + release)",
    evidence_pending: null,
    notes: "Real family-B process against an isolated daemon: Ed25519 HTTP registration, hello/subscribe/resume, a pushed DIRECT message ACKed by the adapter, a drop/reconnect that resumed from the cursor with duplicate suppression, and a WRITE lock taken and released over the session. Only events.subscribe is supported (the push transport proves it); direct messaging stays degraded because the adapter's bounded queue can drop the oldest message and delivery is at-least-once.",
  },
  {
    adapter_id: "usb-mesh-cli",
    doc_label: "USB mesh CLI (family D)",
    display_name: "USB mesh CLI (family D)",
    family: "D",
    supported_agents: ["usb-mesh-cli"],
    integration_surface: "usb mesh send|heartbeat|inbox|lock|task (one-shot commands, no background process)",
    capabilities: cliOneShotCapabilities(),
    trust_ceiling: "RESTRICTED",
    verification_status: "runtime_observed: evidence/usb-mesh-cli/2026-12-14 (one-shot CLI, same identity across process restarts and a daemon restart)",
    evidence_pending: null,
    notes: "Real isolated daemon driven by separate `node packages/mesh/bin/usb-mesh.mjs` processes: heartbeat registered the CLI identity and reported presence, `send` delivered msg_01M9S05JF36WK60CGCV45PBM68 which the peer acked and answered with msg_01M9S05JM0422WHC1RJ6T98NPT, `inbox --ack` acked that reply, and a WRITE lock lck_01M9S05NQFQ0YKPENRDZ8T2Q7D was never double-granted after its one-shot holder exited; the expired lease was reclaimed as lck_01M9S05Y56TR7SVRB8BN0YD7A3 and released. The daemon was killed and restarted; the same agent id and identity file carried through. Capability cells stay degraded: a command-per-call surface has no push, no subscription and no background presence.",
  },
];

export function adapterRow(adapterId: string): AdapterMatrixRow | undefined {
  return ADAPTER_MATRIX.find((row) => row.adapter_id === adapterId);
}

export function adapterIds(): string[] {
  return ADAPTER_MATRIX.map((row) => row.adapter_id);
}

/** Capabilities that a row declares as `supported` (the only ones evidence must back). */
export function supportedCapabilities(row: AdapterMatrixRow): CapabilityView[] {
  return Object.values(row.capabilities).filter((entry) => entry.state === "supported");
}

function sha256File(file: string): string {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function readText(file: string): string | null {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

function readJson(file: string): unknown | null {
  const text = readText(file);
  if (text === null) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJsonl(text: string): Record<string, unknown>[] | null {
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
  if (lines.length === 0) return null;
  const records: Record<string, unknown>[] = [];
  for (const line of lines) {
    try {
      const parsed = JSON.parse(line) as unknown;
      if (!isRecord(parsed)) return null;
      records.push(parsed);
    } catch {
      return null;
    }
  }
  return records;
}

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
/**
 * The daemon's real audit chain stores hashes as `sha256:<hex>`; older fixture
 * segments used bare hex. Accept both and compare the normalized hex, so a real
 * contiguous tail can be evidence without rewriting the audit log.
 */
const AUDIT_HASH_RE = /^(?:sha256:)?[a-f0-9]{64}$/;

function normalizeAuditHash(value: unknown): string | null {
  if (typeof value !== "string" || !AUDIT_HASH_RE.test(value)) return null;
  return value.replace(/^sha256:/, "").toLowerCase();
}

export interface VerifyEvidenceOptions {
  now?: number;
  trustedPublishers?: TrustedPublisherKeys;
}

/**
 * Verify one evidence bundle. Required parts are adapters.md §7's list:
 * manifest hash, agent version, adapter version, protocol version, OS, session
 * id, event-log excerpt, audit-chain segment, plus evidence for registration,
 * heartbeat, one message round trip and one task or lock operation.
 */
export function verifyEvidence(
  adapterId: string,
  evidenceDir: string,
  options: VerifyEvidenceOptions = {},
): EvidenceVerification {
  const checks: string[] = [];
  const missing: string[] = [];
  const base: EvidenceVerification = {
    adapter_id: adapterId,
    evidence_dir: evidenceDir,
    structural_ok: false,
    state: "unsupported",
    reason: "evidence_missing",
    checks,
    missing,
    manifest_hash: null,
    evidence_class: null,
  };

  let stat: fs.Stats;
  try {
    stat = fs.statSync(evidenceDir);
  } catch {
    return { ...base, reason: "evidence_missing" };
  }
  if (!stat.isDirectory()) return { ...base, reason: "evidence_not_a_directory" };

  const file = (name: string): string => path.join(evidenceDir, name);
  const manifestRaw = readJson(file("manifest.json"));
  const evidenceRaw = readJson(file("evidence.json"));
  const checksumsRaw = readJson(file("checksums.json"));
  const eventsText = readText(file("events.jsonl"));
  const auditText = readText(file("audit.jsonl"));

  if (manifestRaw === null) missing.push("manifest.json");
  if (evidenceRaw === null) missing.push("evidence.json");
  if (checksumsRaw === null) missing.push("checksums.json");
  if (eventsText === null || eventsText.trim().length === 0) missing.push("events.jsonl");
  if (auditText === null || auditText.trim().length === 0) missing.push("audit.jsonl");

  // Checksums bind every required file to the bytes on disk.
  let checksums: Record<string, string> | null = null;
  if (checksumsRaw !== null) {
    if (!isRecord(checksumsRaw) || checksumsRaw.schema !== EVIDENCE_CHECKSUMS_SCHEMA
      || !isRecord(checksumsRaw.files)) {
      missing.push("checksums.schema");
    } else {
      checksums = checksumsRaw.files as Record<string, string>;
      checks.push("checksums.schema");
    }
  }
  if (checksums) {
    for (const name of EVIDENCE_REQUIRED_FILES) {
      // A checksum file cannot hash itself; manifest.json is covered below.
      if (name === "checksums.json") continue;
      if (typeof checksums[name] !== "string") {
        missing.push(`checksum_entry:${name}`);
        continue;
      }
      try {
        if (sha256File(file(name)) !== checksums[name]) missing.push(`checksum_mismatch:${name}`);
        else checks.push(`checksum:${name}`);
      } catch {
        missing.push(`checksum_unreadable:${name}`);
      }
    }
  }

  const manifest = isRecord(manifestRaw) ? (manifestRaw as unknown as AdapterManifestV1) : null;
  if (manifest) {
    if (manifest.schema !== ADAPTER_MANIFEST_V1_SCHEMA) {
      missing.push("manifest.schema");
    } else {
      checks.push("manifest.schema");
    }
    if (manifest.adapter_id !== adapterId) missing.push("manifest.adapter_id_mismatch");
    else checks.push("manifest.adapter_id");
    const shape = validateAdapterManifestShape(manifest);
    if (!shape.ok) missing.push(`manifest_shape:${shape.reason}`);
    else checks.push("manifest.shape");
    checks.push(`manifest.hash:${adapterManifestHash(manifest)}`);
    // The bundle must bind this exact manifest document.
    if (isRecord(checksumsRaw)) {
      const boundHash = checksumsRaw.manifest_hash;
      if (typeof boundHash !== "string") missing.push("checksums.manifest_hash");
      else if (boundHash !== adapterManifestHash(manifest)) {
        missing.push("checksums.manifest_hash_mismatch");
      } else {
        checks.push("checksums.manifest_hash");
      }
    }
  }

  const evidence = isRecord(evidenceRaw) ? (evidenceRaw as unknown as EvidenceRecord) : null;
  let integrityMismatch: string | null = null;
  if (manifest && checksums) {
    // The integrity hash covers the bundle's content files (manifest/checksums excluded).
    try {
      const entries: ArtifactHash[] = Object.keys(checksums)
        .filter((name) => name !== "manifest.json")
        .map((name) => ({
          path: name,
          sha256: sha256File(file(name)),
        }));
      const computed = computeArtifactIntegrityHash(entries);
      if (computed !== manifest.integrity_hash) integrityMismatch = "integrity_hash_mismatch";
      else checks.push("manifest.integrity_hash");
    } catch {
      integrityMismatch = "integrity_hash_uncomputable";
    }
  }

  if (evidence) {
    if (evidence.schema !== EVIDENCE_SCHEMA) missing.push("evidence.schema");
    else checks.push("evidence.schema");
    if (evidence.adapter_id !== adapterId) missing.push("evidence.adapter_id_mismatch");
    else checks.push("evidence.adapter_id");

    if (typeof evidence.session_id !== "string" || evidence.session_id.length === 0) {
      missing.push("evidence.session_id");
    } else checks.push("evidence.session_id");
    for (const field of ["agent_version", "adapter_version", "protocol_version", "os"] as const) {
      if (typeof evidence[field] !== "string" || (evidence[field] as string).length === 0) {
        missing.push(`evidence.${field}`);
      } else checks.push(`evidence.${field}`);
    }
    if (typeof evidence.recorded_at !== "string" || !ISO_RE.test(evidence.recorded_at)) {
      missing.push("evidence.recorded_at");
    }
    if (evidence.evidence_class !== "runtime_observed"
      && evidence.evidence_class !== "fixture"
      && evidence.evidence_class !== "simulated") {
      missing.push("evidence.evidence_class");
    } else {
      checks.push(`evidence.evidence_class:${evidence.evidence_class}`);
    }

    if (manifest) {
      if (evidence.adapter_version !== manifest.adapter_version) {
        missing.push("evidence.adapter_version_mismatch");
      }
      if (typeof evidence.protocol_version !== "string"
        || !protocolVersionSupported(manifest.supported_protocol_versions, evidence.protocol_version)) {
        missing.push("evidence.protocol_version_not_declared");
      }
      if (typeof evidence.manifest_hash === "string" && evidence.manifest_hash !== adapterManifestHash(manifest)) {
        missing.push("evidence.manifest_hash_mismatch");
      }
    }

    for (const operation of EVIDENCE_REQUIRED_OPERATIONS) {
      const record = evidence.operations?.[operation];
      if (!isRecord(record)) {
        missing.push(`operation:${operation}`);
        continue;
      }
      const verifiedAt = record.verified_at;
      const detail = record.detail;
      if (typeof verifiedAt !== "string" || !ISO_RE.test(verifiedAt)
        || typeof detail !== "string" || detail.trim().length === 0) {
        missing.push(`operation:${operation}`);
        continue;
      }
      if (operation === "message_round_trip"
        && (typeof record.message_id !== "string" || record.message_id.length === 0)) {
        missing.push("operation:message_round_trip.message_id");
        continue;
      }
      if (operation === "task_or_lock"
        && (typeof record.task_id !== "string" || record.task_id.length === 0)
        && (typeof record.lock_id !== "string" || record.lock_id.length === 0)) {
        missing.push("operation:task_or_lock.id");
        continue;
      }
      checks.push(`operation:${operation}`);
    }

    // Event-log excerpt: at least one parseable event record.
    if (typeof evidence.event_log_excerpt !== "string" || evidence.event_log_excerpt.length === 0) {
      missing.push("evidence.event_log_excerpt");
    } else {
      const excerptPath = path.resolve(evidenceDir, evidence.event_log_excerpt);
      const excerpt = readText(excerptPath);
      const records = excerpt === null ? null : parseJsonl(excerpt);
      if (records === null) missing.push("event_log_excerpt.empty_or_invalid");
      else checks.push(`event_log_excerpt.records:${records.length}`);
    }

    // Audit-chain segment: parseable, seq-ordered, hash-linked where contiguous.
    if (typeof evidence.audit_chain_segment !== "string" || evidence.audit_chain_segment.length === 0) {
      missing.push("evidence.audit_chain_segment");
    } else {
      const segmentPath = path.resolve(evidenceDir, evidence.audit_chain_segment);
      const segment = readText(segmentPath);
      const records = segment === null ? null : parseJsonl(segment);
      if (records === null) {
        missing.push("audit_chain_segment.empty_or_invalid");
      } else {
        let previous: Record<string, unknown> | null = null;
        let previousHash: string | null = null;
        let chainOk = true;
        for (const record of records) {
          const hash = normalizeAuditHash(record.hash);
          const prevHash = normalizeAuditHash(record.prev_hash);
          if (typeof record.seq !== "number" || hash === null || prevHash === null) {
            chainOk = false;
            break;
          }
          if (previous && previousHash !== null
            && (record.seq as number) === (previous.seq as number) + 1
            && prevHash !== previousHash) {
            chainOk = false;
            break;
          }
          previous = record;
          previousHash = hash;
        }
        if (!chainOk) missing.push("audit_chain_segment.unlinked");
        else checks.push(`audit_chain_segment.records:${records.length}`);
      }
    }
  }

  const structuralOk = missing.length === 0 && integrityMismatch === null;
  let state: EvidenceCapabilityState = "degraded";
  let reason = "evidence_incomplete";

  if (missing.length > 0) {
    if (missing.length === EVIDENCE_REQUIRED_FILES.length && manifestRaw === null && evidenceRaw === null) {
      reason = "evidence_incomplete:bundle_unreadable";
    } else {
      reason = `evidence_incomplete:${missing.slice(0, 8).join(",")}`;
    }
    state = "degraded";
  } else if (integrityMismatch !== null) {
    state = "unsupported";
    reason = `manifest_tampered:${integrityMismatch}`;
  } else if (!manifest || typeof manifest.signature !== "string" || manifest.signature.length === 0) {
    state = "degraded";
    reason = "manifest_unverified: unsigned local manifest can never be supported";
  } else {
    const verification = verifyAdapterManifestV1(manifest, {
      trustedPublishers: options.trustedPublishers,
      integrityHash: manifest.integrity_hash,
      requireIntegrity: false,
      now: options.now,
    });
    if (!verification.ok) {
      if (verification.code === "E_MANIFEST_SIGNATURE" && verification.reason.startsWith("publisher_not_trusted")) {
        state = "degraded";
        reason = `publisher_not_trusted:${manifest.publisher_identity}`;
      } else if (verification.code === "E_MANIFEST_WINDOW" || verification.code === "E_MANIFEST_SCHEMA") {
        state = "degraded";
        reason = `manifest_invalid:${verification.reason}`;
      } else {
        state = "unsupported";
        reason = `manifest_tampered:${verification.reason}`;
      }
    } else if (evidence && evidence.evidence_class !== "runtime_observed") {
      state = "degraded";
      reason = `evidence_class:${evidence.evidence_class}: contract conformance only, never support`;
    } else {
      state = "supported";
      reason = "evidence_complete_signed_runtime_observed";
    }
  }

  return {
    adapter_id: adapterId,
    evidence_dir: evidenceDir,
    structural_ok: structuralOk,
    state,
    reason,
    checks,
    missing,
    manifest_hash: manifest ? adapterManifestHash(manifest) : null,
    evidence_class: evidence?.evidence_class ?? null,
  };
}

/** Evidence directories for an adapter, newest date first. */
export function evidenceDirsFor(adapterId: string, evidenceRoot: string): string[] {
  const dir = path.join(evidenceRoot, adapterId);
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries
    .filter((entry) => entry.isDirectory() && /^\d{4}-\d{2}-\d{2}$/.test(entry.name))
    .map((entry) => path.join(dir, entry.name))
    .sort()
    .reverse();
}

export interface UnbackedClaim {
  adapter_id: string;
  claim: string;
  reason: string;
}

export type EvidenceResolver = (adapterId: string) => EvidenceVerification;

/**
 * The honesty guard: every `supported` claim must be backed by a bundle whose
 * verification itself reports `supported`. Anything else is a violation.
 */
export function findUnbackedSupportedClaims(
  rows: readonly AdapterMatrixRow[],
  resolveEvidence: EvidenceResolver,
): UnbackedClaim[] {
  const violations: UnbackedClaim[] = [];
  for (const row of rows) {
    for (const capability of supportedCapabilities(row)) {
      const verification = resolveEvidence(row.adapter_id);
      if (verification.state !== "supported") {
        violations.push({
          adapter_id: row.adapter_id,
          claim: `capability:${capability.capability}`,
          reason: `${verification.state}: ${verification.reason}`,
        });
      }
    }
    if (/\bsupported\b/.test(row.verification_status)) {
      const verification = resolveEvidence(row.adapter_id);
      if (verification.state !== "supported") {
        violations.push({
          adapter_id: row.adapter_id,
          claim: "verification_status",
          reason: `${verification.state}: ${verification.reason}`,
        });
      }
    }
  }
  return violations;
}

export interface MatrixResolution {
  rows: AdapterMatrixRow[];
  violations: UnbackedClaim[];
  evidence_root: string;
}

/**
 * Resolve the matrix with an injected evidence resolver. This is the same code
 * `resolveMatrix` runs; it is exported so the phase-6 suite can prove both
 * directions (a backed `supported` claim survives, an unbacked one is
 * downgraded) without writing any fake evidence bundle.
 */
export function resolveMatrixRows(
  rows: readonly AdapterMatrixRow[],
  resolveEvidence: EvidenceResolver,
  evidenceRoot: string,
): MatrixResolution {
  const violations: UnbackedClaim[] = [];
  const resolved = rows.map((source): AdapterMatrixRow => {
    const row: AdapterMatrixRow = {
      ...source,
      capabilities: { ...source.capabilities },
    };
    const supported = supportedCapabilities(source);
    if (supported.length === 0) return row;

    const verification = resolveEvidence(source.adapter_id);
    let downgradedAny = false;
    for (const capability of supported) {
      if (verification.state === "supported") continue;
      row.capabilities[capability.capability] = {
        ...capability,
        state: "degraded",
        reason: `evidence_pending: ${verification.reason}`,
        evidence: null,
        verification: "UNVERIFIED",
      };
      downgradedAny = true;
    }
    if (verification.state !== "supported") {
      violations.push({
        adapter_id: source.adapter_id,
        claim: "capability:supported",
        reason: `${verification.state}: ${verification.reason}`,
      });
    }
    if (downgradedAny) {
      row.verification_status = `${source.verification_status}; downgraded: evidence not verified`;
    }
    return row;
  });
  return { rows: resolved, violations, evidence_root: evidenceRoot };
}

/**
 * Re-derive the matrix from what is on disk. A `supported` claim without a
 * complete bundle is downgraded in the returned rows and reported as a
 * violation, so a docs/code edit alone can never ship as support.
 */
export function resolveMatrix(options: {
  evidenceRoot: string;
  now?: number;
  trustedPublishers?: TrustedPublisherKeys;
}): MatrixResolution {
  return resolveMatrixRows(
    ADAPTER_MATRIX,
    (adapterId) => {
      const dirs = evidenceDirsFor(adapterId, options.evidenceRoot);
      return dirs.length === 0
        ? {
          adapter_id: adapterId,
          evidence_dir: path.join(options.evidenceRoot, adapterId),
          structural_ok: false,
          state: "unsupported",
          reason: "evidence_missing",
          checks: [],
          missing: ["evidence_dir"],
          manifest_hash: null,
          evidence_class: null,
        }
        : verifyEvidence(adapterId, dirs[0], options);
    },
    options.evidenceRoot,
  );
}

export interface RecordEvidenceOptions {
  adapterId: string;
  evidenceDir: string;
  signer?: ManifestSigner;
  notBefore?: string;
  expiresAt?: string;
}

export interface RecordEvidenceResult {
  ok: true;
  adapter_id: string;
  manifest_path: string;
  checksums_path: string;
  manifest_hash: string;
  integrity_hash: string;
  verification: "VERIFIED" | "UNVERIFIED";
  files: string[];
  manifest: AdapterManifestV1;
}

const DEFAULT_ADAPTER_PERMISSIONS = {
  filesystem: "none" as const,
  network: false as const,
  execute: false as const,
  remediation: false as const,
  mesh: ["register", "heartbeat", "message:direct", "resource:lock", "task:read", "mcp:tools"],
};

/**
 * `usb mesh adapters record` — write `manifest.json` + `checksums.json` into an
 * evidence directory. It does not invent evidence: `evidence.json` must already
 * exist, and the manifest is unsigned (explicitly `UNVERIFIED`) unless a signing
 * key is supplied.
 */
export function recordEvidenceBundle(
  options: RecordEvidenceOptions,
): { ok: true; value: RecordEvidenceResult } | { ok: false; reason: string } {
  const row = adapterRow(options.adapterId);
  if (!row) return { ok: false, reason: `unknown_adapter:${options.adapterId}` };
  const evidenceFile = path.join(options.evidenceDir, "evidence.json");
  const evidenceRaw = readJson(evidenceFile);
  if (!isRecord(evidenceRaw)) return { ok: false, reason: "evidence_json_missing_or_invalid" };
  if (evidenceRaw.schema !== EVIDENCE_SCHEMA) return { ok: false, reason: "evidence_schema_invalid" };
  if (evidenceRaw.adapter_id !== options.adapterId) return { ok: false, reason: "evidence_adapter_id_mismatch" };
  if (typeof evidenceRaw.adapter_version !== "string" || evidenceRaw.adapter_version.length === 0) {
    return { ok: false, reason: "evidence_adapter_version_required" };
  }

  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(options.evidenceDir, { withFileTypes: true });
  } catch {
    return { ok: false, reason: "evidence_dir_unreadable" };
  }
  const files = entries
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .filter((name) => name !== "manifest.json" && name !== "checksums.json" && !name.startsWith("."))
    .sort();
  if (!files.includes("evidence.json")) return { ok: false, reason: "evidence_json_missing" };

  let artifacts: ArtifactHash[];
  try {
    artifacts = files.map((name) => ({
      path: name,
      sha256: sha256File(path.join(options.evidenceDir, name)),
    }));
  } catch (error) {
    return { ok: false, reason: `evidence_file_unreadable:${(error as Error).message}` };
  }
  const integrityHash = computeArtifactIntegrityHash(artifacts);

  const capabilities: Record<string, CapabilityDeclaration> = {};
  for (const capability of Object.values(row.capabilities)) {
    const declaration: CapabilityDeclaration = { state: capability.state };
    if (capability.reason) declaration.reason = capability.reason;
    if (capability.evidence) declaration.evidence = capability.evidence;
    capabilities[capability.capability] = declaration;
  }

  const baseManifest = {
    schema: ADAPTER_MANIFEST_V1_SCHEMA,
    adapter_id: options.adapterId,
    adapter_version: evidenceRaw.adapter_version,
    supported_agents: row.supported_agents,
    supported_protocol_versions: [MESH_PROTOCOL_VERSION],
    capabilities,
    required_permissions: DEFAULT_ADAPTER_PERMISSIONS,
    entrypoint: `usb mesh adapter run ${options.adapterId}`,
    integrity_hash: integrityHash,
    publisher_identity: options.signer?.key_id ?? "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ...(options.notBefore ? { not_before: options.notBefore } : {}),
    ...(options.expiresAt ? { expires_at: options.expiresAt } : {}),
  };
  const manifest = options.signer
    ? createSignedAdapterManifestV1(baseManifest, options.signer)
    : createUnsignedAdapterManifestV1(baseManifest);

  const manifestPath = path.join(options.evidenceDir, "manifest.json");
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  const allFiles = [...files, "manifest.json"].sort();
  const checksums: Record<string, string> = {};
  for (const name of allFiles) checksums[name] = sha256File(path.join(options.evidenceDir, name));
  const checksumsPath = path.join(options.evidenceDir, "checksums.json");
  fs.writeFileSync(checksumsPath, `${JSON.stringify({
    schema: EVIDENCE_CHECKSUMS_SCHEMA,
    manifest_hash: adapterManifestHash(manifest),
    files: checksums,
  }, null, 2)}\n`);

  return {
    ok: true,
    value: {
      ok: true,
      adapter_id: options.adapterId,
      manifest_path: manifestPath,
      checksums_path: checksumsPath,
      manifest_hash: adapterManifestHash(manifest),
      integrity_hash: integrityHash,
      verification: options.signer ? "VERIFIED" : "UNVERIFIED",
      files: allFiles,
      manifest,
    },
  };
}
