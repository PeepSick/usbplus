/**
 * The phase-4 decision registry and the Council's hard non-bypass rules (PR E).
 *
 * Records are append-only and versioned. A supersede writes a **new** version
 * that names its predecessor; the previous version is marked `SUPERSEDED` by the
 * projection and its text is never rewritten. Votes append to the version they
 * were cast on, one per member per version, and minority opinions survive a
 * supersede instead of being dropped.
 *
 * The non-bypass rules are enforced structurally, not by convention:
 *
 *   - a decision record carries `authority` with `grants_trust: false`,
 *     `grants_resources: false`, `overrides_operator: false`,
 *     `executes_action: false` and `record_only: true`;
 *   - a proposal that tries to carry an authority directive (`trust_level`,
 *     `grant_resources`, `execute`, `override_approval`, `add_member`,
 *     `threshold`, …) is refused with `invalid_envelope` /
 *     `council_authority_denied` instead of being stored and ignored;
 *   - nothing in this module reads or writes `agents.trust_level`, resource
 *     leases, approvals or any execution surface. A passed decision produces a
 *     record; execution, if any, is a separate operator action that is audited on
 *     its own.
 */
import crypto from "node:crypto";
import type { AuditAppendInput } from "../audit/chain.js";
import type { TrustLevel } from "../protocol/enums.js";
import { trustAtLeast } from "../protocol/enums.js";
import { canonicalJson } from "../protocol/canonical.js";
import { MeshError } from "../protocol/errors.js";
import { newDecisionId, nowIso } from "../protocol/ids.js";
import type {
  AppendEventInput,
  CouncilThreshold,
  DecisionAlternative,
  DecisionAuthority,
  DecisionObjection,
  DecisionVersionRecord,
  MeshEvent,
  MeshState,
} from "../store/types.js";
import { COUNCIL_THRESHOLDS } from "./council.js";

const MAX_TITLE_CHARS = 200;
const MAX_STATEMENT_CHARS = 2000;
const MAX_ALTERNATIVES = 8;

/** A structural authority request is refused before it is stored. */
export const FORBIDDEN_AUTHORITY_KEYS: readonly string[] = [
  "trust_level",
  "trust_levels",
  "set_trust",
  "grant_resources",
  "grant_resource",
  "granted_resources",
  "resources_granted",
  "grant_permissions",
  "permissions",
  "permission_override",
  "override_operator",
  "override_operator_denial",
  "override_approval",
  "override_trust",
  "approval_override",
  "approvals",
  "execute",
  "execute_action",
  "execution",
  "run_action",
  "add_member",
  "add_members",
  "remove_member",
  "members",
  "threshold",
  "quorum",
];

const DECISION_AUTHORITY: DecisionAuthority = {
  record_only: true,
  grants_trust: false,
  grants_resources: false,
  overrides_operator: false,
  executes_action: false,
};

export interface DecisionRegistryOptions {
  state: () => MeshState;
  append: (input: AppendEventInput) => MeshEvent;
  audit: (input: AuditAppendInput) => void;
  now?: () => number;
}

export interface ProposeDecisionInput {
  actor: string;
  trustLevel: TrustLevel;
  title: unknown;
  statement?: unknown;
  proposal?: unknown;
  alternatives: unknown;
  councilId?: unknown;
  owner?: unknown;
  taskId?: unknown;
  projectId?: unknown;
  /** The raw request body, scanned for structural authority requests. */
  raw?: unknown;
}

export interface VoteDecisionInput {
  actor: string;
  decisionId: string;
  vote: unknown;
  statement?: unknown;
  version?: unknown;
}

export interface SupersedeDecisionInput {
  actor: string;
  role: "AGENT" | "OPERATOR";
  decisionId: string;
  statement?: unknown;
  proposal?: unknown;
  title?: unknown;
  alternatives?: unknown;
  note?: unknown;
  raw?: unknown;
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function assertNoAuthorityBypass(input: unknown): void {
  const record = asRecord(input);
  for (const key of Object.keys(record)) {
    if (FORBIDDEN_AUTHORITY_KEYS.includes(key)) {
      throw new MeshError("invalid_envelope", "council_authority_denied");
    }
  }
  const alternatives = record.alternatives;
  if (Array.isArray(alternatives)) {
    for (const alternative of alternatives) {
      for (const key of Object.keys(asRecord(alternative))) {
        if (FORBIDDEN_AUTHORITY_KEYS.includes(key)) {
          throw new MeshError("invalid_envelope", "council_authority_denied");
        }
      }
    }
  }
}

function normalizeText(value: unknown, field: string, max: number, required: boolean): string | null {
  if (value === undefined || value === null) {
    if (required) throw new MeshError("invalid_envelope", `${field}_required`);
    return null;
  }
  if (typeof value !== "string") throw new MeshError("invalid_envelope", `${field}_invalid`);
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    if (required) throw new MeshError("invalid_envelope", `${field}_required`);
    return null;
  }
  if (trimmed.length > max) throw new MeshError("invalid_envelope", `${field}_too_long`);
  return trimmed;
}

function normalizeAlternatives(value: unknown): DecisionAlternative[] {
  if (!Array.isArray(value)) throw new MeshError("invalid_envelope", "alternatives_required");
  if (value.length === 0) throw new MeshError("invalid_envelope", "alternatives_required");
  if (value.length > MAX_ALTERNATIVES) throw new MeshError("invalid_envelope", "alternatives_too_many");
  const out: DecisionAlternative[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    const record = asRecord(item);
    const description = normalizeText(record.description, "alternative_description", 1000, true);
    const optionId = typeof record.option_id === "string" && record.option_id.trim().length > 0
      ? record.option_id.trim()
      : `option_${out.length + 1}`;
    if (seen.has(optionId)) throw new MeshError("invalid_envelope", "alternative_option_id_duplicate");
    seen.add(optionId);
    out.push({
      option_id: optionId,
      description: description as string,
      tradeoffs: typeof record.tradeoffs === "string" ? record.tradeoffs.slice(0, 1000) : null,
    });
  }
  return out;
}

function contentHash(parts: Record<string, unknown>): string {
  return `sha256:${crypto.createHash("sha256").update(canonicalJson(parts)).digest("hex")}`;
}

export class DecisionRegistry {
  private readonly options: DecisionRegistryOptions;

  constructor(options: DecisionRegistryOptions) {
    this.options = options;
  }

  private now(): number {
    return this.options.now ? this.options.now() : Date.now();
  }

  private state(): MeshState {
    return this.options.state();
  }

  private audit(input: AuditAppendInput): void {
    this.options.audit(input);
  }

  private versions(decisionId: string): DecisionVersionRecord[] {
    const versions = this.state().decisions[decisionId];
    if (!versions || versions.length === 0) throw new MeshError("not_member", "unknown_decision");
    return versions;
  }

  latest(decisionId: string): DecisionVersionRecord {
    const versions = this.versions(decisionId);
    return versions[versions.length - 1];
  }

  history(decisionId: string): DecisionVersionRecord[] {
    return [...this.versions(decisionId)];
  }

  list(): DecisionVersionRecord[] {
    const latest: DecisionVersionRecord[] = [];
    for (const versions of Object.values(this.state().decisions)) {
      if (versions.length === 0) continue;
      latest.push(versions[versions.length - 1]);
    }
    return latest.sort((left, right) => (left.created_at < right.created_at ? -1 : 1));
  }

  propose(input: ProposeDecisionInput): DecisionVersionRecord {
    assertNoAuthorityBypass(input.raw ?? input);
    const state = this.state();
    const title = normalizeText(input.title, "decision_title", MAX_TITLE_CHARS, true) as string;
    const statement = normalizeText(
      input.statement ?? input.proposal,
      "decision_statement",
      MAX_STATEMENT_CHARS,
      true,
    ) as string;
    const proposal = normalizeText(input.proposal ?? input.statement, "decision_proposal", MAX_STATEMENT_CHARS, true) as string;
    const alternatives = normalizeAlternatives(input.alternatives);

    const councilId = typeof input.councilId === "string" && input.councilId.length > 0
      ? input.councilId
      : null;
    if (input.councilId !== undefined && input.councilId !== null && councilId === null) {
      throw new MeshError("invalid_envelope", "council_id_invalid");
    }

    let memberCount = 1;
    let quorum = 1;
    let threshold: CouncilThreshold = "MAJORITY";
    if (councilId !== null) {
      const council = state.councils[councilId];
      if (!council) throw new MeshError("not_member", "unknown_council");
      if (!council.members.includes(input.actor)) {
        throw new MeshError("not_member", "not_council_member");
      }
      if (council.threshold !== "MAJORITY" && council.threshold !== "UNANIMOUS") {
        throw new MeshError("invalid_envelope", "council_threshold_invalid");
      }
      if (!COUNCIL_THRESHOLDS.includes(council.threshold)) {
        throw new MeshError("invalid_envelope", "council_threshold_invalid");
      }
      threshold = council.threshold;
      memberCount = council.members.length;
      quorum = council.quorum;
    } else if (!trustAtLeast(input.trustLevel, "VERIFIED")) {
      // protocol.md §5: a DECISION proposal is a VERIFIED+ action. Council
      // proposals are gated by membership instead and are documented as such.
      throw new MeshError("unauthorized", "trust_level_insufficient");
    }

    const owner = typeof input.owner === "string" && input.owner.length > 0 ? input.owner : input.actor;
    if (!state.agents[owner]) throw new MeshError("not_member", "unknown_decision_owner");
    const taskId = typeof input.taskId === "string" ? input.taskId : null;
    if (taskId !== null && !state.tasks[taskId]) throw new MeshError("not_member", "unknown_task");
    const projectId = typeof input.projectId === "string" ? input.projectId : null;

    const decisionId = newDecisionId();
    const at = nowIso(this.now());
    const hash = contentHash({ decision_id: decisionId, version: 1, title, statement, alternatives });
    const record: DecisionVersionRecord = {
      decision_id: decisionId,
      version: 1,
      council_id: councilId,
      title,
      proposal,
      statement,
      alternatives,
      owner,
      status: "PROPOSED",
      votes: [],
      acks: [],
      objections: [],
      minority_opinions: [],
      supersedes: null,
      superseded_by: null,
      passed: false,
      quorum,
      threshold,
      member_count: memberCount,
      authority: { ...DECISION_AUTHORITY },
      content_hash: hash,
      created_by: input.actor,
      created_at: at,
      updated_at: at,
      task_id: taskId,
      project_id: projectId,
    };
    this.options.append({
      type: "decision.proposed",
      actor: input.actor,
      entity_id: decisionId,
      scope: { task_id: taskId },
      payload: decisionPayload(record),
    });
    this.audit({
      actor: input.actor,
      action: "decision.proposed",
      entity_type: "decision",
      entity_id: decisionId,
      detail: {
        version: 1,
        council_id: councilId,
        threshold,
        quorum,
        authority: "record_only",
      },
    });
    return this.latest(decisionId);
  }

  /**
   * One vote per member per version. Non-members are refused, a replay of the
   * same member's vote is refused, and the identity always comes from the
   * authenticated session — the body's agent field is never read.
   */
  vote(input: VoteDecisionInput): DecisionVersionRecord {
    const latest = this.latest(input.decisionId);
    if (latest.status === "SUPERSEDED") throw new MeshError("conflict", "decision_superseded");
    if (input.version !== undefined) {
      const version = typeof input.version === "number" ? input.version : Number(input.version);
      if (!Number.isInteger(version) || version !== latest.version) {
        throw new MeshError("conflict", "decision_version_stale");
      }
    }
    const state = this.state();
    if (latest.council_id !== null) {
      const council = state.councils[latest.council_id];
      if (!council) throw new MeshError("conflict", "council_missing");
      if (!council.members.includes(input.actor)) {
        throw new MeshError("not_member", "not_council_member");
      }
    }
    const vote = input.vote === "OBJECT" ? "OBJECT" : input.vote === "ACKNOWLEDGE" ? "ACKNOWLEDGE" : null;
    if (vote === null) throw new MeshError("invalid_envelope", "decision_vote_invalid");
    const statement = normalizeText(input.statement, "decision_statement", MAX_STATEMENT_CHARS, false);
    if (vote === "OBJECT" && statement === null) {
      throw new MeshError("invalid_envelope", "objection_statement_required");
    }
    if (latest.votes.some((existing) => existing.agent_id === input.actor)) {
      throw new MeshError("conflict", "duplicate_vote");
    }
    const votedAt = nowIso(this.now());
    this.options.append({
      type: "decision.voted",
      actor: input.actor,
      entity_id: latest.decision_id,
      payload: {
        decision_id: latest.decision_id,
        version: latest.version,
        agent_id: input.actor,
        vote,
        statement,
        voted_at: votedAt,
      },
    });
    this.audit({
      actor: input.actor,
      action: vote === "OBJECT" ? "decision.objected" : "decision.acknowledged",
      entity_type: "decision",
      entity_id: latest.decision_id,
      detail: {
        version: latest.version,
        council_id: latest.council_id,
        minority_retained: vote === "OBJECT",
      },
    });
    return this.latest(latest.decision_id);
  }

  /**
   * A supersede writes version N+1. Objections and minority opinions from the
   * previous version are carried into the new record marked `inherited`, so a
   * reader of the latest version cannot miss the dissent that produced it.
   */
  supersede(input: SupersedeDecisionInput): DecisionVersionRecord {
    assertNoAuthorityBypass(input.raw ?? input);
    const previous = this.latest(input.decisionId);
    if (previous.status === "SUPERSEDED") throw new MeshError("conflict", "decision_superseded");
    if (input.role === "AGENT") {
      if (previous.council_id !== null) {
        const council = this.state().councils[previous.council_id];
        if (!council) throw new MeshError("conflict", "council_missing");
        if (!council.members.includes(input.actor)) {
          throw new MeshError("not_member", "not_council_member");
        }
      } else if (previous.owner !== input.actor) {
        throw new MeshError("not_member", "not_decision_owner");
      }
    }
    const title = normalizeText(input.title, "decision_title", MAX_TITLE_CHARS, false) ?? previous.title;
    const statement = normalizeText(
      input.statement ?? input.proposal,
      "decision_statement",
      MAX_STATEMENT_CHARS,
      true,
    ) as string;
    const proposal = normalizeText(
      input.proposal ?? input.statement,
      "decision_proposal",
      MAX_STATEMENT_CHARS,
      true,
    ) as string;
    const alternatives = input.alternatives === undefined
      ? previous.alternatives
      : normalizeAlternatives(input.alternatives);
    const note = normalizeText(input.note, "decision_note", 500, false);
    const version = previous.version + 1;
    const at = nowIso(this.now());
    const inherited: DecisionObjection[] = previous.minority_opinions.map((opinion) => ({
      ...opinion,
      inherited: true,
    }));
    const hash = contentHash({
      decision_id: previous.decision_id,
      version,
      title,
      statement,
      alternatives,
      supersedes: `${previous.decision_id}@v${previous.version}`,
    });
    const record: DecisionVersionRecord = {
      ...previous,
      version,
      title,
      proposal,
      statement,
      alternatives,
      status: "PROPOSED",
      votes: [],
      acks: [],
      objections: inherited,
      minority_opinions: inherited,
      supersedes: `${previous.decision_id}@v${previous.version}`,
      superseded_by: null,
      passed: false,
      content_hash: hash,
      created_by: input.actor,
      created_at: at,
      updated_at: at,
    };
    this.options.append({
      type: "decision.superseded",
      actor: input.actor,
      entity_id: previous.decision_id,
      scope: { task_id: previous.task_id },
      payload: {
        ...decisionPayload(record),
        note,
        previous_version: previous.version,
      },
    });
    this.audit({
      actor: input.actor,
      action: "decision.superseded",
      entity_type: "decision",
      entity_id: previous.decision_id,
      detail: {
        previous_version: previous.version,
        version,
        minority_retained: inherited.length,
        note,
      },
    });
    return this.latest(previous.decision_id);
  }
}

function decisionPayload(record: DecisionVersionRecord): Record<string, unknown> {
  return {
    decision_id: record.decision_id,
    version: record.version,
    council_id: record.council_id,
    title: record.title,
    proposal: record.proposal,
    statement: record.statement,
    alternatives: record.alternatives,
    owner: record.owner,
    status: record.status,
    objections: record.objections,
    minority_opinions: record.minority_opinions,
    supersedes: record.supersedes,
    quorum: record.quorum,
    threshold: record.threshold,
    member_count: record.member_count,
    content_hash: record.content_hash,
    created_by: record.created_by,
    created_at: record.created_at,
    updated_at: record.updated_at,
    task_id: record.task_id,
    project_id: record.project_id,
    authority: record.authority,
  };
}

export { DECISION_AUTHORITY };
