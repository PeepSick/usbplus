/**
 * Operator-managed Councils (phase 4, PR E).
 *
 * The Council exists to deliberate, not to execute. Membership and threshold are
 * fixed by the operator at creation; there is deliberately **no agent-facing
 * route** that adds a member, removes a member or changes a threshold, and no
 * decision payload can carry such a mutation (the decision registry refuses the
 * authority keys outright). A Council that could grow itself or lower its own
 * bar would be a privilege-escalation surface, so the capability is absent
 * rather than merely discouraged.
 */
import type { AuditAppendInput } from "../audit/chain.js";
import { MeshError } from "../protocol/errors.js";
import { newCouncilId, nowIso } from "../protocol/ids.js";
import type {
  AppendEventInput,
  CouncilRecord,
  CouncilThreshold,
  MeshEvent,
  MeshState,
} from "../store/types.js";

export const COUNCIL_THRESHOLDS: readonly CouncilThreshold[] = ["MAJORITY", "UNANIMOUS"];
const MAX_MEMBERS = 20;

export interface CouncilRegistryOptions {
  state: () => MeshState;
  append: (input: AppendEventInput) => MeshEvent;
  audit: (input: AuditAppendInput) => void;
  now?: () => number;
}

export interface CreateCouncilInput {
  actor: string;
  name: string;
  members: unknown;
  threshold?: unknown;
  quorum?: unknown;
  councilId?: string;
}

export interface MembershipChangeInput {
  councilId: string;
  agentId: string;
  actor: string;
}

export class CouncilRegistry {
  private readonly options: CouncilRegistryOptions;

  constructor(options: CouncilRegistryOptions) {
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

  private validateMembers(raw: unknown): string[] {
    if (!Array.isArray(raw)) throw new MeshError("invalid_envelope", "council_members_invalid");
    if (raw.length === 0) throw new MeshError("invalid_envelope", "council_members_required");
    if (raw.length > MAX_MEMBERS) throw new MeshError("invalid_envelope", "council_members_too_many");
    const state = this.state();
    const members: string[] = [];
    for (const value of raw) {
      if (typeof value !== "string" || value.trim().length === 0) {
        throw new MeshError("invalid_envelope", "council_members_invalid");
      }
      const agentId = value.trim();
      if (!state.agents[agentId]) throw new MeshError("not_member", "council_member_unknown");
      if (!members.includes(agentId)) members.push(agentId);
    }
    return members.sort();
  }

  create(input: CreateCouncilInput): CouncilRecord {
    const state = this.state();
    const name = typeof input.name === "string" ? input.name.trim() : "";
    if (name.length === 0) throw new MeshError("invalid_envelope", "council_name_required");
    if (name.length > 120) throw new MeshError("invalid_envelope", "council_name_too_long");
    const members = this.validateMembers(input.members);
    const threshold = (input.threshold ?? "MAJORITY") as CouncilThreshold;
    if (!COUNCIL_THRESHOLDS.includes(threshold)) {
      throw new MeshError("invalid_envelope", "council_threshold_invalid");
    }
    const quorumRaw = input.quorum ?? members.length;
    const quorum = typeof quorumRaw === "number" && Number.isInteger(quorumRaw)
      ? quorumRaw
      : Number.NaN;
    if (!Number.isInteger(quorum) || quorum < 1 || quorum > members.length) {
      throw new MeshError("invalid_envelope", "council_quorum_invalid");
    }
    const councilId = input.councilId ?? newCouncilId();
    if (!/^council_[0-9A-HJKMNP-TV-Z]{26}$/.test(councilId)) {
      throw new MeshError("invalid_envelope", "council_id_invalid");
    }
    if (state.councils[councilId]) throw new MeshError("conflict", "council_exists");
    const at = nowIso(this.now());
    const record: CouncilRecord = {
      council_id: councilId,
      name,
      members,
      threshold,
      quorum,
      created_by: input.actor,
      created_at: at,
      updated_at: at,
    };
    this.options.append({
      type: "council.created",
      actor: input.actor,
      entity_id: councilId,
      payload: { ...record },
    });
    this.audit({
      actor: input.actor,
      action: "council.created",
      entity_type: "council",
      entity_id: councilId,
      detail: { name, members, threshold, quorum },
    });
    return record;
  }

  get(councilId: string): CouncilRecord {
    const council = this.state().councils[councilId];
    if (!council) throw new MeshError("not_member", "unknown_council");
    return council;
  }

  list(): CouncilRecord[] {
    return Object.values(this.state().councils)
      .sort((left, right) => (left.created_at < right.created_at ? -1 : 1));
  }

  isMember(councilId: string, agentId: string): boolean {
    const council = this.state().councils[councilId];
    return council !== undefined && council.members.includes(agentId);
  }

  /** Membership changes are operator-only at the route layer; the registry only records them. */
  addMember(input: MembershipChangeInput): CouncilRecord {
    const council = this.get(input.councilId);
    if (!this.state().agents[input.agentId]) throw new MeshError("not_member", "council_member_unknown");
    if (council.members.includes(input.agentId)) {
      throw new MeshError("conflict", "council_member_exists");
    }
    if (council.members.length >= MAX_MEMBERS) {
      throw new MeshError("invalid_envelope", "council_members_too_many");
    }
    const members = [...council.members, input.agentId].sort();
    return this.writeMembers(council, members, input.actor, "council.member_added", input.agentId);
  }

  removeMember(input: MembershipChangeInput): CouncilRecord {
    const council = this.get(input.councilId);
    if (!council.members.includes(input.agentId)) {
      throw new MeshError("not_member", "council_member_unknown");
    }
    if (council.members.length <= 1) {
      throw new MeshError("conflict", "council_last_member");
    }
    const members = council.members.filter((member) => member !== input.agentId);
    return this.writeMembers(council, members, input.actor, "council.member_removed", input.agentId);
  }

  private writeMembers(
    council: CouncilRecord,
    members: string[],
    actor: string,
    action: string,
    agentId: string,
  ): CouncilRecord {
    const updatedAt = nowIso(this.now());
    this.options.append({
      type: "council.membership_changed",
      actor,
      entity_id: council.council_id,
      payload: {
        council_id: council.council_id,
        members,
        previous_members: council.members,
        updated_at: updatedAt,
      },
    });
    this.audit({
      actor,
      action,
      entity_type: "council",
      entity_id: council.council_id,
      detail: { agent_id: agentId, members },
    });
    return this.get(council.council_id);
  }
}

/** `council_` + ULID is additive to `schema.md` §2 (phase 4). */
export function isCouncilId(value: string): boolean {
  return /^council_[0-9A-HJKMNP-TV-Z]{26}$/.test(value);
}
