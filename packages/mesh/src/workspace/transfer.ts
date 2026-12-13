/**
 * Managed file transfers between agent workspaces (phase 3; the idea is adopted
 * from OpenBot's transfer manifests, no code or licence is copied).
 *
 * A transfer is one manifest of schema `usb-mesh-transfer/v1` plus one atomic
 * copy into the recipient's `incoming/<message_id>/` directory. The manifest is
 * written next to the copy inside the recipient workspace, so the recipient can
 * verify what arrived without trusting the sender's process.
 *
 * Refusals are deliberate:
 *   - a source outside the sender's workspace is refused by confinement,
 *   - a file larger than 25 MB is refused (never truncated),
 *   - the recipient must be a registered agent of this same mesh workspace; the
 *     daemon performs that check before calling this module, and the module
 *     still refuses to copy into anything but a recipient agent workspace,
 *   - the copy is temp-file + fsync + rename, so a crash never leaves a
 *     half-written file at the final path.
 */
import path from "node:path";
import { sha256Hex } from "../store/fsutil.js";
import type { WorkspaceManager } from "./manager.js";
import { WorkspaceConfinementError } from "./confinement.js";

export const TRANSFER_SCHEMA = "usb-mesh-transfer/v1";
export const TRANSFER_MANIFEST_FILE = "usb-mesh-transfer.json";
export const TRANSFER_MAX_BYTES = 25 * 1024 * 1024;
export const TRANSFER_MAX_RECIPIENTS = 8;

export interface TransferManifest {
  schema: typeof TRANSFER_SCHEMA;
  manifest_id: string;
  message_id: string;
  workspace_id: string;
  sender_agent_id: string;
  recipient_agent_ids: string[];
  recipient_agent_id: string;
  original_name: string;
  size: number;
  sha256: string;
  created_at: string;
  status: "CREATED" | "ACCEPTED";
}

export interface TransferCopy {
  manifest: TransferManifest;
  relative_path: string;
  absolute_path: string;
  manifest_relative_path: string;
  manifest_absolute_path: string;
}

const UNSAFE_NAME_RE = /[\\/:*?"<>|\0]/;

/** A display name only: it may not carry a path, a traversal or a control char. */
export function safeOriginalName(input: unknown, fallback: string): string {
  const candidate = typeof input === "string" && input.trim().length > 0 ? input.trim() : fallback;
  const base = path.basename(candidate.replace(/\\/g, "/"));
  if (base.length === 0 || base === "." || base === ".." || UNSAFE_NAME_RE.test(base)) {
    throw new WorkspaceConfinementError("traversal_refused", `unsafe transfer name ${candidate}`);
  }
  if (base.length > 200) throw new WorkspaceConfinementError("path_too_long", "transfer name too long");
  return base;
}

export interface TransferRequest {
  workspaceId: string;
  senderAgentId: string;
  recipientAgentIds: string[];
  /** Relative path inside the sender's own workspace. */
  sourcePath: string;
  originalName?: string;
  messageId: string;
  createdAt: string;
}

/**
 * Copy the same source file into every recipient's `incoming/<message_id>/`
 * directory and return one manifest per recipient. The sender's source is read
 * exactly once; each copy is hashed independently and the hashes must agree.
 */
export function createTransferCopies(manager: WorkspaceManager, request: TransferRequest): TransferCopy[] {
  if (request.recipientAgentIds.length === 0) {
    throw new WorkspaceConfinementError("path_required", "a transfer needs at least one recipient");
  }
  if (request.recipientAgentIds.length > TRANSFER_MAX_RECIPIENTS) {
    throw new WorkspaceConfinementError("path_too_long", `at most ${TRANSFER_MAX_RECIPIENTS} recipients`);
  }
  if (new Set(request.recipientAgentIds).size !== request.recipientAgentIds.length) {
    throw new WorkspaceConfinementError("traversal_refused", "duplicate transfer recipient");
  }
  const source = manager.readAgentFile(request.senderAgentId, request.sourcePath, {
    maxBytes: TRANSFER_MAX_BYTES,
  });
  const originalName = safeOriginalName(
    request.originalName,
    path.basename(source.relative_path.split("/").join(path.sep)),
  );
  const base = `incoming/${request.messageId}`;
  const copies: TransferCopy[] = [];
  for (const recipientAgentId of request.recipientAgentIds) {
    manager.ensureAgentWorkspace(recipientAgentId);
    const write = manager.writeAgentFile(recipientAgentId, `${base}/${originalName}`, source.buffer, {
      maxBytes: TRANSFER_MAX_BYTES,
    });
    if (write.sha256 !== source.sha256) {
      throw new Error("transfer hash mismatch between source and copy");
    }
    const manifest: TransferManifest = {
      schema: TRANSFER_SCHEMA,
      manifest_id: request.messageId,
      message_id: request.messageId,
      workspace_id: request.workspaceId,
      sender_agent_id: request.senderAgentId,
      recipient_agent_ids: [...request.recipientAgentIds],
      recipient_agent_id: recipientAgentId,
      original_name: originalName,
      size: source.buffer.length,
      sha256: sha256Hex(source.buffer),
      created_at: request.createdAt,
      status: "CREATED",
    };
    const manifestWrite = manager.writeAgentFile(
      recipientAgentId,
      `${base}/${TRANSFER_MANIFEST_FILE}`,
      `${JSON.stringify(manifest, null, 2)}\n`,
    );
    copies.push({
      manifest,
      relative_path: write.relative_path,
      absolute_path: write.absolute_path,
      manifest_relative_path: manifestWrite.relative_path,
      manifest_absolute_path: manifestWrite.absolute_path,
    });
  }
  return copies;
}

/** Read the manifest stored next to a received copy. */
export function readTransferManifest(manager: WorkspaceManager, agentId: string, relative: string): TransferManifest {
  const result = manager.readAgentFile(agentId, relative, { maxBytes: 64 * 1024 });
  const parsed = JSON.parse(result.buffer.toString("utf8")) as TransferManifest;
  if (parsed.schema !== TRANSFER_SCHEMA) {
    throw new Error(`unexpected transfer manifest schema ${String(parsed.schema)}`);
  }
  return parsed;
}
