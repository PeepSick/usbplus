/**
 * Adversarial suite (phase 7.2): E2E DIRECT/TEAM/BROADCAST content.
 *
 * Attacks relay capture/plaintext leakage, wrong recipient/key, ciphertext
 * tamper, nonce reuse/replay, sender-key substitution, key-record forgery,
 * key rollback and retention expiry, and encrypted batch refusal on decrypt
 * failure. Real X25519/HKDF/AES-256-GCM and real keystore files; no relay or
 * vendor/model calls. No skips.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  E2eKeyStore,
  E2eNonceRegistry,
  E2eTrustStore,
  FEDERATION_BATCH_GENESIS_HASH,
  FederationReplicationEngine,
  createE2eKeyRecord,
  createFederationBatch,
  decryptE2eMessage,
  encryptE2eMessage,
  generateIdentity,
  generateNodeIdentity,
  verifyE2eKeyRecord,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000A";
const SECRET = "E2E-SECRET-PLAINTEXT-7.2";

function root(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-fed-e2e-"));
}

function setup() {
  const base = root();
  const sender = generateIdentity();
  const recipient = generateIdentity();
  const other = generateIdentity();
  const senderKeys = new E2eKeyStore(path.join(base, "sender"));
  const recipientKeys = new E2eKeyStore(path.join(base, "recipient"));
  const senderStore = senderKeys.loadOrCreate(sender.agent_id);
  const recipientStore = recipientKeys.loadOrCreate(recipient.agent_id);
  const otherStore = recipientKeys.loadOrCreate(other.agent_id);
  const senderKey = senderStore.keys[0];
  const recipientKey = recipientStore.keys[0];
  const otherKey = otherStore.keys[0];
  const trust = new E2eTrustStore(path.join(base, "trust"));
  const record = createE2eKeyRecord({ identity: sender, entry: senderKey, generation: 1 });
  const pinned = trust.pin(record);
  return { base, sender, recipient, other, senderKeys, recipientKeys, senderKey, recipientKey, otherKey, trust, record, pinned };
}

describe("federation E2E content", () => {
  it("keeps plaintext out of the relay envelope and decrypts only for the intended recipient/key", () => {
    const ctx = setup();
    expect(ctx.pinned.pinned).toBe(true);
    expect(verifyE2eKeyRecord(ctx.record).ok).toBe(true);
    const envelope = encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: WORKSPACE,
      message_id: "msg_direct_1",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey }],
      plaintext: SECRET,
    });
    expect(JSON.stringify(envelope)).not.toContain(SECRET);
    expect(JSON.stringify(envelope)).not.toContain("content_key");
    const decrypted = decryptE2eMessage({
      envelope,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    });
    expect(decrypted.plaintext.toString("utf8")).toBe(SECRET);

    expect(() => decryptE2eMessage({
      envelope,
      recipient: { agent_id: ctx.other.agent_id, entry: ctx.otherKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    })).toThrowError(/federation_decrypt_failed/);

    expect(() => decryptE2eMessage({
      envelope,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.otherKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    })).toThrowError(/federation_decrypt_failed/);

    const tampered = JSON.parse(JSON.stringify(envelope));
    tampered.ciphertext = Buffer.concat([
      Buffer.from(tampered.ciphertext, "base64url"),
      Buffer.from([0]),
    ]).toString("base64url");
    expect(() => decryptE2eMessage({
      envelope: tampered,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    })).toThrowError(/federation_decrypt_failed/);

    expect(() => decryptE2eMessage({
      envelope,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
      trust: ctx.trust,
      workspace_id: "ws_01J0000000000000000000000B",
    })).toThrowError(/federation_workspace_mismatch/);
  });

  it("rejects nonce reuse at encryption and replay/decryption", () => {
    const ctx = setup();
    const sendNonces = new E2eNonceRegistry(path.join(ctx.base, "send-nonces"));
    const fixed = Buffer.alloc(12, 9);
    const first = encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: WORKSPACE,
      message_id: "msg_n1",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey }],
      plaintext: "one",
      nonceRegistry: sendNonces,
      payloadNonce: fixed,
    });
    expect(() => encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: WORKSPACE,
      message_id: "msg_n2",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey }],
      plaintext: "two",
      nonceRegistry: sendNonces,
      payloadNonce: fixed,
    })).toThrowError(/federation_nonce_reused/);

    const recvNonces = new E2eNonceRegistry(path.join(ctx.base, "recv-nonces"));
    decryptE2eMessage({
      envelope: first,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
      nonceRegistry: recvNonces,
    });
    expect(() => decryptE2eMessage({
      envelope: first,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
      nonceRegistry: recvNonces,
    })).toThrowError(/federation_nonce_reused/);
  });

  it("refuses sender-key substitution, forged key records and key rollback", () => {
    const ctx = setup();
    const envelope = encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: WORKSPACE,
      message_id: "msg_sub_1",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey }],
      plaintext: SECRET,
    });
    const attacker = generateIdentity();
    const attackerKey = new E2eKeyStore(path.join(ctx.base, "attacker")).loadOrCreate(attacker.agent_id).keys[0];
    const substituted = JSON.parse(JSON.stringify(envelope));
    substituted.sender_public_key = attackerKey.public_key;
    expect(() => decryptE2eMessage({
      envelope: substituted,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    })).toThrowError(/federation_e2e_key_untrusted/);

    const forgedRecord = { ...ctx.record, public_key: attackerKey.public_key, key_id: attackerKey.key_id };
    expect(verifyE2eKeyRecord(forgedRecord).ok).toBe(false);
    expect(ctx.trust.resolve(ctx.sender.agent_id, ctx.record.key_id)?.public_key).toBe(ctx.senderKey.public_key);

    // Rotation gen 2 pins; a different new key submitted with generation 1 is a rollback.
    ctx.senderKeys.rotate(ctx.sender.agent_id);
    const rotated = ctx.senderKeys.active(ctx.sender.agent_id);
    expect(ctx.trust.pin(createE2eKeyRecord({ identity: ctx.sender, entry: rotated, generation: 2 })).pinned).toBe(true);
    ctx.senderKeys.rotate(ctx.sender.agent_id);
    const newer = ctx.senderKeys.active(ctx.sender.agent_id);
    const rollback = ctx.trust.pin(createE2eKeyRecord({ identity: ctx.sender, entry: newer, generation: 1 }));
    expect(rollback.pinned).toBe(false);
    expect(rollback.code).toBe("federation_e2e_key_untrusted");

    // Same key id with another public key is substitution.
    const conflict = ctx.trust.pin({ ...createE2eKeyRecord({ identity: ctx.sender, entry: rotated, generation: 3 }), public_key: attackerKey.public_key });
    expect(conflict.code).toBe("federation_e2e_key_untrusted");
  });

  it("wraps one content key per recipient for TEAM/BROADCAST and honors rotation retention", () => {
    const ctx = setup();
    const team = encryptE2eMessage({
      mode: "TEAM",
      workspace_id: WORKSPACE,
      message_id: "msg_team_1",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [
        { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
        { agent_id: ctx.other.agent_id, entry: ctx.otherKey },
      ],
      plaintext: SECRET,
    });
    expect(team.recipients).toHaveLength(2);
    expect(JSON.stringify(team)).not.toContain(SECRET);
    const toRecipient = decryptE2eMessage({
      envelope: team,
      recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    });
    const toOther = decryptE2eMessage({
      envelope: team,
      recipient: { agent_id: ctx.other.agent_id, entry: ctx.otherKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    });
    expect(toRecipient.plaintext.toString("utf8")).toBe(SECRET);
    expect(toOther.plaintext.toString("utf8")).toBe(SECRET);

    const broadcast = encryptE2eMessage({
      mode: "BROADCAST",
      workspace_id: WORKSPACE,
      message_id: "msg_bc_1",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey }],
      plaintext: "broadcast",
    });
    expect(broadcast.mode).toBe("BROADCAST");

    const direct = encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: WORKSPACE,
      message_id: "msg_rot_old",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey }],
      plaintext: "retention",
    });
    const oldKey = ctx.recipientKey;
    ctx.recipientKeys.rotate(ctx.recipient.agent_id, { now: Date.now(), retentionMs: 60_000 });
    const newKey = ctx.recipientKeys.active(ctx.recipient.agent_id);
    const newEnvelope = encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: WORKSPACE,
      message_id: "msg_rot_new",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: newKey }],
      plaintext: "rotated",
    });
    expect(decryptE2eMessage({
      envelope: newEnvelope,
      recipient: { agent_id: ctx.recipient.agent_id, entry: newKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    }).plaintext.toString("utf8")).toBe("rotated");
    expect(decryptE2eMessage({
      envelope: direct,
      recipient: { agent_id: ctx.recipient.agent_id, entry: oldKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
    }).plaintext.toString("utf8")).toBe("retention");
    expect(() => decryptE2eMessage({
      envelope: direct,
      recipient: { agent_id: ctx.recipient.agent_id, entry: oldKey },
      trust: ctx.trust,
      workspace_id: WORKSPACE,
      now: Date.now() + 120_000,
    })).toThrowError(/federation_decrypt_failed/);
  });

  it("refuses a batch carrying E2E content on decrypt failure and applies only after decryption", () => {
    const ctx = setup();
    const envelope = encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: WORKSPACE,
      message_id: "msg_batch_content",
      sender: { agent_id: ctx.sender.agent_id, entry: ctx.senderKey },
      recipients: [{ agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey }],
      plaintext: SECRET,
    });
    const origin = generateNodeIdentity();
    const receiver = generateNodeIdentity();
    const event = {
      v: 1, seq: 1, id: "evt_content_1", ts: new Date().toISOString(), workspace_id: WORKSPACE,
      type: "message.stored", actor: "usb-mesh:test", entity_id: "m1", scope: {}, payload: {}, prev_hash: `sha256:${"0".repeat(64)}`, hash: `sha256:${"1".repeat(64)}`,
    };
    const contentBatch = createFederationBatch({
      identity: origin,
      workspaceId: WORKSPACE,
      originSeq: 1,
      prevBatchHash: FEDERATION_BATCH_GENESIS_HASH,
      recipients: [receiver.node_id],
      events: [{ event_id: event.id, event, content: envelope }],
    });
    const refusedSink: string[] = [];
    const withoutContext = new FederationReplicationEngine({
      stateRoot: root(),
      workspaceId: WORKSPACE,
      identity: receiver,
      sink: (item) => refusedSink.push(item.event_id),
    });
    const refused = withoutContext.receiveBatch(contentBatch, { originPublicKey: origin.public_key });
    expect(refused.code).toBe("federation_decrypt_failed");
    expect(refusedSink).toHaveLength(0);
    expect(withoutContext.cursorOf(origin.node_id).last_seq).toBe(0);

    const applied: Array<{ event_id: string; plaintext: string | null }> = [];
    const withContext = new FederationReplicationEngine({
      stateRoot: root(),
      workspaceId: WORKSPACE,
      identity: receiver,
      sink: (item) => applied.push({ event_id: item.event_id, plaintext: item.plaintext }),
      decryptContent: (content) => decryptE2eMessage({
        envelope: content as never,
        recipient: { agent_id: ctx.recipient.agent_id, entry: ctx.recipientKey },
        trust: ctx.trust,
        workspace_id: WORKSPACE,
      }).plaintext,
    });
    const accepted = withContext.receiveBatch(contentBatch, { originPublicKey: origin.public_key });
    expect(accepted.ok).toBe(true);
    expect(applied).toHaveLength(1);
    expect(applied[0].plaintext).toBe(SECRET);
  });
});
