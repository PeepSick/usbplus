/**
 * The 21 frozen message types (protocol.md §4). The list, order and spelling are
 * wire values; unknown types are refused with `unknown_type`, never ignored.
 */
export const MESSAGE_TYPES = [
  // 4.1 Presence (1)
  "PRESENCE",
  // 4.2 Messaging (6)
  "MESSAGE",
  "REQUEST",
  "QUESTION",
  "RESPONSE",
  "ACKNOWLEDGEMENT",
  "REPORT",
  // 4.3 Resources and locks (6)
  "RESOURCE_REQUEST",
  "RESOURCE_GRANTED",
  "RESOURCE_RELEASED",
  "LOCK",
  "UNLOCK",
  "CONFLICT",
  // 4.4 Tasks and handoff (5)
  "TASK_ASSIGNED",
  "TASK_STARTED",
  "TASK_COMPLETED",
  "TASK_FAILED",
  "HANDOFF",
  // 4.5 Decisions (1)
  "DECISION",
  // 4.6 Alerts and control (2)
  "ALERT",
  "CANCEL",
] as const;

export type MessageType = (typeof MESSAGE_TYPES)[number];

const messageTypeSet: ReadonlySet<string> = new Set(MESSAGE_TYPES);

export function isMessageType(value: string): value is MessageType {
  return messageTypeSet.has(value);
}

/** PRD groups, kept next to the list so a count drift is visible in review. */
export const MESSAGE_TYPE_GROUPS = {
  presence: ["PRESENCE"],
  messaging: ["MESSAGE", "REQUEST", "QUESTION", "RESPONSE", "ACKNOWLEDGEMENT", "REPORT"],
  resources: [
    "RESOURCE_REQUEST",
    "RESOURCE_GRANTED",
    "RESOURCE_RELEASED",
    "LOCK",
    "UNLOCK",
    "CONFLICT",
  ],
  tasks: ["TASK_ASSIGNED", "TASK_STARTED", "TASK_COMPLETED", "TASK_FAILED", "HANDOFF"],
  decisions: ["DECISION"],
  alerts: ["ALERT", "CANCEL"],
} as const satisfies Record<string, readonly MessageType[]>;

if (MESSAGE_TYPES.length !== 21) {
  // Runtime guard: a frozen list that changed length is a protocol break.
  throw new Error(`frozen message type list must contain 21 entries, found ${MESSAGE_TYPES.length}`);
}
