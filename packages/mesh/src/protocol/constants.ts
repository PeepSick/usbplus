/** Protocol, daemon and store version constants. */

export const MESH_PROTOCOL_VERSION = "usb-mesh-protocol/v1";
export const MESH_PROTOCOL_MAJOR = 1;
export const DAEMON_VERSION = "0.4.0";
export const STORE_SCHEMA_VERSION = 1;

/** Wire limits (protocol.md §3, §12). */
export const LIMITS = {
  max_envelope_bytes: 16 * 1024,
  max_field_bytes: 4 * 1024,
  max_payload_bytes: 8 * 1024,
  max_text_chars: 2000,
  heartbeat_interval_s: 15,
  heartbeat_ttl_s: 45,
  session_ttl_s: 15 * 60,
  dedupe_window_s: 86400,
  replay_batch: 500,
  read_default_limit: 50,
  messages_per_second: 20,
  message_burst: 60,
  registration_per_minute: 10,
  broadcast_per_minute: 5,
  auth_failures_per_5min: 10,
  skew_seconds: 120,
  nonce_window_s: 600,
} as const;

/** Operator-facing welcome limits, the negotiation surface (protocol.md §2). */
export const WELCOME_LIMITS = {
  max_envelope_bytes: LIMITS.max_envelope_bytes,
  max_payload_bytes: LIMITS.max_payload_bytes,
  max_text_chars: LIMITS.max_text_chars,
  heartbeat_interval_s: LIMITS.heartbeat_interval_s,
  heartbeat_ttl_s: LIMITS.heartbeat_ttl_s,
  session_ttl_s: LIMITS.session_ttl_s,
  dedupe_window_s: LIMITS.dedupe_window_s,
  replay_batch: LIMITS.replay_batch,
  messages_per_second: LIMITS.messages_per_second,
  message_burst: LIMITS.message_burst,
} as const;

/** Reserved sender ids that carry no agent signature (protocol.md §3). */
export const DAEMON_AGENT_ID = "usb-mesh:daemon";
export const OPERATOR_AGENT_ID = "usb-mesh:operator";

export const STATE_SCHEMA = "usb-mesh-state/v1";
export const STATUS_SCHEMA = "usb-mesh-status/v1";
export const WELCOME_SCHEMA = "usb-mesh-welcome/v1";
export const ERROR_SCHEMA = "usb-mesh-error/v1";
export const MESSAGES_SCHEMA = "usb-mesh-messages/v1";
export const CHANNELS_SCHEMA = "usb-mesh-channels/v1";
export const ACK_SCHEMA = "usb-mesh-ack/v1";
export const RESOURCES_SCHEMA = "usb-mesh-resources/v1";
export const CONFLICTS_SCHEMA = "usb-mesh-conflicts/v1";
export const TRANSFERS_SCHEMA = "usb-mesh-transfers/v1";
export const WORKSPACE_SCHEMA = "usb-mesh-workspace/v1";
export const TASKS_SCHEMA = "usb-mesh-tasks/v1";
export const HANDOFFS_SCHEMA = "usb-mesh-handoffs/v1";
export const DECISIONS_SCHEMA = "usb-mesh-decisions/v1";
export const COUNCILS_SCHEMA = "usb-mesh-councils/v1";
