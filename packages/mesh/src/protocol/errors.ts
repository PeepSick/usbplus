/** Stable protocol error codes (protocol.md §9). */
export type MeshErrorCode =
  | "invalid_envelope"
  | "unknown_type"
  | "unauthorized"
  | "not_member"
  | "conflict"
  | "lease_expired"
  | "replay_detected"
  | "rate_limited"
  | "payload_too_large"
  | "version_unsupported";

export interface MeshErrorDetail {
  code: MeshErrorCode;
  detail?: string;
  retry_after_s?: number;
}

export class MeshError extends Error {
  readonly code: MeshErrorCode;
  readonly detail?: string;
  readonly retryAfterS?: number;
  readonly httpStatus: number;

  constructor(code: MeshErrorCode, detail?: string, httpStatus?: number, retryAfterS?: number) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "MeshError";
    this.code = code;
    this.detail = detail;
    this.httpStatus = httpStatus ?? httpStatusFor(code);
    if (retryAfterS !== undefined) {
      (this as { retryAfterS?: number }).retryAfterS = retryAfterS;
    }
  }

  toJSON(): MeshErrorDetail {
    const out: MeshErrorDetail = { code: this.code };
    if (this.detail !== undefined) out.detail = this.detail;
    if (this.retryAfterS !== undefined) out.retry_after_s = this.retryAfterS;
    return out;
  }
}

export function httpStatusFor(code: MeshErrorCode): number {
  switch (code) {
    case "invalid_envelope":
      return 400;
    case "unknown_type":
      return 422;
    case "unauthorized":
    case "not_member":
      return 403;
    case "conflict":
    case "lease_expired":
    case "replay_detected":
      return 409;
    case "rate_limited":
      return 429;
    case "payload_too_large":
      return 413;
    case "version_unsupported":
      return 426;
    default:
      return 400;
  }
}
