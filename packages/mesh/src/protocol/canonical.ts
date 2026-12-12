/**
 * Deterministic canonical JSON for signing and hashing.
 *
 * This is the RFC 8785 shape the protocol names: object keys sorted by code unit,
 * no insignificant whitespace, undefined properties omitted, arrays preserved.
 * Numbers are emitted by JSON.stringify (shortest round-trip representation),
 * which is what RFC 8785 requires for the values this protocol carries.
 */
export function canonicalJson(value: unknown): string {
  const normalized = normalize(value);
  const text = JSON.stringify(normalized);
  if (text === undefined) {
    throw new TypeError("canonicalJson received a value that has no JSON representation");
  }
  return text;
}

function normalize(value: unknown): unknown {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (Array.isArray(value)) {
    return value.map((item) => {
      const normalized = normalize(item);
      return normalized === undefined ? null : normalized;
    });
  }
  if (typeof value === "object") {
    const source = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(source).sort()) {
      const normalized = normalize(source[key]);
      if (normalized === undefined) continue;
      out[key] = normalized;
    }
    return out;
  }
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new TypeError("canonicalJson cannot represent a non-finite number");
  }
  return value;
}

/** UTF-8 byte length of the canonical form. */
export function canonicalByteLength(value: unknown): number {
  return Buffer.byteLength(canonicalJson(value), "utf8");
}
