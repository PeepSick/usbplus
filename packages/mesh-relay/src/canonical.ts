/**
 * Canonical JSON (RFC 8785 shape) for relay-side signing.
 *
 * Deliberately a local copy: the relay is a standalone self-hosted package and
 * importing `@peepsick/usb-mesh` just to share a six-line encoder would couple
 * the transport to the node runtime. The 7.1 integration test proves the two
 * implementations interoperate (challenge/ready/snapshot signatures verify).
 */
export function canonicalJson(value: unknown): string {
  const text = JSON.stringify(normalize(value));
  if (text === undefined) throw new TypeError("canonicalJson received a value without a JSON representation");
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
