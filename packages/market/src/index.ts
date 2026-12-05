/**
 * @peepsick/usb-market — the marketplace data contract (stage 0).
 *
 * Stage 0 is schema + validation only: no network, no install, no execution, no
 * GUARDIAN. Nothing here writes a file or runs a command; it decides whether two
 * documents are well-formed and whether a signature authorizes them.
 *
 * Two levels, one chain (docs/marketplace-design.md):
 *
 *   authority pin  ->  root index (authority-signed)
 *                  ->  entry manifest (publisher-signed, key delegated by the root)
 *                  ->  artifacts (sha256 recorded in the manifest)
 *
 * Design rules enforced here, not documented-only:
 *   - canonical bytes for signing are fixed (see canonicalBytes);
 *   - a publisher key not delegated by the root is refused, and the key always
 *     comes from the root, never from the manifest;
 *   - scope lives ONLY in the root, so a publisher cannot widen its own reach;
 *   - rotation is accepted only from a strictly higher root sequence;
 *   - unknown fields, kinds, capabilities, agent ids and range operators are
 *     refusals (fail-closed), never ignored;
 *   - a bundle cannot manufacture trust: the authority key must be pinned by the
 *     caller before any signature is checked.
 */
import crypto from "node:crypto";

export const ROOT_SCHEMA = "usb-market-root/v1";
export const ENTRY_SCHEMA = "usb-market-entry/v1";

export const KINDS = ["skill-pack", "plugin", "agent-adapter", "engine-set"] as const;
export type Kind = (typeof KINDS)[number];

/** The agent ids this CLI can bind. An adapter for anything else is refused. */
export const AGENT_IDS = ["claude-code", "cursor", "vscode", "codex"] as const;
export type AgentId = (typeof AGENT_IDS)[number];

/**
 * The permission vocabulary, with the only values Gate A allows. There is no
 * representation for execution, authorization or remediation rights anywhere in
 * these schemas — an entry that wants them cannot express them.
 */
export const GATE_A_CAPABILITIES = {
  filesystem: "read-only",
  network: false,
  execute: false,
  remediation: false,
} as const;

export interface ValidationResult {
  ok: boolean;
  errors: string[];
}

const ok = (): ValidationResult => ({ ok: true, errors: [] });
const fail = (...errors: string[]): ValidationResult => ({ ok: false, errors });

// --- canonical bytes ---------------------------------------------------------

const MAX_SAFE = Number.MAX_SAFE_INTEGER;

/**
 * The exact bytes a signature covers.
 *
 * Canonical form (a subset of RFC 8785 / JCS, stated here so another language can
 * reproduce it byte-for-byte):
 *
 *  - object keys sorted by **UTF-16 code unit** (`a < b` on the JS string), which is
 *    RFC 8785 §3.2.3; a non-ASCII key therefore orders by its code units, not by
 *    locale and not by code point;
 *  - no insignificant whitespace, no BOM, no trailing newline, UTF-8 encoded;
 *  - strings escaped exactly as ECMAScript `JSON.stringify` does (quotes, backslash,
 *    \b \f \n \r \t, and \u00XX for the remaining control characters);
 *  - numbers: **non-negative integers only**, within `Number.MAX_SAFE_INTEGER`.
 *    Floats, `-0`, `NaN` and `Infinity` are not representable and are refused;
 *  - `undefined`, functions, symbols, bigints, `Map`/`Set`/`Date`/class instances are
 *    refused: the canonicalizer accepts plain JSON data only.
 *
 * This is the single source of truth for signing and verification; a second
 * implementation anywhere would be a security bug.
 */
export function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalJson(value), "utf8");
}

export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      assertWellFormed(value);
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number": {
      if (!Number.isFinite(value)) throw new Error("canonical form forbids NaN and Infinity");
      if (Object.is(value, -0)) throw new Error("canonical form forbids -0");
      if (!Number.isInteger(value)) throw new Error("canonical form forbids non-integers");
      if (value < 0) throw new Error("canonical form forbids negative integers");
      if (value > MAX_SAFE) throw new Error("canonical form forbids integers beyond MAX_SAFE_INTEGER");
      return String(value);
    }
    case "undefined":
    case "function":
    case "symbol":
    case "bigint":
      throw new Error(`canonical form cannot encode ${typeof value}`);
    case "object": {
      if (Array.isArray(value)) {
        return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new Error("canonical form accepts plain objects only (no Date, Map, Set, class instances)");
      }
      const entries = Object.entries(value as Record<string, unknown>)
        // Sorting by UTF-16 code unit is what `a < b` does on JS strings, which is
        // the order RFC 8785 specifies. No localeCompare here, deliberately.
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${entries.map(([k, v]) => {
        assertWellFormed(k);
        return `${JSON.stringify(k)}:${canonicalJson(v)}`;
      }).join(",")}}`;
    }
    default:
      throw new Error(`canonical form cannot encode ${typeof value}`);
  }
}

/** A lone surrogate would escape differently in different JSON writers. */
function assertWellFormed(text: string): void {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20) throw new Error("canonical form forbids raw control characters in strings");
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error("canonical form forbids unpaired surrogates");
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("canonical form forbids unpaired surrogates");
    }
  }
}

// --- strict JSON parsing -----------------------------------------------------

export interface StrictParseResult {
  ok: boolean;
  value?: unknown;
  errors: string[];
}

/**
 * Parse JSON text for verification.
 *
 * `JSON.parse` keeps the LAST value of a duplicated key and reports nothing, so
 * canonicalizing a `JSON.parse` result cannot repair the ambiguity — the document
 * itself has to be refused. This parser therefore rejects, in any object at any
 * depth: duplicate keys, numbers that are not non-negative safe integers (including
 * floats, `-0`, exponents and leading zeros), raw control characters, unpaired
 * surrogates, and unknown escapes.
 *
 * Every verification entry point takes JSON TEXT and runs this first, so no signed
 * document can reach the validator through a parser that hides duplicates.
 */
export function parseJsonStrict(input: unknown): StrictParseResult {
  let text: string;
  if (typeof input === "string") text = input;
  else if (input instanceof Uint8Array) text = Buffer.from(input).toString("utf8");
  else return { ok: false, errors: ["verification requires raw JSON text, not an object"] };
  if (text.charCodeAt(0) === 0xfeff) {
    return { ok: false, errors: ["JSON must not start with a BOM"] };
  }
  try {
    return { ok: true, value: new StrictParser(text).parseDocument(), errors: [] };
  } catch (error) {
    return { ok: false, errors: [(error as Error).message] };
  }
}

class StrictParser {
  private i = 0;
  private depth = 0;
  private readonly maxDepth = 64;

  constructor(private readonly text: string) {}

  parseDocument(): unknown {
    this.skipWhitespace();
    const value = this.parseValue();
    this.skipWhitespace();
    if (this.i !== this.text.length) throw this.error("trailing content after the JSON value");
    return value;
  }

  private parseValue(): unknown {
    if (this.depth++ > this.maxDepth) throw this.error("nesting is deeper than 64 levels");
    try {
      const ch = this.text[this.i];
      if (ch === "{") return this.parseObject();
      if (ch === "[") return this.parseArray();
      if (ch === '"') return this.parseString();
      if (ch === "t" && this.text.startsWith("true", this.i)) {
        this.i += 4;
        return true;
      }
      if (ch === "f" && this.text.startsWith("false", this.i)) {
        this.i += 5;
        return false;
      }
      if (ch === "n" && this.text.startsWith("null", this.i)) {
        this.i += 4;
        return null;
      }
      if (ch === "-" || (ch >= "0" && ch <= "9")) return this.parseNumber();
      throw this.error(`unexpected character '${ch ?? "EOF"}'`);
    } finally {
      this.depth -= 1;
    }
  }

  private parseObject(): Record<string, unknown> {
    this.i += 1;
    const out: Record<string, unknown> = {};
    const seen = new Set<string>();
    this.skipWhitespace();
    if (this.text[this.i] === "}") {
      this.i += 1;
      return out;
    }
    for (;;) {
      this.skipWhitespace();
      if (this.text[this.i] !== '"') throw this.error("object key must be a string");
      const key = this.parseString();
      if (seen.has(key)) {
        throw this.error(`duplicate key '${key}' in an object (refused: JSON would silently keep one)`);
      }
      seen.add(key);
      this.skipWhitespace();
      if (this.text[this.i] !== ":") throw this.error("expected ':' after an object key");
      this.i += 1;
      this.skipWhitespace();
      out[key] = this.parseValue();
      this.skipWhitespace();
      const ch = this.text[this.i];
      if (ch === ",") {
        this.i += 1;
        continue;
      }
      if (ch === "}") {
        this.i += 1;
        return out;
      }
      throw this.error("expected ',' or '}' in an object");
    }
  }

  private parseArray(): unknown[] {
    this.i += 1;
    const out: unknown[] = [];
    this.skipWhitespace();
    if (this.text[this.i] === "]") {
      this.i += 1;
      return out;
    }
    for (;;) {
      this.skipWhitespace();
      out.push(this.parseValue());
      this.skipWhitespace();
      const ch = this.text[this.i];
      if (ch === ",") {
        this.i += 1;
        continue;
      }
      if (ch === "]") {
        this.i += 1;
        return out;
      }
      throw this.error("expected ',' or ']' in an array");
    }
  }

  private parseString(): string {
    this.i += 1;
    let out = "";
    for (;;) {
      const ch = this.text[this.i];
      if (ch === undefined) throw this.error("unterminated string");
      if (ch === '"') {
        this.i += 1;
        assertWellFormed(out);
        return out;
      }
      const code = this.text.charCodeAt(this.i);
      if (code < 0x20) throw this.error("raw control character in a string");
      if (ch !== "\\") {
        out += ch;
        this.i += 1;
        continue;
      }
      this.i += 1;
      const esc = this.text[this.i];
      const simple: Record<string, string> = {
        '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t",
      };
      if (esc !== undefined && esc in simple) {
        out += simple[esc];
        this.i += 1;
        continue;
      }
      if (esc === "u") {
        const hex = this.text.slice(this.i + 1, this.i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw this.error("invalid \\u escape");
        out += String.fromCharCode(parseInt(hex, 16));
        this.i += 5;
        continue;
      }
      throw this.error("unknown escape sequence");
    }
  }

  private parseNumber(): number {
    const start = this.i;
    if (this.text[this.i] === "-") {
      throw this.error("negative numbers are not representable in the canonical form");
    }
    if (this.text[this.i] === "0") {
      this.i += 1;
      if (/[0-9]/.test(this.text[this.i] ?? "")) throw this.error("leading zeros are not allowed");
    } else {
      while (/[0-9]/.test(this.text[this.i] ?? "")) this.i += 1;
    }
    const ch = this.text[this.i];
    if (ch === "." || ch === "e" || ch === "E") {
      throw this.error("only non-negative integers are representable in the canonical form");
    }
    const raw = this.text.slice(start, this.i);
    const value = Number(raw);
    if (!Number.isSafeInteger(value)) {
      throw this.error(`integer ${raw} is outside the safe range (0..${MAX_SAFE})`);
    }
    return value;
  }

  private skipWhitespace(): void {
    while (/[ \t\n\r]/.test(this.text[this.i] ?? "")) this.i += 1;
  }

  private error(message: string): Error {
    return new Error(`${message} (at offset ${this.i})`);
  }
}

// --- signatures --------------------------------------------------------------

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function verifyDetached(pubkeyHex: string, bytes: Buffer, sigBase64: unknown): ValidationResult {
  if (typeof pubkeyHex !== "string" || !/^[0-9a-f]{64}$/.test(pubkeyHex)) {
    return fail("authority/publisher key is not a lowercase 32-byte hex key");
  }
  if (typeof sigBase64 !== "string" || sigBase64.length === 0) {
    return fail("signature is missing");
  }
  let sig: Buffer;
  try {
    sig = Buffer.from(sigBase64, "base64");
  } catch {
    return fail("signature is not valid base64");
  }
  if (sig.length !== 64) return fail(`signature is ${sig.length} bytes, expected 64`);
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubkeyHex, "hex")]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, bytes, key, sig) ? ok() : fail("signature does not verify");
  } catch (error) {
    return fail(`signature cannot be checked: ${(error as Error).message}`);
  }
}

// --- primitive checks --------------------------------------------------------

const SHA256 = /^[0-9a-f]{64}$/;
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const ENTRY_KIND_SET = new Set<string>(KINDS);
const AGENT_ID_SET = new Set<string>(AGENT_IDS);

type Obj = Record<string, unknown>;

function isPlainObject(value: unknown): value is Obj {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Fail-closed on unknown fields: a field we do not understand is not ignored. */
function checkFields(where: string, obj: Obj, allowed: readonly string[], errors: string[]): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) errors.push(`${where}: unknown field '${key}'`);
  }
  for (const key of allowed) {
    if (!(key in obj)) errors.push(`${where}: missing field '${key}'`);
  }
}

/** Same fail-closed check for objects whose fields are all optional. */
function rejectUnknown(where: string, obj: Obj, allowed: readonly string[], errors: string[]): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) errors.push(`${where}: unknown field '${key}'`);
  }
}

function checkString(where: string, value: unknown, errors: string[], re?: RegExp): void {
  if (typeof value !== "string") {
    errors.push(`${where} must be a string`);
    return;
  }
  if (re && !re.test(value)) errors.push(`${where} has an invalid value`);
}

function checkInteger(where: string, value: unknown, errors: string[], min = 0): void {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    errors.push(`${where} must be an integer`);
    return;
  }
  if (value < min) errors.push(`${where} must be >= ${min}`);
}

// --- capabilities and scope --------------------------------------------------

/**
 * Gate A vocabulary check. Returns the canonical set for scope comparison.
 * A `true` anywhere is an execution/authorization/remediation claim: refused.
 */
export function checkCapabilities(where: string, value: unknown, errors: string[]): string[] {
  if (!isPlainObject(value)) {
    errors.push(`${where} must be an object`);
    return [];
  }
  const allowed = Object.keys(GATE_A_CAPABILITIES);
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) errors.push(`${where}: unknown capability '${key}'`);
  }
  const declared: string[] = [];
  for (const [key, expected] of Object.entries(GATE_A_CAPABILITIES)) {
    const actual = value[key];
    if (actual === undefined) {
      errors.push(`${where}: missing capability '${key}'`);
      continue;
    }
    if (actual !== expected) {
      // The one error that matters most: a claim to run, authorize or fix.
      errors.push(
        `${where}: capability '${key}' is ${JSON.stringify(actual)}; Gate A allows only ${JSON.stringify(expected)}`,
      );
      continue;
    }
    declared.push(key);
  }
  return declared;
}

/** `>=A,<B`-free by construction: min/max/exact only, unknown keys refused. */
function checkRange(where: string, value: unknown, errors: string[]): void {
  if (!isPlainObject(value)) {
    errors.push(`${where} must be an object`);
    return;
  }
  rejectUnknown(where, value, ["min", "max", "exact"], errors);  for (const key of ["min", "max", "exact"] as const) {
    if (key in value) checkString(`${where}.${key}`, value[key], errors, SEMVER);
  }
}

export function satisfiesRange(version: string, range: unknown): boolean {
  if (!isPlainObject(range)) return false;
  const cmp = (a: string, b: string): number => {
    const pa = a.split(".").map(Number);
    const pb = b.split(".").map(Number);
    for (let i = 0; i < 3; i += 1) {
      if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
    }
    return 0;
  };
  if (typeof range.exact === "string" && cmp(version, range.exact) !== 0) return false;
  if (typeof range.min === "string" && cmp(version, range.min) < 0) return false;
  if (typeof range.max === "string" && cmp(version, range.max) > 0) return false;
  return true;
}

// --- root index --------------------------------------------------------------

export interface PublisherScope {
  kinds: string[];
  agent_ids: string[];
  capabilities: string[];
}

export interface Publisher {
  key_id: string;
  fingerprint: string;
  scope: PublisherScope;
  not_after: string;
}

export interface RootIndex {
  schema: string;
  channel: string;
  sequence: number;
  publishers: Publisher[];
  revoked: Array<{ key_id: string; reason: string }>;
  [key: string]: unknown;
}

const ROOT_FIELDS = ["schema", "channel", "sequence", "publishers", "revoked"] as const;
const PUBLISHER_FIELDS = ["key_id", "fingerprint", "scope", "not_after"] as const;
const SCOPE_FIELDS = ["kinds", "agent_ids", "capabilities"] as const;

export function validateRoot(doc: unknown): ValidationResult {
  const errors: string[] = [];
  if (!isPlainObject(doc)) return fail("root index must be an object");
  checkFields("root", doc, ROOT_FIELDS, errors);
  if (doc.schema !== ROOT_SCHEMA) {
    errors.push(`root.schema must be '${ROOT_SCHEMA}'`);
  }
  checkString("root.channel", doc.channel, errors, /^[a-z][a-z0-9-]{0,31}$/);
  checkInteger("root.sequence", doc.sequence, errors, 1);

  if (!Array.isArray(doc.publishers) || doc.publishers.length === 0) {
    errors.push("root.publishers must be a non-empty array");
  } else {
    const seen = new Set<string>();
    doc.publishers.forEach((pub, i) => {
      const where = `root.publishers[${i}]`;
      if (!isPlainObject(pub)) {
        errors.push(`${where} must be an object`);
        return;
      }
      checkFields(where, pub, PUBLISHER_FIELDS, errors);
      checkString(`${where}.key_id`, pub.key_id, errors, ID);
      checkString(`${where}.fingerprint`, pub.fingerprint, errors, SHA256);
      checkString(`${where}.not_after`, pub.not_after, errors,
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
      if (typeof pub.key_id === "string") {
        if (seen.has(pub.key_id)) errors.push(`${where}: duplicate key_id '${pub.key_id}'`);
        seen.add(pub.key_id);
      }
      if (!isPlainObject(pub.scope)) {
        errors.push(`${where}.scope must be an object`);
        return;
      }
      checkFields(`${where}.scope`, pub.scope, SCOPE_FIELDS, errors);
      const scope = pub.scope as Obj;
      for (const kind of Array.isArray(scope.kinds) ? scope.kinds : []) {
        if (typeof kind !== "string" || !ENTRY_KIND_SET.has(kind)) {
          errors.push(`${where}.scope.kinds: unknown kind '${String(kind)}'`);
        }
      }
      for (const agent of Array.isArray(scope.agent_ids) ? scope.agent_ids : []) {
        if (typeof agent !== "string" || !AGENT_ID_SET.has(agent)) {
          errors.push(`${where}.scope.agent_ids: unknown agent id '${String(agent)}'`);
        }
      }
      for (const cap of Array.isArray(scope.capabilities) ? scope.capabilities : []) {
        if (typeof cap !== "string" || !(cap in GATE_A_CAPABILITIES)) {
          errors.push(`${where}.scope.capabilities: unknown capability '${String(cap)}'`);
        }
      }
    });
  }

  if (!Array.isArray(doc.revoked)) {
    errors.push("root.revoked must be an array");
  } else {
    doc.revoked.forEach((rev, i) => {
      const where = `root.revoked[${i}]`;
      if (!isPlainObject(rev)) {
        errors.push(`${where} must be an object`);
        return;
      }
      checkFields(where, rev, ["key_id", "reason"], errors);
      checkString(`${where}.key_id`, rev.key_id, errors, ID);
      checkString(`${where}.reason`, rev.reason, errors, /^.{1,200}$/);
    });
  }
  return errors.length ? fail(...errors) : ok();
}

/**
 * Verify a root index from RAW JSON.
 *
 * Objects are refused on purpose: only text can be checked for duplicate keys, and
 * a signature must never be checked over a tree whose source JSON was ambiguous.
 */
export function verifyRoot(
  input: unknown,
  sigBase64: unknown,
  opts: { authorityPubkeyHex: string },
): ValidationResult {
  const parsed = parseJsonStrict(input);
  if (!parsed.ok) return fail(...parsed.errors.map((e) => `root: ${e}`));
  const structural = validateRoot(parsed.value);
  if (!structural.ok) return structural;
  const sig = verifyDetached(opts.authorityPubkeyHex, canonicalBytes(parsed.value), sigBase64);
  return sig.ok ? ok() : fail(...sig.errors.map((e) => `root: ${e}`));
}

/**
 * Rollback rule: a root is accepted only with a strictly higher sequence than the
 * one already recorded for its channel. Pure by design — stage 1 owns persistence.
 */
export function checkRootTransition(
  previousSequence: number,
  input: unknown,
): ValidationResult {
  const parsed = parseJsonStrict(input);
  if (!parsed.ok) return fail(...parsed.errors.map((e) => `root: ${e}`));
  const structural = validateRoot(parsed.value);
  if (!structural.ok) return structural;
  const next = (parsed.value as RootIndex).sequence;
  if (!Number.isInteger(previousSequence) || previousSequence < 0) {
    return fail("previous sequence must be a non-negative integer");
  }
  if (next <= previousSequence) {
    return fail(
      `root.sequence ${next} is not greater than the recorded ${previousSequence}: rollback refused`,
    );
  }
  return ok();
}

// --- entry manifest ----------------------------------------------------------

export interface EntryManifest {
  schema: string;
  kind: Kind;
  id: string;
  version: string;
  artifacts: Array<{ path: string; sha256: string; size: number }>;
  capabilities: Record<string, unknown>;
  gate: "A";
  requires: Record<string, unknown>;
  provides?: Record<string, unknown>;
  [key: string]: unknown;
}

const ENTRY_FIELDS = ["schema", "kind", "id", "version", "artifacts",
  "capabilities", "gate", "requires", "provides"] as const;

export function validateEntry(doc: unknown): ValidationResult {
  const errors: string[] = [];
  if (!isPlainObject(doc)) return fail("entry manifest must be an object");
  // `provides` is optional, so it must not be required by checkFields.
  const required = ENTRY_FIELDS.filter((f) => f !== "provides");
  for (const key of Object.keys(doc)) {
    if (!ENTRY_FIELDS.includes(key as (typeof ENTRY_FIELDS)[number])) {
      errors.push(`entry: unknown field '${key}'`);
    }
  }
  for (const key of required) {
    if (!(key in doc)) errors.push(`entry: missing field '${key}'`);
  }
  if (doc.schema !== ENTRY_SCHEMA) errors.push(`entry.schema must be '${ENTRY_SCHEMA}'`);
  if (typeof doc.kind !== "string" || !ENTRY_KIND_SET.has(doc.kind)) {
    errors.push(`entry.kind must be one of ${KINDS.join(", ")}`);
  }
  checkString("entry.id", doc.id, errors, ID);
  checkString("entry.version", doc.version, errors, SEMVER);
  if (doc.gate !== "A") {
    // Gate B is not representable: anything but "A" is refused, including absent.
    errors.push("entry.gate must be 'A'; execution/authorization rights are not representable");
  }

  if (!Array.isArray(doc.artifacts) || doc.artifacts.length === 0) {
    errors.push("entry.artifacts must be a non-empty array");
  } else {
    doc.artifacts.forEach((artifact, i) => {
      const where = `entry.artifacts[${i}]`;
      if (!isPlainObject(artifact)) {
        errors.push(`${where} must be an object`);
        return;
      }
      checkFields(where, artifact, ["path", "sha256", "size"], errors);
      if (typeof artifact.path === "string") {
        const p = artifact.path;
        if (p.length === 0 || p.startsWith("/") || p.includes("\\") || p.split("/").includes("..")) {
          errors.push(`${where}.path must be a relative POSIX path without '..'`);
        }
      } else {
        errors.push(`${where}.path must be a string`);
      }
      checkString(`${where}.sha256`, artifact.sha256, errors, SHA256);
      checkInteger(`${where}.size`, artifact.size, errors, 0);
    });
  }

  checkCapabilities("entry.capabilities", doc.capabilities, errors);

  if (!isPlainObject(doc.requires)) {
    errors.push("entry.requires must be an object");
  } else {
    const allowed = ["usb_cli", "scanner", "mcp", "protocol"];
    for (const key of Object.keys(doc.requires)) {
      if (!allowed.includes(key)) errors.push(`entry.requires: unknown field '${key}'`);
    }
    for (const key of allowed) {
      if (key in doc.requires) checkRange(`entry.requires.${key}`, doc.requires[key], errors);
    }
  }

  if ("provides" in doc) {
    if (!isPlainObject(doc.provides)) {
      errors.push("entry.provides must be an object");
    } else {
      for (const key of Object.keys(doc.provides)) {
        if (!["agent_ids", "capabilities"].includes(key)) {
          errors.push(`entry.provides: unknown field '${key}'`);
        }
      }
      if ("agent_ids" in doc.provides) {
        const ids = doc.provides.agent_ids;
        if (!Array.isArray(ids)) errors.push("entry.provides.agent_ids must be an array");
        else {
          for (const id of ids) {
            if (typeof id !== "string" || !AGENT_ID_SET.has(id)) {
              errors.push(`entry.provides.agent_ids: unknown agent id '${String(id)}'`);
            }
          }
        }
      }
      if ("capabilities" in doc.provides) {
        const caps = doc.provides.capabilities;
        if (!Array.isArray(caps)) errors.push("entry.provides.capabilities must be an array");
        else {
          for (const cap of caps) {
            if (typeof cap !== "string" || !(cap in GATE_A_CAPABILITIES)) {
              errors.push(`entry.provides.capabilities: unknown capability '${String(cap)}'`);
            }
          }
        }
      }
    }
  }

  // An adapter must name the agents it binds; other kinds must not claim any.
  if (doc.kind === "agent-adapter") {
    const ids = isPlainObject(doc.provides) ? doc.provides.agent_ids : undefined;
    if (!Array.isArray(ids) || ids.length === 0) {
      errors.push("entry.provides.agent_ids is required for an agent-adapter");
    }
  } else if (isPlainObject(doc.provides) && Array.isArray(doc.provides.agent_ids)) {
    errors.push(`entry.provides.agent_ids is only valid for an agent-adapter`);
  }

  return errors.length ? fail(...errors) : ok();
}

function findPublisher(root: RootIndex, keyId: unknown): Publisher | undefined {
  return root.publishers.find((p) => p.key_id === keyId);
}

/**
 * Verify an entry against the delegation in the root.
 *
 * The publisher key is taken from `opts` (the caller looked it up from the ROOT),
 * never from the manifest itself. Everything the entry claims is then checked
 * against that publisher's delegated scope.
 */
export function verifyEntry(
  input: unknown,
  sigBase64: unknown,
  opts: {
    root: RootIndex;
    publisherPubkeyHex: string;
    publisherKeyId: string;
    now?: Date;
    installed?: { usb_cli?: string; scanner?: string; mcp?: string; protocol?: string };
  },
): ValidationResult {
  const errors: string[] = [];
  const parsed = parseJsonStrict(input);
  if (!parsed.ok) return fail(...parsed.errors.map((e) => `entry: ${e}`));
  const structural = validateEntry(parsed.value);
  if (!structural.ok) return structural;
  const entry = parsed.value as EntryManifest;

  const publisher = findPublisher(opts.root, opts.publisherKeyId);
  if (!publisher) {
    return fail(
      `publisher '${opts.publisherKeyId}' is not delegated by the root index`,
    );
  }
  if (publisher.fingerprint.toLowerCase() !== opts.publisherPubkeyHex.toLowerCase()) {
    errors.push(
      `publisher key fingerprint does not match the root record for '${opts.publisherKeyId}'`,
    );
  }
  const rootRevoked = opts.root.revoked.some((r) => r.key_id === publisher.key_id);
  if (rootRevoked) errors.push(`publisher '${publisher.key_id}' is revoked by the root`);

  const now = opts.now ?? new Date();
  const notAfter = Date.parse(publisher.not_after);
  if (!Number.isFinite(notAfter)) {
    errors.push(`publisher '${publisher.key_id}' has an unreadable not_after`);
  } else if (now.getTime() > notAfter) {
    errors.push(`publisher key '${publisher.key_id}' is past its not_after window`);
  }

  // Scope comes ONLY from the root.
  const scope = publisher.scope;
  if (!scope.kinds.includes(entry.kind)) {
    errors.push(`scope: publisher may not sign kind '${entry.kind}'`);
  }
  if (entry.kind === "agent-adapter") {
    const ids = (entry.provides?.agent_ids as string[] | undefined) ?? [];
    for (const id of ids) {
      if (!scope.agent_ids.includes(id)) {
        errors.push(`scope: publisher may not bind agent '${id}'`);
      }
    }
  }
  // Scope is about the reach an entry actually asks for. Gate A forces the other
  // three to `false`, so only capabilities that are not `false` are "declared";
  // requiring a publisher to list `network` in order to say `network: false` would
  // make every entry fail against a minimal scope.
  const declared = Object.keys(GATE_A_CAPABILITIES)
    .filter((cap) => (entry.capabilities as Obj)[cap] !== false);
  for (const cap of declared) {
    if (!scope.capabilities.includes(cap)) {
      errors.push(`scope: publisher may not declare capability '${cap}'`);
    }
  }

  // Compatibility is a refusal, never "best effort".
  const installed = opts.installed ?? {};
  for (const [key, provided] of Object.entries(installed)) {
    const range = (entry.requires as Obj)[key];
    if (range === undefined) continue;
    if (provided === undefined || !satisfiesRange(provided, range)) {
      errors.push(
        `compatibility: requires.${key} is not satisfied by ${provided ?? "the installed version"}`,
      );
    }
  }

  // Signature last: the document must be structurally sound before it is trusted,
  // and the key is the delegated one, not one carried by the manifest.
  const signature = verifyDetached(
    opts.publisherPubkeyHex,
    canonicalBytes(parsed.value),
    sigBase64,
  );
  if (!signature.ok) errors.push(...signature.errors.map((e) => `entry: ${e}`));

  return errors.length ? fail(...errors) : ok();
}

// --- offline bundle ----------------------------------------------------------

export interface Bundle {
  // Nested documents are JSON TEXT, not objects: a signed document is bytes, and
  // duplicate keys can only be refused if every level is parsed by the strict parser.
  root: { doc: unknown; sig: unknown };
  entries: Array<{
    publisher_key_id: string;
    publisher_pubkey: string;
    manifest: { doc: unknown; sig: unknown };
    artifacts: Array<{ path: string; sha256: string; bytes_base64?: string }>;
  }>;
  /** Optional, and deliberately NOT trusted: a bundle cannot supply its own pin. */
  trust?: { authority_pubkey?: string };
}

export function verifyBundle(
  input: unknown,
  opts: { authorityPubkeyHex?: string; now?: Date },
): ValidationResult {
  // The pin is the one thing a bundle may not provide. Without it there is no
  // trust anchor, so the bundle is refused even if it carries a key of its own.
  if (!opts.authorityPubkeyHex) {
    return fail(
      "no pinned authority key: a bundle cannot establish trust from its own contents",
    );
  }
  const parsedBundle = parseJsonStrict(input);
  if (!parsedBundle.ok) return fail(...parsedBundle.errors.map((e) => `bundle: ${e}`));
  const bundle = parsedBundle.value;
  if (!isPlainObject(bundle)) return fail("bundle must be an object");
  const errors: string[] = [];

  const rootPart = bundle.root;
  if (!isPlainObject(rootPart)) return fail("bundle.root must be an object");
  const rootResult = verifyRoot(rootPart.doc, rootPart.sig, {
    authorityPubkeyHex: opts.authorityPubkeyHex,
  });
  if (!rootResult.ok) errors.push(...rootResult.errors);
  const parsedRoot = parseJsonStrict(rootPart.doc);
  if (!parsedRoot.ok || !isPlainObject(parsedRoot.value)) {
    return fail(...errors, "bundle.root.doc must be JSON text for a root index");
  }
  const root = parsedRoot.value as RootIndex;

  const entries = Array.isArray(bundle.entries) ? bundle.entries : null;
  if (!entries) errors.push("bundle.entries must be an array");
  for (const [i, raw] of (entries ?? []).entries()) {
    const where = `bundle.entries[${i}]`;
    if (!isPlainObject(raw) || !isPlainObject(raw.manifest)) {
      errors.push(`${where} must carry a manifest object`);
      continue;
    }
    const publisher = findPublisher(root, raw.publisher_key_id);
    if (!publisher) {
      errors.push(`${where}: publisher '${String(raw.publisher_key_id)}' is not delegated by the root`);
      continue;
    }
    if (raw.publisher_pubkey !== publisher.fingerprint) {
      errors.push(`${where}: publisher key does not match the root record`);
      continue;
    }
    const entryResult = verifyEntry(raw.manifest.doc, raw.manifest.sig, {
      root,
      publisherPubkeyHex: publisher.fingerprint,
      publisherKeyId: publisher.key_id,
      now: opts.now,
    });
    if (!entryResult.ok) {
      errors.push(...entryResult.errors.map((e) => `${where}: ${e}`));
      continue;
    }
    const parsedManifest = parseJsonStrict(raw.manifest.doc);
    if (!parsedManifest.ok || !isPlainObject(parsedManifest.value)) {
      errors.push(`${where}: manifest document must be JSON text`);
      continue;
    }
    const manifest = parsedManifest.value as EntryManifest;
    const declared = new Map(manifest.artifacts.map((a) => [a.path, a.sha256]));
    for (const artifact of Array.isArray(raw.artifacts) ? raw.artifacts : []) {
      const expected = declared.get(artifact.path);
      if (!expected) {
        errors.push(`${where}: artifact '${artifact.path}' is not declared by the manifest`);
        continue;
      }
      if (artifact.sha256 !== expected) {
        errors.push(`${where}: artifact '${artifact.path}' hash disagrees with the manifest`);
        continue;
      }
      if (typeof artifact.bytes_base64 === "string") {
        const actual = crypto.createHash("sha256")
          .update(Buffer.from(artifact.bytes_base64, "base64")).digest("hex");
        if (actual !== expected) {
          errors.push(`${where}: artifact '${artifact.path}' bytes do not hash to the manifest value`);
        }
      }
    }
  }

  return errors.length ? fail(...errors) : ok();
}
