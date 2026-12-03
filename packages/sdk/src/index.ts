/**
 * @peepsick/usb-sdk — Universal Systems Bridge SDK
 *
 * Build an agent that loads, searches and installs USB skills from a typed
 * registry. Installers are verified against a pinned Ed25519 key before bash
 * is allowed to see them.
 *
 * Usage:
 *
 *   import { Agent, SkillRegistry } from "@peepsick/usb-sdk";
 *
 *   class MyAgent extends Agent {
 *     name = "my-agent";
 *     skills = ["intent-router", "react-state-build", "code-reviewer"];
 *
 *     async onLoad(registry) {
 *       const intent = await registry.get("intent-router");
 *       console.log("loaded:", intent.name, intent.promptTemplate);
 *     }
 *   }
 *
 *   await new MyAgent().start();
 */

export type SkillRisk = "low" | "medium" | "high";

export type SkillMetadata = {
  risk?: SkillRisk;
  tags?: string[];
  modelAgnostic?: boolean;
  agentAgnostic?: boolean;
  [k: string]: unknown;
};

export type Skill = {
  slug: string;
  name: string;
  category: string;
  description: string;
  triggerPhrase: string;
  promptTemplate: string;
  inputs: Array<{ name: string; kind: string; required?: boolean; description?: string }>;
  outputs: Array<{ name: string; kind: string; description?: string }>;
  examples: string[];
  metadata: SkillMetadata;
};

export type AgentTarget =
  | "leosis"
  | "claude"
  | "hermes"
  | "openai"
  | "anthropic"
  | "langchain"
  | "cursor"
  | "mcp"
  | "openrouter"
  | "groq"
  | "mistral"
  | "ollama"
  | "lm-studio"
  | "vllm"
  | "auto"
  | "generic";

export type AgentOptions = {
  /** USB catalog base URL. Default: https://usbplus.peepsicklabs.com */
  baseUrl?: string;
  /** Default runtime target. Default: auto (auto-detect on the server). */
  target?: AgentTarget;
  /** Where to drop installed skill files. Default: $HOME/.ai-skills */
  installDir?: string;
  /**
   * Pinned Ed25519 public key (hex, raw 32-byte key) that installer
   * signatures must verify against. Defaults to the USB catalog key, the same
   * one the CLI embeds. Self-hosters pass their own; a key that does not match
   * makes `install()` fail closed rather than run unsigned code.
   */
  installerPublicKey?: string;
  /**
   * Accept an installer with no signature at all. Off by default: an unsigned
   * installer is indistinguishable from one injected in transit. Only for a
   * self-hosted catalog that deliberately signs nothing.
   */
  allowUnsignedInstaller?: boolean;
};

/**
 * Raw Ed25519 public key of the USB catalog installer signer.
 * Mirrors USB_CATALOG_PUBKEY_DEFAULT in packages/cli/bin/usb.sh — the two must
 * move together (scripts/check-sdk-installer.mjs asserts it).
 */
export const USB_CATALOG_PUBKEY_DEFAULT =
  "ad31ec19aff5ac68a5241192273dc9f56df8e018a4e0840c9ee9a16c3d825ac5";

/** DER SPKI prefix for a raw 32-byte Ed25519 public key. */
const ED25519_SPKI_PREFIX = "302a300506032b6570032100";

/**
 * `bash` on PATH is the WSL stub on many Windows machines, and that stub sees
 * a Linux filesystem where C:/... does not exist. Prefer the Git Bash that
 * ships with Git for Windows; fall back to PATH when nothing is installed.
 */
function bashExecutable(exists: (candidate: string) => boolean): string {
  if (process.platform !== "win32") return "bash";
  const roots = [process.env.ProgramFiles, process.env.LOCALAPPDATA].filter(
    (value): value is string => typeof value === "string" && value.length > 0,
  );
  const candidates = roots.flatMap((base) => [
    `${base}\\Git\\bin\\bash.exe`,
    `${base}\\Git\\usr\\bin\\bash.exe`,
    `${base}\\Programs\\Git\\bin\\bash.exe`,
    `${base}\\Programs\\Git\\usr\\bin\\bash.exe`,
  ]);
  return candidates.find(exists) ?? "bash";
}

/** Catalog filter expression accepted by /api/install and /api/install-sha256. */
export type InstallFilter = Partial<
  Record<"slug" | "domain" | "category" | "preset" | "core" | "exclude", string>
>;

export class SkillRegistry {
  private readonly baseUrl: string;
  private readonly target: AgentTarget;
  private readonly installDir: string;
  private readonly installerPublicKey: string;
  private readonly allowUnsignedInstaller: boolean;

  constructor(options: AgentOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "https://usbplus.peepsicklabs.com").replace(/\/$/, "");
    this.target = options.target ?? "auto";
    this.installDir = options.installDir ?? `${process.env.HOME ?? "/tmp"}/.ai-skills`;
    this.installerPublicKey = options.installerPublicKey ?? USB_CATALOG_PUBKEY_DEFAULT;
    this.allowUnsignedInstaller = options.allowUnsignedInstaller ?? false;
    if (this.allowUnsignedInstaller) {
      // Turning this on disables the only check that survives a compromised
      // catalog host. It is legitimate for a self-hosted catalog that signs
      // nothing and catastrophic when it leaks into a production config by
      // copy-paste, so production needs a second, deliberate signal.
      if (process.env.NODE_ENV === "production"
          && process.env.USB_ALLOW_UNSIGNED_INSTALLER !== "1") {
        throw new Error(
          "allowUnsignedInstaller is enabled in a production process - refusing to start. "
          + "An unsigned installer is indistinguishable from one injected in transit; "
          + "pin installerPublicKey instead. If this is deliberate (a self-hosted catalog "
          + "that signs nothing), set USB_ALLOW_UNSIGNED_INSTALLER=1 as well.",
        );
      }
      console.warn(
        "[usb-sdk] UNSIGNED installer mode: signature verification is skipped. "
        + "Pin installerPublicKey instead unless this catalog cannot sign at all.",
      );
    }
  }

  /** Fetch the full catalog manifest. */
  async manifest(): Promise<Skill[]> {
    const res = await fetch(`${this.baseUrl}/api/skills?target=${this.target}`);
    if (!res.ok) throw new Error(`USB manifest fetch failed: ${res.status}`);
    const json = (await res.json()) as { bundle: { skills: Skill[] } };
    return json.bundle.skills;
  }

  /** Find one skill by slug. Returns null if not found. */
  async get(slug: string): Promise<Skill | null> {
    const all = await this.manifest();
    return all.find((s) => s.slug === slug) ?? null;
  }

  /** Search the catalog by free-text query. */
  async search(query: string, limit = 20): Promise<Skill[]> {
    const all = await this.manifest();
    const q = query.toLowerCase();
    return all
      .filter(
        (s) =>
          s.slug.toLowerCase().includes(q) ||
          s.name.toLowerCase().includes(q) ||
          s.category.toLowerCase().includes(q) ||
          s.description.toLowerCase().includes(q),
      )
      .slice(0, limit);
  }

  /** Identical query string for /api/install and /api/install-sha256 — the
   *  advertised hash only matches when both endpoints see the same filter. */
  private filterQuery(filter: InstallFilter): string {
    return new URLSearchParams({ target: this.target, ...filter as Record<string, string> }).toString();
  }

  /** Render the install script for a filter expression (slug, domain, preset, etc). */
  async renderInstallScript(filter: InstallFilter): Promise<string> {
    const res = await fetch(`${this.baseUrl}/api/install?${this.filterQuery(filter)}`);
    if (!res.ok) throw new Error(`USB install render failed: ${res.status}`);
    return await res.text();
  }

  /** Fetch the registry-advertised sha256 for the same filter expression. */
  async installScriptSha256(filter: InstallFilter): Promise<string> {
    const res = await fetch(`${this.baseUrl}/api/install-sha256?${this.filterQuery(filter)}`);
    if (!res.ok) throw new Error(`USB sha256 fetch failed: ${res.status}`);
    const hash = (await res.text()).trim();
    if (!/^[0-9a-f]{64}$/.test(hash)) {
      throw new Error("USB sha256 endpoint returned an unexpected payload");
    }
    return hash;
  }

  /**
   * Pull, verify and execute the install script via bash (POSIX only).
   *
   * Order matters, and it is fail-closed at every step:
   *
   *   1. sha256 vs the registry-advertised hash — catches truncation, proxy
   *      corruption and broken deploys (a same-origin hash cannot vouch for
   *      an honest registry);
   *   2. detached Ed25519 signature over the exact script bytes, checked
   *      against a pin in this SDK — this is the step that survives a
   *      compromised catalog server, because the signing key is not on it;
   *   3. only then is the script written to a private temp file and handed to
   *      bash as a file argument (never `bash -c`, so the text is not
   *      re-parsed as a command line).
   *
   * Verification establishes *who* wrote the installer. It is not a sandbox:
   * a signed installer can still do anything its signer chose. Run installs in
   * a throwaway container or VM when the catalog is not fully trusted.
   */
  async install(filter: InstallFilter): Promise<{ ok: true; output: string } | { ok: false; error: string }> {
    const res = await fetch(`${this.baseUrl}/api/install?${this.filterQuery(filter)}`);
    if (!res.ok) throw new Error(`USB install render failed: ${res.status}`);
    const script = await res.text();
    const signature = res.headers.get("x-usb-signature");

    const [{ createHash, createPublicKey, verify }, expected] = await Promise.all([
      import("node:crypto"),
      this.installScriptSha256(filter),
    ]);
    const actual = createHash("sha256").update(script).digest("hex");
    if (actual !== expected) {
      return {
        ok: false,
        error: `sha256 mismatch: registry advertises ${expected}, downloaded script hashes to ${actual} — refusing to execute`,
      };
    }
    if (!signature) {
      if (!this.allowUnsignedInstaller) {
        return {
          ok: false,
          error: "installer is not signed by the catalog — refusing to execute (a self-hosted catalog must set allowUnsignedInstaller explicitly, or publish signatures)",
        };
      }
    } else {
      let key;
      try {
        key = createPublicKey({
          key: Buffer.from(ED25519_SPKI_PREFIX + this.installerPublicKey, "hex"),
          format: "der",
          type: "spki",
        });
      } catch {
        return { ok: false, error: "configured installer public key is not a valid Ed25519 key — refusing to execute" };
      }
      const sig = Buffer.from(signature, "base64");
      if (sig.length !== 64) {
        return { ok: false, error: "installer signature is malformed — refusing to execute" };
      }
      if (!verify(null, Buffer.from(script, "utf8"), key, sig)) {
        return {
          ok: false,
          error: "installer signature does not match the pinned catalog key — refusing to execute",
        };
      }
    }

    const [{ mkdtempSync, writeFileSync, rmSync, existsSync }, os, path, { spawnSync }] = await Promise.all([
      import("node:fs"),
      import("node:os"),
      import("node:path"),
      import("node:child_process"),
    ]);
    const dir = mkdtempSync(path.join(os.tmpdir(), "usb-install-"));
    const file = path.join(dir, "install.sh");
    // Git Bash on Windows eats backslashes in argv; hand it a forward-slash
    // path like every other Windows-aware caller in this repo. And prefer Git
    // Bash over the WSL stub in System32: the stub runs a Linux filesystem
    // where C:/... does not exist.
    const bashFile = process.platform === "win32" ? file.replace(/\\/g, "/") : file;
    try {
      writeFileSync(file, script, { encoding: "utf8", mode: 0o700 });
      const r = spawnSync(bashExecutable(existsSync), [bashFile], { encoding: "utf-8" });
      if (r.status === 0) return { ok: true, output: r.stdout };
      return { ok: false, error: r.stderr || r.error?.message || "installer failed" };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

/**
 * Base class for USB-aware agents. Subclass and override `onLoad` to
 * install + introspect skills. Subclass and override `onPrompt` to inject
 * skill prompt templates into your LLM prompt context.
 */
export class Agent {
  /** Display name of this agent. */
  name = "usb-agent";
  /** Skills to install on start. Each entry is a slug. */
  skills: string[] = [];
  /** Optional preset(s) to install on start, e.g. ["web-dev", "core-only"]. */
  presets: string[] = [];
  /** Agent options. Override via super({...}) in the constructor. */
  options: AgentOptions = {};

  protected registry!: SkillRegistry;

  /** Lifecycle hook: called once after `start()` resolves. */
  async onLoad(_registry: SkillRegistry): Promise<void> {
    // Subclass override.
  }

  /** Lifecycle hook: called for each prompt before it goes to the LLM. */
  async onPrompt(prompt: string): Promise<string> {
    return prompt;
  }

  async start(): Promise<void> {
    this.registry = new SkillRegistry(this.options);
    // Install declared skills + presets.
    for (const skill of this.skills) {
      await this.registry.install({ slug: skill });
    }
    for (const preset of this.presets) {
      await this.registry.install({ preset });
    }
    await this.onLoad(this.registry);
  }
}

export const version = "1.0.5";
