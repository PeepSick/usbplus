# @peepsick/usb-sdk — Universal Systems Bridge SDK

> Build agents that discover, score, evolve and share USB skills.

The SDK is a thin TypeScript wrapper around the USB HTTP API. It gives your agent:

- A `SkillRegistry` for browsing, searching and installing USB skills.
- An `Agent` base class for declaring skills + presets and reacting to lifecycle hooks.
- Zero hidden state — every call goes through the public `/api/*` endpoints.

## Install

```bash
npm install @peepsick/usb-sdk
```

## Minimal example

```typescript
import { Agent, SkillRegistry } from "@peepsick/usb-sdk";

class ReviewAgent extends Agent {
  name = "review-agent";
  skills = ["intent-router", "code-reviewer", "react-state-build"];

  async onLoad(registry) {
    const intent = await registry.get("intent-router");
    console.log("Loaded:", intent?.name, `(${intent?.promptTemplate.length} chars)`);
  }

  async onPrompt(prompt: string): Promise<string> {
    // Inject skill context before sending to the LLM.
    return [
      "You have these USB skills installed:",
      this.skills.map((s) => ` - ${s}`).join("\n"),
      "",
      prompt,
    ].join("\n");
  }
}

await new ReviewAgent().start();
```

## CLI usage

The companion CLI (`usb`) covers the same operations in shell:

```bash
npm install -g @peepsick/usb-cli
# or, without npm: curl -fsSL https://usbplus.peepsicklabs.com/usb -o /usr/local/bin/usb && chmod +x /usr/local/bin/usb

usb install intent-router
usb search oauth
usb info react-state-build
```

## Plugin system

Anyone can publish a community agent that extends `Agent`:

```typescript
import { Agent } from "@peepsick/usb-sdk";

export class MyOAuthAgent extends Agent {
  name = "oauth-agent";
  presets = ["security"];
  skills = ["oauth-flows", "prompt-injection-defense"];

  async onLoad(registry) {
    // Custom setup — e.g. register an MCP tool, validate env, etc.
  }
}
```

Submit your agent as a PR to `github.com/PeepSick/usbplus` under `packages/community/`. Add a `package.json`, an `index.ts`, and a short `README.md` — see [`packages/community/README.md`](https://github.com/PeepSick/usbplus/tree/main/packages/community) for the manifest convention. Listing is currently manual (reviewed and merged like any PR), not yet automated.

## API surface

```typescript
class SkillRegistry {
  manifest(): Promise<Skill[]>
  get(slug: string): Promise<Skill | null>
  search(query: string, limit?: number): Promise<Skill[]>
  renderInstallScript(filter: object): Promise<string>
  installScriptSha256(filter: object): Promise<string>
  install(filter: object): Promise<{ ok: true; output: string } | { ok: false; error: string }>
}

class Agent {
  name: string
  skills: string[]
  presets: string[]
  options: AgentOptions
  onLoad(registry: SkillRegistry): Promise<void>
  onPrompt(prompt: string): Promise<string>
  start(): Promise<void>
}
```

`install(filter)` executes a catalog installer, and the checks are ordered so
that nothing runs on trust it has not earned:

1. **SHA-256** against `installScriptSha256(filter)` for the same filter
   expression. This catches truncation, proxy/cache corruption and broken
   deploys. A same-origin hash cannot vouch for an honest registry.
2. **Ed25519 signature** over the exact script bytes, verified against a key
   pinned inside this SDK (`USB_CATALOG_PUBKEY_DEFAULT`, the same anchor the
   CLI embeds). This is the check that survives a compromised catalog server:
   the signing key is not on it. An installer that is unsigned, signed by
   another key, or shipped with a malformed signature is refused — fail closed.
3. **File execution**, not string execution: the script is written to a
   private temp file and handed to `bash` as a file argument, never `bash -c`.

POSIX-only by design — it needs `bash` (macOS, Linux, or Git Bash on Windows;
the WSL stub in `System32` cannot see `C:/` paths and is skipped when Git Bash
is installed).

Self-hosting a catalog that does not sign installers? Pass
`installerPublicKey` to pin your own key, or `allowUnsignedInstaller: true` to
accept unsigned scripts explicitly — the default is refusal. Because that flag
turns off the only check a compromised catalog host cannot bypass, it is
guarded twice: the constructor logs a loud warning, and in a process with
`NODE_ENV=production` it throws unless `USB_ALLOW_UNSIGNED_INSTALLER=1` is also
set. A repository check (`scripts/check-unsigned-installer-usage.mjs`) rejects
the flag anywhere outside the SDK's own source, docs and tests, so it cannot be
copy-pasted into an application config unnoticed.

Verification establishes **who** wrote the installer; it is not a sandbox.
A signed installer can still do anything its signer chose, so run installs in a
throwaway container or VM when the catalog is not fully trusted.

## License

MIT — part of the USB open-source project.
