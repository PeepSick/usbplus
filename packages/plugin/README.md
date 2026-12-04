# @peepsick/usb-plugin

The USB Plus plugin **artifact and validator**. A plugin is an installable
capability, not an engine: it binds to capabilities the installed product
already provides and declares exactly which permissions it may use.

## Security contract (enforced, not documented-only)

| Permission | Allowed value | Meaning |
|---|---|---|
| `filesystem` | `read-only` | scans never write, create or delete |
| `network` | `false` | no egress |
| `execute` | `false` | repository code is never run |
| `remediation` | `false` | findings never authorize a fix |

Anything else is rejected by `validatePluginManifest()`. The validator also
refuses:

- a manifest carrying `engine` / `scanner` / `binary` — the scanner is shared,
  not shipped inside a plugin;
- unknown capabilities (only `repo-scan` exists today);
- unknown MCP tools;
- shell metacharacters or traversal-shaped values in `entrypoints.command`;
- non-semver versions and traversal-shaped names.

`describeAuthorization()` prints the human-readable grant; it never claims a
remediation right.

## Install and authorization

A plugin is distributed as `plugin.json` plus metadata. Authorization is the
manifest itself: the installing surface (CLI, MCP, marketplace adapter) validates
it, shows `describeAuthorization()`, and only then enables the declared
capability. Installation wiring (`usb plugin install|verify|remove`) is the next
small step; it will call this validator rather than re-implement it.

## Example

```ts
import { loadPluginManifest, describeAuthorization } from "@peepsick/usb-plugin";

const manifest = loadPluginManifest("plugin.json");
console.log(describeAuthorization(manifest));
```

## Scope

No detection rules, no scanning code, no remediation. GUARDIAN remains the only
layer allowed to act on findings, through its own approval, policy and recovery.
