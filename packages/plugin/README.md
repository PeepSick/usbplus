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
capability.

### Lifecycle: install, verify, remove

`usb plugin install|verify|remove|list` (#42) is that installation wiring, and it
calls this validator instead of re-implementing it:

| Command | Effect |
|---|---|
| `install --manifest plugin.json` | validate first, then install atomically |
| `verify <name>` | re-validate and compare the sha256 recorded at install |
| `remove <name>` | delete only that plugin's directory |
| `list` | names installed under the plugins root |

The plugins root is `~/.ai-skills/plugins` unless `--root` says otherwise.
`scripts/check-plugin-lifecycle.mjs` pins the properties that matter:

- an invalid manifest writes nothing — validation runs before any file exists;
- an installed plugin is never overwritten silently;
- a tampered `plugin.json` fails `verify` (the sha256 is recorded at install);
- the target must stay inside the plugins root, and a symlinked name or directory
  is refused;
- a partial install is never reported as installed (temp directory, then one
  atomic rename).

Containment is decided on the resolved *lexical* path, not the real path: on macOS
the temp root lives under `/var/folders`, which is itself a symlink to
`/private/var`, so comparing real paths would reject a legitimate directory.
Refusing symlinks stays a separate check on the plugin directory itself.

### Installed is not runnable

An installed plugin is a validated manifest on disk — nothing more. The lifecycle
never runs a plugin, never copies a scanner engine and never starts a
remediation. Enabling execution or authorization for a plugin is a separate
change behind its own approval gate, deliberately not part of this artifact.

## Example

```ts
import { loadPluginManifest, describeAuthorization } from "@peepsick/usb-plugin";

const manifest = loadPluginManifest("plugin.json");
console.log(describeAuthorization(manifest));
```

## Scope

No detection rules, no scanning code, no remediation. GUARDIAN remains the only
layer allowed to act on findings, through its own approval, policy and recovery.
