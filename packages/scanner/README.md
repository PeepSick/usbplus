# @peepsick/usb-scanner

The Repository Scanner **core**. One engine; the CLI, the TypeScript SDK, the
MCP server and the plugin all call it. A second scanning implementation is a
design error, not a shortcut.

## First stage (this package)

- Modular engine with a profile-driven run (`quick` today).
- Filesystem safety: resolved paths must stay inside the resolved root, symlinks
  are never followed, dependency/build trees are skipped, oversized and binary
  files are skipped.
- **Read-only**: files are opened with `"r"` only; the scanner never writes,
  creates or deletes anything under the root.
- First detection module: high-signal secret patterns (AWS, GitHub, Slack, PEM
  keys, credential-shaped assignments). Evidence is redacted, never raw.
- Deterministic JSON report (`usb-scanner-report/v1`) with a severity summary
  and an `ok` flag for CI.

## Usage

```ts
import { scanRepository, highestSeverity } from "@peepsick/usb-scanner";

const report = await scanRepository({ root: ".", profile: "quick" });
console.log(report.summary, highestSeverity(report));
```

## Surfaces

The same engine is reachable everywhere — there is still only one implementation:

| Surface | Entry point |
|---|---|
| CLI | `usb repo-scan` (alias `usb scan`), `packages/scanner/bin/usb-scan.mjs` |
| TypeScript SDK | `@peepsick/usb-sdk/scanner` re-exports this package |
| MCP | `usb_repo_scan`, `usb_repo_scan_profiles`, `usb_repo_scan_findings`, `usb_repo_scan_report` (stdio server) |
| Plugin | `usb plugin install` ships it as an installable capability |

A plugin never bundles a second engine: `usb-repo-scan` declares the capability and
points at `usb repo-scan`.

## Not here yet

Marketplace distribution and the GUARDIAN adapter. GUARDIAN stays a separate layer:
scanner findings are evidence, and any remediation happens only through GUARDIAN's
approval, policy and recovery mechanisms. See `docs/roadmap.md`.
