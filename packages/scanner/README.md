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

## Not here yet

The CLI surface, SDK re-export, MCP tools, plugin packaging and marketplace
distribution are separate pieces of work, in that order — see `docs/roadmap.md`.
