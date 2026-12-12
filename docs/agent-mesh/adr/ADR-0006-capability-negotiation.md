# ADR-0006 — Capability negotiation and enforced honesty

Status: **accepted** (design phase). Design-only record; no runtime code exists yet. Applies to
adapter manifests, the handshake and the compatibility matrix in [adapters.md](../adapters.md).
Related: [ADR-0005](ADR-0005-identity-and-trust.md), [design-brief.md](../design-brief.md) D6/D10/D11.

## Context

The PRD asks for one coordination layer across Claude Code, Codex, OpenCode, Gemini CLI, Cursor,
Copilot, Aider, Continue and custom agents. They differ in ways no abstraction removes:

- some accept an MCP server entry and can call tools; some cannot call tools at all;
- some can hold a socket, most cannot, so delivery is pull for them;
- none exposes its internal file writes, so write interception is impossible for every vendor;
- a config writer exists today for **six** agents while the matrix has **ten** rows.

The PRD forbids fake parity, and D10 says a phase is not done because a mock passes. The problem is
therefore not "make all agents support everything" but "state, verify and enforce what each one
actually does". An unverified `supported` is worse than an honest `unsupported`: it turns a known
limit into a bug report.

## Decision

1. **Three states, never a boolean.** `supported | degraded | unsupported`; `degraded` and
   `unsupported` carry a `reason`, and every other state carries an `evidence` field answering "how
   was this verified". `mock`, `assumed` and `per upstream docs` are not evidence — resting on them
   means `unsupported`.
2. **Declaration lives in the signed adapter manifest**, not in runtime guesswork. Absence of a
   capability is an explicit `unsupported`, never a silent default.
3. **The runtime refuses undeclared calls** (`E_CAPABILITY_UNDECLARED`) and refuses operations above
   the agent's trust level. Declaring is necessary but not sufficient: manifest and matrix agree.
4. **The compatibility matrix is contractual** (adapters.md §6). A new adapter adds or amends a row;
   a cell improves only with recorded real-runtime evidence, and a reviewer blocks unearned claims.
5. **Silent failure and claimed-but-unimplemented support are defects**, not degradations. A method
   that resolves while doing nothing fails review exactly like a missing signature.
6. **Handshake order is fixed**: manifest signature → integrity → protocol version → capability
   vocabulary → session scope; any failure is a refusal, and a refusal is not a degradation.
7. **Additive only (D11).** Mesh capability vocabulary is disjoint from plugin capabilities and from
   the 12 `usb_*` tools. No capability adds execution or remediation authority, and no claim
   modifies the existing MCP surface or the Gate-A bindings.

## Consequences

- **Adapter review is the bottleneck, by design**, and downgrades are events: a manifest review, a
  real-runtime run and a matrix row per adapter, plus an audited downgrade whenever a capability
  stops working. A silent downgrade is the same defect as a false claim.
- **The UI must surface degraded states** — presence drift, pull latency, advisory locks, trust
  ceilings (D5). A degraded agent rendered equal to a verified one is a UI design failure.
- **Some cells stay `unsupported` permanently**: no agent exposes internal file writes, so
  file-write interception is `unsupported` for every real agent. The matrix says so, not "soon".
- **Removable.** Nothing existing may depend on mesh capability declarations; removing the mesh
  package leaves the six bindings and 12 `usb_*` tools working (D11).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| **Best-effort adapter** (try, catch, continue) | turns capability questions into runtime surprises and makes the matrix unmaintainable: behaviour varies per run with no record |
| **Assume MCP parity** | factually wrong for at least four matrix rows; produces claimed-but-unimplemented support, the exact defect D6 names |
| **Boolean capabilities** | cannot express "works, but only by polling"; forces a false `supported` or a false `unsupported` |
