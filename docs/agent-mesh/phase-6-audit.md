# Phase 6 closing audit — adapter ecosystem

Date: 2026-12-14 · Main: `bd8147d` · Scope: families A/B/C/D, evidence bundles, security gates.
This audit closes Phase 6. It does **not** claim capability parity: the gate is 4/4 families,
but only one capability cell was promoted, and every other cell is degraded/unsupported with
an observed reason.

## 1. Gate: 4/4 families, all with runtime evidence

| Family | Adapter | Agent / transport | Evidence | Verify |
|---|---|---|---|---|
| A | `claude-code` | Claude Code 2.1.330 | `evidence/claude-code/2026-12-14` | supported (pinned publisher) |
| A | `codex` | Codex CLI 0.171.0 | `evidence/codex/2026-12-14` | supported |
| A | `opencode` | OpenCode 2.1.4 | `evidence/opencode/2026-12-14` | supported |
| B | `custom-ws` | real WS push adapter | `evidence/custom-ws/2026-12-14` | supported |
| C | `custom-mcp` | real HTTP poll adapter | `evidence/custom-mcp/2026-12-14` | supported |
| D | `usb-mesh-cli` | one-shot `usb mesh` CLI | `evidence/usb-mesh-cli/2026-12-14` | supported |

Every bundle is signed, checksum-bound, contains real event/audit excerpts and is
`evidence_class: runtime_observed`. Fixture bundles are labelled and capped at `degraded`;
the suite fails any in-repo bundle that is not complete and runtime-observed.

## 2. Capability matrix honesty

- **Only `custom-ws / events.subscribe` is `supported`** — real push, proven by a live socket.
- Families A and D: all cells degraded (pull surface; one-shot, no background presence).
- Family C: `events.subscribe` unsupported by design (poll-only); other cells degraded.
- Family B messaging stays degraded: at-least-once, bounded queue may drop under sustained
  overflow (counted/logged), no exactly-once.
- Unsupported rows keep exact reasons (not installed / no writer / no integration surface).

## 3. Verification evidence

| Suite | Result |
|---|---|
| `check-mesh-1..5` | 38 / 45 / 36 / 34 / 16 checks, pass |
| `check-mesh-6` | 78 checks, pass (bundles + no unbacked `supported` claims) |
| `check-mesh-6b` (WS) | 47 checks, pass |
| `check-mesh-6c` (poll) | 49 checks, pass (×3 after race fix) |
| `check-mesh-6d` (CLI) | 37 checks, pass |
| adversarial (Vitest) | 10 suites / 72 tests / 0 skipped, PASS |
| CI | Ubuntu, macOS, Windows green; D11 removal build assertion green |
| AEL baseline | untouched; hashes recorded in `baseline-freeze.md` |

## 4. Security defects found and fixed during Phase 6

1. **DIRECT isolation leak (high impact if shipped)** — WS `resume` replay and `message.*`
   broadcasts did not apply `isVisibleTo`; a resumed/subscribed socket could learn another
   pair's DIRECT traffic. Fixed and covered by adversarial probes.
2. **Audit hash format** — the daemon writes `sha256:<hex>`; the evidence verifier accepted
   bare hex only, so a real chain could never verify. Fixed with strict prefix normalization.
3. **Evidence byte stability** — checksums broke on Windows checkouts due to EOL conversion;
   `evidence/** -text` added.
4. **Refused-lock Windows crash** — `0xC0000409` on lock conflict; socket now closes before exit.
5. **Client error-frame timeout** — a daemon error frame now rejects a waiting heartbeat
   instead of surfacing as a silent 5 s timeout.

## 5. Residual risks (accepted for now, documented)

- Evidence is signed with **temporary keys**; only public pins are committed. Verification
  without the pin is `degraded: publisher_not_trusted` by design; a real publisher trust
  bundle is future work.
- Family B/C are at-least-once with advisory locks; no exactly-once, no process supervision,
  no file-write interception, no attestation.
- Pull latency ≥ one poll interval; push presence dies with the adapter process.
- `@peepsick/usb-mesh` subpath exports (`/adapter`, `/manifest`, `/testing`) are not
  published to npm yet; the SDK ships from the package index.
- SDK unit tests use an in-memory transport for contract checks; they are never cited as
  family evidence (labelled contract-only).

## 6. Verdict

**Phase 6 gate: PASS (4/4 families, evidence-backed).** Release gates hold: no skipped tests,
all suites block merge, CI green on three OSes, no unbacked `supported` claim. Capability
parity is explicitly **not** claimed.

Next: Phase 7 (distributed/multi-machine) is planned only — see `phase-7-plan.md`; no
implementation starts before approval.
