# Federation versioning, compatibility and RFC/change process

## 1. Protocol version identifiers

| Surface | Current identifier | Change rule |
|---|---|---|
| Federation wire/signing | `usb-mesh-federation/v1` | exact-match; signed payload changes require a new protocol version |
| Relay wire | `usb-mesh-relay/v1` | exact-match; relay frame shape changes require a relay wire version change |
| Batch schema | `usb-mesh-federation-batch/v1` | versioned separately; signature covers all fields |
| Coordination request/response | `usb-mesh-coordination-request/v1`, `usb-mesh-coordination-response/v1` | signed payload changes require new schema/protocol version |
| Checkpoint | `usb-mesh-coordination-checkpoint/v1` | operator-signed; new fields require version bump |
| Enforcement registry | `usb-mesh-coordination-enforcement/v1` | operator-signed; new fields require version bump |
| E2E envelope | `usb-mesh-federation-e2e/v1` | cryptographic/AAD changes require version bump |
| Test vectors | `usb-mesh-federation-test-vectors/v1` | generator rewrite must preserve determinism or bump vector schema |

Implementations MUST reject unknown versions (`federation_version_unsupported`
/ `relay.version_unsupported`). Falling back to a lower version is forbidden
unless a future version explicitly defines a negotiation mechanism.

## 2. Backward-compatibility policy

- **v1 is exact-match.** Additive fields in signed payloads are NOT backward
  compatible: existing signatures do not cover them and canonical bytes change.
  Any signed wire change requires `v2` (or a new schema version).
- New optional behavior that does not change signed bytes (for example a local
  operator tool) may land within v1 without a wire change, but MUST NOT weaken
  validation.
- Removing/renaming fields or changing canonicalization/signature algorithms is
  a breaking change and requires a new version and migration guide.
- The relay may reject old clients; it MUST NOT silently reinterpret a v1 frame
  under different semantics. New protocols MUST be versioned and independently
  pinned.
- A new version MUST ship with test vectors, conformance updates, threat-model
  updates, rollback/upgrade notes and cross-version tests where compatibility is
  claimed.
- Known v1 limitations (no coordination payload E2E, no automatic authority
  failover, no global order/exactly-once) are explicit; they are not silently
  fixed by compatible extensions. Node-key and authority rotation are now
  implemented as compatible v1 extensions; mixed-version authorization remains
  fail-closed and requires qualification.

## 3. Change categories

| Category | Examples | Requirements |
|---|---|---|
| Editorial | typo, clearer wording | docs PR; no wire/version change |
| Operational | recovery runbook, evidence validator | tests/runbook; no signed-wire change |
| Security hardening | stricter validation, fail-closed state handling, key/revocation policy | threat model + adversarial tests + release note |
| Wire additive (breaking for signatures) | new signed field | new protocol/schema version; vectors; conformance |
| Cryptographic | algorithm/key-wrap/AAD change | new version; vetted construction; test vectors; review |
| Capability/feature | new resource adapter, task transition | protocol/version as needed; tests; explicit claim boundaries |

## 4. RFC / change proposal process

A proposal is a markdown file under an agreed `docs/agent-mesh/federation/rfcs/`
directory (future) or a PR with the template below. It must be reviewable
without reading prior conversation.

Required sections:

1. **Summary** — one paragraph.
2. **Motivation** — failure/attack or interoperability need.
3. **Specification delta** — signed fields, frames, schemas, versions, error
   codes; normative MUST/SHOULD/MAY language.
4. **Threat model delta** — new actors, trust assumptions, attacks and
   mitigations; explicit non-goals.
5. **Compatibility** — old/new node/relay behavior, migration, rollback.
6. **Test plan** — adversarial cases, vectors, cross-version and (if claimed)
   independent-host qualification.
7. **Operational impact** — keys, state, CLI, operator actions, storage growth.
8. **Residual risks** — including what cannot be detected without external
   trust.
9. **Alternatives considered**.
10. **Security review** — reviewer(s), findings and resolution.

Proposal states: `draft` → `review` → `accepted` / `rejected` / `withdrawn` →
`implemented` / `superseded`. A protocol-changing proposal must be accepted
before code is merged; security-critical changes require an independent review
and green 3-OS CI + CodeQL. A proposal may be withdrawn at any time.

## 5. Release and deprecation

- Final federation releases require separate approval. A green PR is not a
  release approval.
- Deprecations require an announced version, replacement path and removal
  version. No silent deprecation of a security check.
- Changelog and public specification must be updated in the same change as the
  implementation.
- Incident-driven emergency changes still require tests/vectors and a written
  follow-up if full review was deferred.

## 6. Security disclosure

See [security-disclosure.md](security-disclosure.md). Do not open a public
issue for a vulnerability; follow coordinated disclosure.
