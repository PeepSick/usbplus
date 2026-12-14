# USB Agent Mesh Federation — public specification package

Protocol: `usb-mesh-federation/v1` · Relay wire: `usb-mesh-relay/v1`
Status: **draft public specification derived from the implemented 7.1–7.4 code.**
Phase 8 and final release approval are not included.

This directory is the independent-implementation package. It is deliberately
artifact-oriented, not a new SDK or feature expansion:

| Artifact | Purpose |
|---|---|
| [usb-mesh-federation-v1.md](usb-mesh-federation-v1.md) | Normative wire/behavior specification for `usb-mesh-federation/v1` |
| [conformance.md](conformance.md) | Conformance profile and required tests for independent node/relay/adapter implementations |
| [change-process.md](change-process.md) | Versioning, backward-compatibility policy and RFC/change proposal process |
| [security-disclosure.md](security-disclosure.md) | Security disclosure, triage and vulnerability response procedure |
| [schemas/](schemas/) | Draft 2020-12 JSON Schemas for signed wire objects |
| [vectors/federation-v1-vectors.json](vectors/federation-v1-vectors.json) | Language-independent canonical JSON, Ed25519, batch-chain, coordination and E2E vectors |

Implementation and test-vector regeneration:

```bash
node scripts/generate-federation-vectors.mjs
node scripts/check-federation-vectors.mjs
```

The vectors use **test-only seeds** and are not production credentials. The
generator rewrites the committed JSON; the checker validates canonicalization,
signatures, batch hashing/chaining, coordination request signatures and DIRECT
E2E reproduction/decryption.

## Normative language

MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. The detailed rationale
and threat model remain in the federation documents one directory above; this
package defines the interoperable wire surface.

## Honest limits

- No global ordering, global exactly-once execution or Byzantine consensus is
  specified or claimed.
- The relay is transport only; it is not an identity/policy authority.
- Distributed locks are advisory unless an operator-registered, signed
  resource-adapter binding makes an adapter enforce the fence at mutation.
- Physical multi-machine qualification is not claimed by this package; see
  phase-7.4-multimachine-qualification.md. The multi-machine gate is **NOT_RUN**
  until a real independent-host evidence bundle validates.
