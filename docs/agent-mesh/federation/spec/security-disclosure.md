# Federation security disclosure and vulnerability response

This is the federation-specific procedure complementing the repository
[SECURITY.md](../../../../SECURITY.md).

## 1. Reporting

Do **not** open a public GitHub issue. Email **info@peepsickai.com** with:

- affected component: `@peepsick/usb-mesh`, `@peepsick/usb-mesh-relay`, spec,
  vectors, or evidence validator;
- version/commit, protocol/relay version and profile;
- environment (OS/runtime, single-host loopback, container or independent-host);
- description, preconditions and steps to reproduce;
- observed impact and whether a trust boundary was crossed;
- supporting logs/evidence **with all secrets removed**;
- suggested fix/mitigation if available.

Never send private keys, operator scopes, pairing codes, live tokens, DIRECT
plaintext or unredacted production state. If a secret was exposed, rotate it
according to key-lifecycle.md before sending details.

## 2. Scope

In scope:

- node/operator/agent/authority/relay identity and privilege separation;
- pairing, revocation propagation, generation rollback and stale membership;
- signed batch/grant/receipt/checkpoint/registry forgery, replay, rollback,
  namespace/workspace confusion;
- E2E content/key-wrap/AAD/nonce/key-substitution failures;
- coordination authority/lease/fence/task state machines, checkpoint bootstrap,
  corrupt-state handling, checkpoint chain and revocation;
- relay routing/queue/limit/authority-escalation issues;
- evidence/vector/schema integrity or secret leakage in shipped artifacts;
- local WRITE namespace bypass/downgrade latch issues;
- conformance claims that overstate support or physical qualification.

Out of scope or documented trust assumptions:

- compromise of the operator key (root authority) or a node key without a
  separate protocol flaw;
- same-OS-user/root access to a node's state or process (documented limit);
- third-party agent runtimes or vendor model behavior;
- social engineering;
- attacks requiring a compromised host filesystem/clock as the only cause,
  unless the mitigation promised by the docs fails.

## 3. Response targets

- Acknowledge receipt within **48 hours**.
- Triage/severity/owner within **7 days**.
- For critical issues, work toward a fix/mitigation within **7 days** of
  confirmation where feasible; complex protocol changes may need a coordinated
  longer window.
- We will keep the reporter informed of material status changes.

These are targets, not a guarantee or a paid bug bounty. No legal action will be
taken against good-faith research that follows coordinated disclosure and avoids
privacy/data harm.

## 4. Coordinated disclosure

1. Report received and acknowledged.
2. Maintainer confirms/reproduces and assesses affected versions/classes
   (loopback-only, CI, container, independent-host).
3. Fix and regression/adversarial tests are prepared privately; vectors/spec/
   conformance/changelog updates are coordinated.
4. Fix is released to supported versions; a security advisory may be published.
5. Public disclosure after a fix or agreed coordinated date; reporter may be
   credited or remain anonymous.

Please avoid public disclosure and third-party data access until a fix or
agreed date.

## 5. Evidence handling

- Redact private keys, tokens, pairing codes, operator scopes and DIRECT
  plaintext. Logs should contain routing ids/actions/status only.
- Prefer a short reproducible case over production data.
- If logs include production node/agent ids, state that clearly; do not upload
  a production authority ledger or state directory unless requested and
  sanitized.
- Physical multi-machine evidence must follow the qualification runbook and
  classify loopback/container/independent-host correctly.

## 6. Post-incident expectations

A security fix should add a regression/adversarial test or vector, update the
threat model/limits when relevant, and state residual risk. A fix that only
weakens a test, hides a failed scenario, or silently changes signed wire bytes
is not acceptable.

Current release status: **final federation release is not approved**; do not
describe a green PR, loopback evidence or CI run as final release qualification.
