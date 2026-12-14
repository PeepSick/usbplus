# Federation phase 7.4 multi-machine qualification — NOT RUN

**Status: NOT RUN. No evidence.json is present and no multi-machine gate is PASS.**

This directory exists only to record that physical/independent-host qualification
has not been performed. It is not a substitute for evidence and must not be
referenced as a passing gate.

Required before a real bundle can be produced:

- a Windows node host, a macOS node host and a Linux node host on distinct,
  non-loopback machines (or independently provisioned hosts) with stable host
  fingerprints;
- a self-hosted WSS relay reachable from all nodes, TLS 1.3, pinned relay key;
- the required scenarios in `docs/agent-mesh/federation/phase-7.4-multimachine-qualification.md`;
- an operator-signed authority designation and checkpoint for the workspace.

Same-host loopback checks (`check-federation-7.2.mjs`, `7.3`) and 3-OS CI are
not physical multi-machine evidence. Containers on one host are a separate
class and are not physical/independent-host evidence either.

The validator (`validateFederationQualification`) accepts only a complete
`independent_hosts` or `physical_multi_machine` bundle; loopback, container,
fixture, secret-containing or incomplete bundles never produce PASS.

This status requires user-provided host access/provisioning. No paid
infrastructure is used.
