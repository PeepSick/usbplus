# Phase 7.1 federation evidence — 2026-12-14

Scope: node identity, self-hosted relay, operator pairing, unpair, revocation and
revocation freshness. **Event replication (7.2) and cross-node locks/tasks (7.3)
are not implemented and no evidence here claims them.**

## Topology (read this first)

Two real `usb mesh federation` node daemon processes and one real
`usb-mesh-relay` process on **one host over loopback** (`127.0.0.1`, TLS 1.3).
This is **NOT physical multi-machine validation**. Real multi-machine evidence
requires two hosts and is recorded separately per the 7.0 plan.

- environment: Windows_NT 10.0.26300 (x64), Node v24.15.0
- relay: `usb-mesh-relay:7LAITRARRKBLFU4MLADYA7EY2A5ONRPX2JZXTCAZPSFO3GYITVLA` (relay id continuity across restart: true)
- node A: `usb-mesh-node:H64QLV2EHHPWC44RZOVWOYIAXNCR6Y72CNHOVMSENJ6SK7VMC3HQ`
- node B: `usb-mesh-node:BXHX4CFXCUYDCSGKYJN457GJOCO3G2LAYZ34B4DXK5AF6PECNEIA`
- pairing: one-time token, TTL 600000 ms, approved on both
  nodes, single-use refusal observed
- revocation: generation 1, live connection
  terminated in 287 ms, revoked
  node refused on reconnect, set persisted across relay restart
- handshake: only SHA-256 hashes of the relay/node nonces are recorded

## Privacy

No private key, pairing token, token hash or message plaintext is present. The
relay's public identity and node public keys are hashes in `evidence.json`; the
TLS fixture under `packages/mesh/tests/fixtures/tls` is committed test-only and
protects nothing.

`checksums.json` carries SHA-256 over `evidence.json` and this file.
