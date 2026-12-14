# Phase 7.1 federation hardening evidence — 2026-12-14

Scope: **additive security hardening on the merged 7.1 relay/federation** —
operator identity separation, operator-signed revocation, local-only distrust,
durable revocation generation high-water marks, minimal health, and Windows/POSIX
key permissions. **Event replication (7.2) and cross-node locks/tasks (7.3) are
not implemented and nothing here claims them.**

## Topology (read this first)

Real `usb-mesh-relay` and real `usb mesh federation` node daemon processes on
**one host over loopback** (`127.0.0.1`, TLS 1.3). This is **NOT physical
multi-machine validation**; that requires two hosts and is recorded separately.

- environment: Windows_NT 10.0.26300 (x64), Node v24.15.0
- operator identity: separate Ed25519 key file, distinct public key from the node key
- revocation: operator-signed scope enforced by the relay; node-key-only attempts refused
- distrust: local-only (no broadcast; peer membership untouched)
- generation: durable per-workspace high-water mark; rollback after restart fails closed
- health: `GET /health` and `relay.health` expose only `{ok, status, protocol_version}`
- key permissions: Windows owner-only ACL verified with icacls; weakly-ACL'd key refused

## Privacy

No private key, operator private key, pairing token or token hash is present. The
TLS fixture under `packages/mesh/tests/fixtures/tls` is committed test-only and
protects nothing. No node ids, workspace ids or counts are recorded here.

`checksums.json` carries SHA-256 over `evidence.json` and this file.

Run: `node scripts/check-federation-7.1-hardening.mjs --evidence evidence/federation/2026-12-14-hardening`
