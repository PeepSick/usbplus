# Phase 7.4.4 — real multi-machine qualification runbook

Status: **PASS** on the independent Windows + Mac Mini + Linux VPS hosts for
`8a9c86c` and for the C candidate `be81aff`. The multi-machine gate is PASS only
because bundles produced on three independent hosts validate via
`validateFederationQualification`; see section 5. This does not approve a final
release.

Same-host loopback (`check-federation-7.2.mjs` / `7.3`) and CI are **not**
physical multi-machine evidence. Containers on one host are a separate class
and also are not physical/independent-host evidence.

## 1. Required topology

| Role | Minimum | Notes |
|---|---|---|
| Node host A | Windows (physical or independent VM/host) | Windows 10/11 or Server; distinct host fingerprint |
| Node host B | macOS (physical or independent VM/host) | distinct host fingerprint |
| Node host C | Linux (physical or independent VM/host) | distinct host fingerprint; may host the relay only if clearly documented |
| Relay host | separate self-hosted WSS relay or a documented fourth host | TLS 1.3 certificate; relay key pinned by all nodes |
| Network | non-loopback address per node; relay reachable over WSS | no hosted paid service required |

At least three distinct `host_fingerprint` values and three distinct
`node_id`/node-key fingerprints are required. `classification` must be
`independent_hosts` or `physical_multi_machine`; `same_host_loopback` and
`container_single_host` never pass.

Host fingerprint examples (record only, no secrets):

- Windows: `MachineGuid` (or equivalent stable machine identity)
- macOS: `IOPlatformUUID` / `ioreg` hardware UUID
- Linux: `/etc/machine-id` (or host-specific equivalent)

Never include private keys, tokens, pairing codes, or operator scopes in the
evidence bundle.

### 1.1 Host attestation helper

Use `scripts/federation-host-attestation.mjs --host-id <label> --state-root <dir>`
on each host. It records a stable machine fingerprint, OS/version/arch,
non-loopback IPv4 addresses and the local federation node id/key fingerprint/
workspace/relay pin. It never outputs private keys, tokens, pairing codes or
message payloads. Attestation files are raw inputs for the final bundle, not a
substitute for the runtime scenarios.

### 1.2 macOS node setup (observed)

The macOS host needs Node.js and a repository checkout before it can run the
same commands as the other nodes. On the Mac Mini used for this qualification:

- SSH: `peepsick@<mac-lan-address>` with the existing Windows Ed25519 key (port
  22; Remote Login was already enabled and was not changed by the run).
- Node 24.22.2 arm64 official tarball was unpacked to `~/usbplus-qual/node`;
  npm must run with that bin directory on `PATH` because its shebang uses
  `/usr/bin/env node`.
- Repository checkout: `~/usbplus-qual/usbplus` (main, then the qualified
  commit). Build with `node node_modules/typescript/bin/tsc -p
  packages/mesh/tsconfig.json` and the relay project.
- State root used for the smoke run: `~/usbplus-qual/state/mac`.

Use placeholders in committed docs/commands; record the actual host address and
fingerprint only in the final evidence bundle (never a private key or token).

## 2. Scenario matrix (all required)

| ID | Scenario | Required observation |
|---|---|---|
| `identity-pairing-revocation` | Each Windows/macOS/Linux node initializes, pairs to the workspace authority, and an operator revocation is observed | node ids/fingerprints, pairing records, revocation state, live connection termination |
| `direct-e2e` | A DIRECT message from one host to another over WSS | relay capture contains ciphertext/no plaintext; intended recipient decrypts; wrong recipient/key fails |
| `replicated-events-receipts` | Events replicated between hosts with destination receipts | origin sequence/chain, destination receipt vs relay receipt distinction, no duplicate event ids |
| `concurrent-lock` | Two hosts concurrently acquire the same canonical WRITE lock | one winner, one `federation_lock_conflict`, winner named, fence monotonic |
| `distributed-task` | Task assign → claim → acknowledge/progress → complete across hosts | attempt id/claim fence, states, local execution policy, no duplicate completion |
| `partition-reconnect-revocation` | Asymmetric partition then reconnect; operator revoke of a holder | lease expiry/new higher fence, stale renew refusal, reconnect sync, revoked node gets no content and loses lease |
| `restart-continuity` | Restart node, relay and authority | node identity, cursor, receipt chain, fence/epoch continuity across restarts |
| `authority-bootstrap-checkpoint` | Fresh client bootstraps with an operator-signed checkpoint | no checkpoint -> `federation_authority_bootstrap_required`; valid checkpoint -> pinned high-water |

Each scenario result must include `status: "PASS"`, `runtime_observed: true`, an
`observed_at` timestamp, a summary, and non-empty `evidence_refs` with hashes or
artifact paths. A skipped/FAIL/NOT_RUN scenario makes the gate NOT_RUN.

## 3. Execution outline

The operator runs the normal node/relay commands on each host:

```bash
# On the relay host
node packages/mesh-relay/bin/usb-mesh-relay.mjs \
  --port 8787 --host <non-loopback-ip> \
  --tls-cert relay.crt.pem --tls-key relay.key.pem --state ./relay-state

# On each node host (replace ids/paths)
usb-mesh federation init --root <state> --workspace ws_... \
  --relay wss://<relay-host>:8787 --relay-key usb-mesh-relay:...
usb-mesh federation operator-init --root <state>
usb-mesh federation pair --root <state> --workspace ws_... --peer <authority-node-id>
usb-mesh federation up --root <state> --tls-ca <relay-ca.pem>
```

Pairing/approval, authority designation, checkpoint distribution and the
workspace operator actions follow the 7.1/7.3/7.4.1 procedures. Use one
designated authority node (for example the Linux host) and copy the signed
designation/checkpoint to the other hosts. Keep operator keys off shared media
and never put them in evidence.

Run the scenario commands from the existing federation checks (or a per-host
driver derived from them) and collect:

- node status/runtime snapshots (ids, states, no keys/tokens);
- relay structured logs (routing metadata only) and queue/revocation state;
- destination/relay receipt records and hashes;
- authority ledger snapshot/fence/epoch and checkpoint hash;
- E2E ciphertext capture and local decrypt proof;
- host attestations with the fields in section 4.

If a scenario needs a destructive action, use a disposable workspace/state
root. Do not reuse production operator/node keys for qualification.

### 3.1 Automated independent-host controller

`scripts/run-federation-7.4-multimachine.mjs` drives
`scripts/federation-qualification-agent.mjs` workers on the three hosts through
a local (non-committed) host config. The controller verifies every checkout is
the recorded `expected_commit`, builds the mesh/relay packages on each host,
starts the real WSS relay, initializes fresh state, pairs through the relay,
distributes the operator designation/checkpoint, runs all eight required
scenarios, and writes an evidence bundle with checksums. The authority/node
protocol handlers run in the long-lived worker processes using the production
federation runtime; the relay is a real WSS process on the Linux host. The test
worker is placed untracked beside each checked-out release-candidate commit so
the protocol code under test remains exactly that commit.

Example host config (local, contains no private key material):

```json
{
  "workspace": "ws_01J0000000000000000000000C",
  "run_id": "20261215",
  "expected_commit": "<final release-candidate git sha>",
  "relay": {
    "kind": "ssh", "host": "linux",
    "publicHost": "<vps-public-ip>", "bindHost": "<vps-public-ip>", "port": 443,
    "certificate": "<controller-local CA cert>",
    "certPath": "<remote relay cert>", "keyPath": "<remote relay key>",
    "stateDir": "<remote run state>/relay"
  },
  "roles": { "windows": "win", "macos": "mac", "linux": "linux", "e2e": "win", "bootstrap": "mac" },
  "hosts": {
    "win":  { "kind": "local", "repoPath": "C:\\\\worktree", "nodePath": "C:\\\\Program Files\\\\nodejs\\\\node.exe", "stateBase": "C:\\\\qual-state", "address": "192.168.1.246" },
    "mac":  { "kind": "ssh", "target": "user@mac", "sshKey": "C:\\\\Users\\\\...\\\\.ssh\\\\id_ed25519", "repoPath": "/Users/user/repo", "nodePath": "/Users/user/node/bin/node", "stateBase": "/Users/user/qual-state" },
    "linux": { "kind": "ssh", "target": "vps", "repoPath": "/tmp/qualified-repo", "nodePath": "node", "stateBase": "/tmp/qual-state" }
  }
}
```

Run:

```bash
node scripts/run-federation-7.4-multimachine.mjs --config <local-hosts.json> \
  --out evidence/federation/<date>-7.4-multimachine
```

The controller refuses port conflicts (without changing firewall/TLS/convenience
services), refuses non-`wss://` relay URLs, fails a scenario on the first
unmet assertion, and only writes a passing `evidence.json`/`checksums.json`
bundle when `validateFederationQualification` returns PASS. `--setup-only`
runs preflight/attestation/pairing/designation setup for a smoke test.
`--skip-build` is only for a previously built checkout.

## 4. Evidence bundle format

```json
{
  "schema": "usb-mesh-federation-qualification/v1",
  "generated_at": "2026-...Z",
  "evidence_kind": "runtime_observed",
  "fixture": false,
  "classification": "independent_hosts",
  "hosts": [
    {
      "host_id": "win-node-1",
      "host_fingerprint": "<stable machine id>",
      "os": "windows",
      "os_version": "...",
      "arch": "x64",
      "non_loopback_address": "192.0.2.10",
      "node_id": "usb-mesh-node:...",
      "node_key_fingerprint": "<fingerprint>"
    }
  ],
  "relay": {
    "relay_url": "wss://relay.example.test:8787",
    "relay_host_id": "relay-host-1",
    "relay_host_fingerprint": "<stable machine id>"
  },
  "scenarios": [
    {
      "id": "identity-pairing-revocation",
      "status": "PASS",
      "runtime_observed": true,
      "observed_at": "2026-...Z",
      "summary": "what was observed (no secrets)",
      "evidence_refs": ["artifacts/<hash-or-path>"]
    }
  ],
  "secrets": {
    "private_keys_in_bundle": false,
    "tokens_in_bundle": false,
    "pairing_codes_in_bundle": false
  },
  "collected_by": "operator/host label"
}
```

Validate with:

```js
const { validateFederationQualification } = await import("./packages/mesh/dist/index.js");
// `evidence` must be the real collected bundle; allowFixture is for tests only.
const result = validateFederationQualification(evidence);
```

The validator returns PASS only when:

- classification is `independent_hosts` or `physical_multi_machine`;
- at least three distinct host fingerprints/node ids, with Windows/Linux/macOS;
- every node address and the relay URL are non-loopback and the relay URL is wss://;
- every required scenario is PASS, runtime-observed and has evidence refs;
- all secret flags are false and provenance fields exist;
- the bundle is not marked fixture (fixture acceptance exists only for unit tests).

## 5. Current status

**PASS on release-candidate product commit `8a9c86c`.** The automated
independent-host bundle is at
`evidence/federation/2026-12-15-7.4-multimachine/` and was produced from the
Windows PC (Windows 11, x64), Mac Mini (macOS arm64, host fingerprint
`F8D9A610-026D-52C3-9513-4E2732EB08DD`) and Linux VPS, over the real WSS relay
`wss://62.83.78.83:443`. The validator returns `gate: PASS`,
`classification: independent_hosts`, `physical_multi_machine: true`; all eight
required scenarios are `runtime_observed` PASS. The bundle carries host
attestations, relay-start/preflight data, authority designation/checkpoint and
ledger metadata, replication receipts, E2E ciphertext capture, scenario
assertions, checksums and a README. No private keys, pairing codes, operator
tokens or E2E plaintext are present (evidence secret scan clean).

Before relay start the public 443 check saw only the unrelated
`10.66.0.2:443` listener; the temporary relay bound `62.83.78.83:443` with the
existing test certificate. No production service, reverse proxy, firewall or TLS
configuration was changed. Qualification worker/relay processes were stopped
after the run. The first attempt failed before qualification because the Mac was
unreachable; the later run completed after Mac access was restored.

**C-candidate rerun (2026-12-18, commit `be81aff`).** A second independent-host
run used the same Windows PC, Mac Mini and Linux VPS. It produced
`evidence/federation/2026-12-18-7.4-multimachine/`; the validator returns PASS,
classification `independent_hosts`, physical_multi_machine true. All eight
required scenarios remain runtime-observed PASS, and the new
`coordination-e2e-relay-confidentiality` scenario is also PASS: the real relay
handled a protected coordination success and an authority-offline error path
with a random marker, retained no marker in logs/durable state, and a
`SIGUSR2` relay heap snapshot (7,524,553 bytes) contained no marker. The fresh
test relay certificate had SAN IP `62.83.78.83`; the 443 preflight still saw only
the unrelated `10.66.0.2:443` listener and no production/reverse-proxy/firewall
or TLS configuration was changed. Temporary relay/worker processes were stopped.

The final C-candidate 1h+24h soak completed on `be81aff` at
`evidence/federation/2026-12-18-7.4-soak-c/` (0 errors; instrumented memory
results in `phase-7.4-soak-memory-analysis.md`). The earlier `8a9c86c` D and
soak bundles are preserved and are not counted for `be81aff`.

Remaining release conditions are the separate human release approval and final
owner review of the qualification PRs. This qualification PASS is not a final
federation release approval.

## 6. Authority-node self-request / local dispatch evaluation

The authority node does not get a silent local bypass. When the designated
authority also issues a coordination request (from its own daemon or CLI), it
uses the same local `CoordinationAuthority.handleRequest` path as a remote
request: request shape, freshness, `request_seq` high-water, requester
signature/key resolution, and operator authorization (where the action requires
it) are checked before a mutation. The resulting response is signed by the
authority and goes through the same client-side response/rollback verification
and high-water acceptance path. The only difference is transport: it does not
loop through the relay. The request is not treated as pre-authorized merely
because the caller is the authority node.

The 2026-12-15 independent-host run exercised this path: the authority's own
local coordinator created and assigned the task, while the macOS host claimed,
acknowledged, progressed and completed it with attempt fencing
(`scenario-distributed-task.json`, final state `COMPLETED`). That is runtime
evidence, not just code inspection; all required remote-host scenarios were
also run, and a local self-request was never substituted for them. Assignment
remains not local execution permission, and the authority self-request did not
bypass owner/attempt/fence checks.
