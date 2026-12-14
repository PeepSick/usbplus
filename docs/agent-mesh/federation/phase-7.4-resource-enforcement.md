# Phase 7.4.2 — advisory vs enforced resource fencing

Status: **implemented as an independent PR; Phase 7.4 continues.**

This note defines the protocol/API distinction between advisory locks and
enforced locks, the operator enforcement registry, the resource-adapter
contract, the reference fenced KV adapter, and the filesystem alias analysis.
It does **not** claim that arbitrary filesystem or process operations are
protected.

## 1. The distinction

A coordination grant has:

```json
{
  "enforcement": "advisory",
  "fence": 7,
  "lease_generation": 7,
  "enforcement_adapter_id": null,
  "enforcement_contract_version": null,
  "enforcement_identity": null,
  "token_signature": "..."
}
```

- **advisory (default):** the authority serializes grants and rejects stale
  renew/acquire/claim in the mesh, but no component checks the fence at the
  actual resource mutation. Existing 7.3 resources stay advisory.
- **enforced:** the authority only issues this label when the canonical
  resource is in an **operator-signed enforcement registry** and the caller's
  requested adapter id, contract version and canonical identity match that
  entry exactly. The adapter must verify the signed fence token at the real
  mutation point.

The authority refuses an enforced request with `federation_fence_unenforceable`
when no registry entry matches, the registry is invalid/unpinned, or the
authority has no enforcement policy. It never silently downgrades an enforced
request to advisory.

The grant now carries a `token_signature` made by the authority node key over
the stable grant/fence fields (`fencingTokenSigningPayload`). An adapter verifies
that signature with its configured authority public key before checking the
monotonic fence; a caller cannot fabricate a higher fence token.

## 2. Operator enforcement registry

`usb-mesh-coordination-enforcement/v1` is an Ed25519 operator-signed registry:

```json
{
  "schema": "usb-mesh-coordination-enforcement/v1",
  "workspace_id": "ws_...",
  "authority_node_id": "usb-mesh-node:...",
  "entries": [
    {
      "canonical_resource_id": "custom:kv/reference",
      "adapter_id": "usb-mesh-kv-fence/v1",
      "contract_version": "usb-mesh-resource-adapter/v1",
      "canonical_identity": "kv:<sha256(canonical resource id)>"
    }
  ],
  "issued_at": "...",
  "nonce": "...",
  "operator_id": "usb-mesh-operator:...",
  "operator_public_key": "...",
  "signature": "..."
}
```

The registry is installed as
`<state>/federation/coordination/enforcement.json` on the designated authority
node. The authority verifies the operator signature against its own/pinned
operator keys. The relay never supplies, stores or validates this file.
Library helpers: `createCoordinationEnforcementRegistry`,
`verifyCoordinationEnforcementRegistry`, `coordinationEnforcementVerifier`,
`createEnforcementRegistryForAdapter`. Operator CLI:
`usb mesh federation enforcement set --resource custom:... --adapter ID
--contract ID --identity ID [--out FILE]` signs/merges the registry locally;
copy `enforcement.json` to the authority node and restart its federation daemon.

The registry is a trust declaration by the operator, not proof that a client
actually uses the adapter. A non-cooperating client can still write a resource
directly; enforcement applies to mutations made through the adapter contract.
That limitation is the same as advisory fencing for arbitrary external writers.

## 3. Resource adapter contract

Contract version: `usb-mesh-resource-adapter/v1`.

An adapter implements:

```ts
interface ResourceEnforcementAdapter {
  readonly adapterId: string;
  readonly contractVersion: string;
  classify(resourceId: string): {
    adapter_id: string;
    contract_version: string;
    canonical_resource_id: string | null;
    canonical_identity: string | null;
    enforcement: "enforced" | "advisory" | "unsupported";
    reasons: string[];
  };
  mutate(input: {
    token: CoordinationLockRecord;        // signed authority grant
    operation: { kind: "write"; value: unknown };
  }): Promise<{
    ok: true;
    adapter_id: string;
    resource_id: string;
    mutation_id: string;
    fence: number;
    bytes: number;
  }>;
}
```

`classify` must not return `enforced` for a resource whose canonical identity
the adapter cannot establish. `mutate` must:

1. verify the authority signature, workspace/authority/resource/adapter/contract
   binding and the token fence;
2. serialize the fence check and the actual mutation with a per-resource lock;
3. persist the new fence high-water **before** mutating;
4. reject a token lower than the persisted fence with
   `federation_fence_stale`;
5. fail closed on a corrupt fence/value state or a stale mutation lock;
6. never present itself as protecting resources outside its classification.

## 4. Reference adapter: fenced KV (`custom:` resources)

`FencedKvAdapter` (`usb-mesh-kv-fence/v1`) supports only
`CUSTOM_RESOURCE` ids such as `custom:kv/reference`. It hashes the canonical
resource id into a private adapter directory, so this namespace has no path
alias ambiguity. Its data directory contains per resource:

- `fence.json` — highest observed signed fence and lock id;
- `value.json` — the actual mutated value (the real mutation);
- `mutation.lock` — exclusive lock serializing fence-check + mutation.

Mutation sequence:

1. verify the signed token and classification;
2. acquire `mutation.lock` exclusively (`wx`), with a bounded wait;
3. read `fence.json`; reject if `token.fence < persisted`; persist a higher
   fence atomically (fsync + rename) before writing the value;
4. atomically write `value.json` (temp + fsync + rename);
5. release the lock.

If the process crashes after the fence update but before the value write, the
old token is already stale; if it crashes while holding the lock, the next
mutation fails closed (`federation_enforcement_unavailable`) until the operator
removes the stale lock. There is no automatic lock breaking (which would create
a TOCTOU window).

This proves stale-token rejection on a real mutation and demonstrates the
fence-check/mutation serialization. It is a reference implementation, not a
production filesystem adapter.

## 5. Filesystem alias analysis (why file resources stay advisory)

`assessFilesystemEnforcement(root, resourceId)` is a conservative analysis for
`file:`, `directory:` and `worktree:` resources. It walks every component under
the trusted root and records:

- `symlink_target` / `symlink_component:<path>` — any symlink/reparse component;
- `hardlink_count:N` — a file with `nlink > 1`;
- `case_or_short_name_alias` — a path component not present exactly in the
  directory listing (Windows case-insensitive/8.3 or similar alias);
- `different_mount_device` — a target on a different device from the root;
- `mount_or_bind_alias_not_verifiable` — bind/same-device mount aliases are not
  reliably detectable through portable Node APIs;
- `invalid_resource_identity_or_path_traversal_refused` — parser refusal of
  `..`, absolute paths and invalid locators.

The assessment **always returns `enforcement: "advisory"` and
`trustworthy_identity: false`** for filesystem resources. No filesystem
resource is labelled enforced by the reference adapter. This is intentional:
symlinks, hardlinks, case-insensitive filesystems, Windows 8.3 names, bind
mounts and mount aliases cannot all be resolved to one trustworthy cross-platform
identity with the available APIs, and a false `enforced` label would be worse
than an honest advisory one.

A future filesystem adapter could offer enforced mode for a narrowly scoped,
operator-verified physical identity (for example a single trusted mount with a
platform-specific mount/identity verifier). That is future work and not claimed
here.

## 6. Tests

- New adversarial suite `federation-enforcement`:
  - advisory default vs operator-registered enforced grant;
  - authority refusal without a registry/policy;
  - signed fence token verification and forgery/tamper rejection;
  - stale token rejected at the real KV mutation;
  - concurrent fence 3/4 mutations serialized by the adapter lock; final value
    is fence 4 and stale outcomes are `federation_fence_stale`;
  - busy/stale adapter lock fails closed;
  - filesystem alias assessment reasons for symlink, hardlink, traversal,
    unsupported resource types, case aliases when the filesystem resolves them,
    and the mount/bind limitation.
- `scripts/check-federation-7.3.mjs` now also runs the real relay + authority
  daemon with an operator registry loaded from disk: an enforced grant, a real
  KV mutation, a higher-fence grant and stale-token refusal at the mutation.

## 7. Limits and residual risks

- **No general filesystem/process enforcement claim.** All file/directory/
  worktree resources remain advisory. Only the reference KV adapter is
  demonstrated as enforced.
- Non-cooperating writers can bypass any adapter; the mesh does not intercept
  direct writes. Enforced means the adapter's mutation path checks a signed
  fence.
- The registry is an operator trust declaration; a compromised operator or
  adapter key can undermine enforcement.
- A released/expired token remains usable by the adapter until a higher fence
  is observed at the adapter; fencing protects against an older token after a
  newer holder advances the fence, not against a validly signed former holder
  before any newer mutation. Revocation by operator/adapter expiry is a future
  hardening enhancement.
- The adapter's lock is fail-closed on crash/stale lock; manual operator cleanup
  is required and is not automatically safe.
- Filesystem alias analysis is not a complete physical identity resolver;
  bind/same-device mount aliases remain unverifiable and are explicitly
  advisory.
- Same-host loopback evidence is not physical multi-machine validation; no
  final release approval.
