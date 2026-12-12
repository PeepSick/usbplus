# ADR-0002 — Persistence: a `MeshStore` interface with an append-only JSONL `FileStore`

**Status:** Proposed
**Date:** 2026-12-13
**Decision record:** D2 of [`../design-brief.md`](../design-brief.md)

## Context

The mesh must keep agents and presence, messages and delivery state, resource leases, tasks,
decisions and an audit trail. The constraints come from the repo:

- `packages/cli` declares `node >= 18` and the production host is recorded at Node 20; a
  native module (SQLite, RocksDB) adds install friction and a rebuild per platform.
- CI runs every offline suite on Ubuntu, macOS and Windows (`ci.yml`, `cli` job), so the
  store must behave identically on three filesystems.
- The catalog's Postgres is a deployed server with three tables and is not present on a
  developer machine doing local coordination (D8).
- D7 makes the event log the source of truth and snapshots derived, so replay is a
  first-class operation, not a recovery trick.

## Decision

`MeshStore` is an **interface**; the default implementation is `FileStore`:

- one append-only `events.jsonl` per workspace, one record per line, `fsync` on append;
- periodic materialized `snapshot-<seq>.json` with a recorded hash, plus per-entity index files
  under `~/.usb-mesh/<workspace-id>/`;
- replay applies the log past the snapshot's `seq`; a torn final line is discarded and
  reported, never interpreted;
- a `schema` version per record with forward-only migrations; directory `0700`, files `0600`.

No SQLite. A `PostgresStore` (Drizzle, as the catalog app uses) is the documented second
backend for the distributed phase. Nothing in the runtime may assume file paths: `store/` is
the only module that knows the directory, so a backend is a constructor argument. The
relational model lives in [`../schema.md`](../schema.md) and maps one-to-one to the JSONL
collections.

## Consequences

- Replay, audit and "what happened" queries are native; a corrupted snapshot is discardable.
- Single writer only: the daemon serializes appends; a second process on the same workspace
  is unsupported.
- Cross-entity invariants (lease vs task vs agent state) are enforced in the runtime, not by
  a transaction, so replay must be deterministic.
- A full disk degrades to read-only (`store_full`) rather than acknowledging unwritten state;
  a corrupt mid-log line refuses startup and repair is an explicit operator command.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| SQLite (`better-sqlite3` / `node:sqlite`) | Native build or Node 22-only API; conflicts with Node 18 support and three-OS CI |
| Postgres now | Requires a server for local coordination; breaks the offline/local-first default (D8) |
| Snapshot-only JSON | No replay, no audit chain, no ordering evidence — contradicts D7 |

## Links

- [`../design-brief.md`](../design-brief.md) — D2, D7, D8
- [`../architecture.md`](../architecture.md) — §5 topology, §6 failure modes
- [`../../../src/db/schema.ts`](../../../src/db/schema.ts) — the Drizzle precedent for the second backend
