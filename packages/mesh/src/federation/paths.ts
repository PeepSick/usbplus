/**
 * Filesystem layout for node federation state (7.1).
 *
 * Everything lives under `<state>/federation/`: `node.key` (0600), `state.json`
 * (0600, atomic), `runtime.json` (0600, daemon presence) and `state.lock` (a
 * cross-process guard for read-modify-write). Nothing here is shared with the
 * local `usb-mesh` store, so removing `packages/mesh`/federation leaves local
 * mode untouched (D11).
 */
import path from "node:path";
import { ensureDir0700 } from "../store/fsutil.js";

export function federationDir(stateRoot: string): string {
  return path.join(stateRoot, "federation");
}

export function nodeKeyPath(stateRoot: string): string {
  return path.join(federationDir(stateRoot), "node.key");
}

/** Operator identity key: distinct from the node key (7.1 hardening). */
export function operatorKeyPath(stateRoot: string): string {
  return path.join(federationDir(stateRoot), "operator.key");
}

export function federationStatePath(stateRoot: string): string {
  return path.join(federationDir(stateRoot), "state.json");
}

export function federationRuntimePath(stateRoot: string): string {
  return path.join(federationDir(stateRoot), "runtime.json");
}

export function federationLockPath(stateRoot: string): string {
  return path.join(federationDir(stateRoot), "state.lock");
}

export function ensureFederationDir(stateRoot: string): string {
  const dir = federationDir(stateRoot);
  ensureDir0700(dir);
  return dir;
}
