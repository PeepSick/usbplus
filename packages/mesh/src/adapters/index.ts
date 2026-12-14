/**
 * Agent adapter ecosystem (phase 6). Additive exports only: the phase-1
 * `identity/manifest.ts` verification shape is untouched and keeps its own
 * names, so nothing that imported the mesh before imports this.
 */
export * from "./types.js";
export * from "./manifest.js";
export * from "./registry.js";
export * from "./negotiate.js";
export * from "./sdk/index.js";
