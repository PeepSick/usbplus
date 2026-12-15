#!/usr/bin/env node
/**
 * Turn a federation soak metrics JSON into an evidence-oriented trend summary.
 * Read-only: it does not start or stop any soak process.
 */
import fs from "node:fs";
import path from "node:path";

function arg(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 && process.argv[index + 1] !== undefined ? process.argv[index + 1] : fallback;
}
const input = path.resolve(arg("input", ""));
const output = path.resolve(arg("out", ""));
const commit = arg("commit", null);
if (!input || !output) {
  process.stderr.write("usage: analyze-federation-soak.mjs --input SOAK.json --out SUMMARY.json [--commit SHA]\n");
  process.exit(2);
}
const metrics = JSON.parse(fs.readFileSync(input, "utf8"));
const samples = Array.isArray(metrics.samples) ? metrics.samples : [];
function numbers(key) {
  return samples.map((sample) => sample[key]).filter((value) => typeof value === "number" && Number.isFinite(value));
}
function stats(values) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const pct = (p) => sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p))];
  return {
    count: values.length,
    first: values[0],
    last: values[values.length - 1],
    min: sorted[0],
    max: sorted[sorted.length - 1],
    avg: Math.round(values.reduce((sum, value) => sum + value, 0) / values.length),
    p50: pct(0.5),
    p95: pct(0.95),
    p99: pct(0.99),
  };
}
function latency(values) {
  if (!Array.isArray(values) || values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const pct = (p) => sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p))];
  return {
    count: values.length,
    p50: pct(0.5),
    p95: pct(0.95),
    p99: pct(0.99),
    max: sorted[sorted.length - 1],
    avg: Math.round(values.reduce((sum, value) => sum + value, 0) / values.length),
  };
}
const rss = numbers("process_rss_bytes");
const relayRss = numbers("relay_rss_bytes");
const disk = numbers("disk_bytes");
const relayQueue = numbers("relay_queue");
const outboundQueue = numbers("outbound_queued_a");
const relayFds = numbers("relay_fds");
const replicaB = numbers("replica_b_events");
const replicaC = numbers("replica_c_events");
const connectedSamples = samples.filter((sample) => {
  const values = Object.values(sample.connected ?? {});
  return values.length > 0 && values.every(Boolean);
}).length;
const summary = {
  schema: "usb-mesh-federation-soak-evidence/v1",
  tested_commit: commit,
  label: metrics.label,
  topology: metrics.topology,
  protocol_version: metrics.protocol_version,
  started_at: metrics.started_at,
  finished_at: metrics.finished_at,
  completed_duration: metrics.completed_duration,
  planned_duration_ms: metrics.planned_duration_ms,
  interval_ms: metrics.interval_ms,
  run: {
    iterations: metrics.iterations,
    events_replicated: metrics.events_replicated,
    locks_attempted: metrics.locks_attempted,
    locks_acquired: metrics.locks_acquired,
    lock_conflicts: metrics.lock_conflicts,
    tasks_completed: metrics.tasks_completed,
    restarts: metrics.restarts,
    errors: metrics.errors,
  },
  samples: samples.length,
  connected_all_samples: connectedSamples,
  trends: {
    process_rss_bytes: stats(rss),
    relay_rss_bytes: stats(relayRss),
    disk_bytes: stats(disk),
    relay_queue: stats(relayQueue),
    outbound_queued_a: stats(outboundQueue),
    relay_fds: stats(relayFds),
    replica_b_events: stats(replicaB),
    replica_c_events: stats(replicaC),
  },
  latency_ms: {
    lock: latency(metrics.latencies_ms?.lock),
    task: latency(metrics.latencies_ms?.task),
    replication: latency(metrics.latencies_ms?.replication),
  },
  notes: [
    "Same-host loopback soak; this is durability/soak evidence, not physical multi-machine qualification.",
    "RSS/disk growth includes retained replication events and bounded ledger state; inspect trends across the 24h run before calling a leak.",
    "No old-commit soak result is counted as PASS for a newer product commit.",
  ],
};
fs.mkdirSync(path.dirname(output), { recursive: true });
fs.writeFileSync(output, `${JSON.stringify(summary, null, 2)}\n`);
process.stdout.write(`soak analysis: ${output}\n`);
