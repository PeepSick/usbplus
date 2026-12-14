#!/usr/bin/env node
/**
 * `usb-mesh-relay` — standalone self-hosted WSS relay (phase 7.1).
 *
 * Usage:
 *   usb-mesh-relay --port 8787 --tls-cert relay.crt.pem --tls-key relay.key.pem \
 *                  --state DIR [--pairing-ttl-ms N] [--host 127.0.0.1] \
 *                  [--tls-client-ca ca.pem] [--max-connections N] \
 *                  [--max-frame-bytes N] [--max-messages-per-minute N] \
 *                  [--idle-timeout-ms N] [--queue-limit N] [--json]
 *
 * TLS 1.3 is mandatory; there is no plaintext mode. The startup line prints the
 * relay id (fingerprint) operators pin on each node with
 * `usb mesh federation init --relay-key`. No key material is printed or logged.
 *
 * The package must be built first: `npx tsc -p packages/mesh-relay/tsconfig.json`.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const USAGE = `usage: usb-mesh-relay --tls-cert FILE --tls-key FILE --state DIR [options]

  --port N                      listen port (default 8787; 0 = ephemeral)
  --host HOST                   bind host (default 127.0.0.1)
  --tls-cert FILE               PEM certificate chain (TLS 1.3 mandatory)
  --tls-key FILE                PEM private key
  --tls-client-ca FILE          require mutual TLS signed by this CA
  --state DIR                   relay state dir (relay key + revoked set)
  --pairing-ttl-ms N            pairing request TTL (max 600000)
  --max-frame-bytes N           max inbound/outbound frame (default 262144)
  --max-connections N           max concurrent sockets (default 64)
  --max-messages-per-minute N   per-connection rate limit (default 240)
  --idle-timeout-ms N           idle socket timeout (default 90000)
  --queue-limit N               bounded outbound queue (default 64)
  --batch-ttl-ms N              store-and-forward batch TTL (default 86400000)
  --max-queue-batches N         total queued batches (default 512)
  --max-queue-batches-per-origin N  queued batches per origin (default 64)
  --max-queue-bytes N           total queued batch bytes (default 33554432)
  --json                        emit one JSON startup object
  --help                        this text

Phase 7.2: store-and-forward event replication is ON. The relay routes signed
batches only between paired nodes, queues bounded/expiring batches for offline
recipients, and issues a RELAY receipt (acceptance/storage only, never delivery
or destination persistence). It cannot read E2E DIRECT content.
`;

function parse(argv) {
  const flags = { rest: [] };
  const valueFlags = new Set([
    "--port", "--host", "--tls-cert", "--tls-key", "--tls-client-ca", "--state",
    "--pairing-ttl-ms", "--max-frame-bytes", "--max-connections",
    "--max-messages-per-minute", "--idle-timeout-ms", "--queue-limit",
    "--batch-ttl-ms", "--max-queue-batches", "--max-queue-batches-per-origin",
    "--max-queue-bytes",
  ]);
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--json") flags.json = true;
    else if (arg === "--help" || arg === "-h") flags.help = true;
    else if (valueFlags.has(arg)) {
      const value = argv[index + 1];
      if (value === undefined) throw new Error(`${arg} needs a value`);
      flags[arg.slice(2)] = value;
      index += 1;
    } else {
      flags.rest.push(arg);
    }
  }
  return flags;
}

function numberFlag(value, name, { allowZero = false } = {}) {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0 || (!allowZero && parsed === 0)) {
    throw new Error(`${name} must be a positive number`);
  }
  return Math.floor(parsed);
}

async function main() {
  let flags;
  try {
    flags = parse(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`usb-mesh-relay: ${error.message}\n`);
    process.exit(2);
  }
  if (flags.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (!flags["tls-cert"] || !flags["tls-key"] || !flags.state) {
    process.stderr.write("usb-mesh-relay: --tls-cert, --tls-key and --state are required\n");
    process.stderr.write(USAGE);
    process.exit(2);
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  const dist = path.join(here, "..", "dist", "index.js");
  if (!fs.existsSync(dist)) {
    process.stderr.write("usb-mesh-relay: packages/mesh-relay is not built: run `npx tsc -p packages/mesh-relay/tsconfig.json`\n");
    process.exit(2);
  }
  const relayModule = await import(pathToFileURL(dist).href);
  let relay;
  try {
    relay = await relayModule.MeshRelay.start({
      port: numberFlag(flags.port, "--port", { allowZero: true }) ?? 8787,
      host: flags.host ?? "127.0.0.1",
      tlsCert: fs.readFileSync(flags["tls-cert"]),
      tlsKey: fs.readFileSync(flags["tls-key"]),
      tlsClientCa: flags["tls-client-ca"] ? fs.readFileSync(flags["tls-client-ca"]) : null,
      stateDir: path.resolve(flags.state),
      pairingTtlMs: numberFlag(flags["pairing-ttl-ms"], "--pairing-ttl-ms"),
      maxFrameBytes: numberFlag(flags["max-frame-bytes"], "--max-frame-bytes"),
      maxConnections: numberFlag(flags["max-connections"], "--max-connections"),
      maxMessagesPerMinute: numberFlag(flags["max-messages-per-minute"], "--max-messages-per-minute"),
      idleTimeoutMs: numberFlag(flags["idle-timeout-ms"], "--idle-timeout-ms"),
      queueLimit: numberFlag(flags["queue-limit"], "--queue-limit"),
      batchTtlMs: numberFlag(flags["batch-ttl-ms"], "--batch-ttl-ms"),
      maxQueueBatches: numberFlag(flags["max-queue-batches"], "--max-queue-batches"),
      maxQueueBatchesPerOrigin: numberFlag(flags["max-queue-batches-per-origin"], "--max-queue-batches-per-origin"),
      maxQueueBytes: numberFlag(flags["max-queue-bytes"], "--max-queue-bytes"),
      log: flags.json ? () => undefined : (entry) => process.stdout.write(`${JSON.stringify(entry)}\n`),
    });
  } catch (error) {
    process.stderr.write(`usb-mesh-relay: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
  const payload = {
    status: "listening",
    relay_id: relay.relay_id,
    url: relay.url,
    port: relay.port,
    host: relay.host,
    tls: "TLSv1.3",
    store_and_forward: "on",
    protocol_version: relayModule.RELAY_PROTOCOL_VERSION,
    pairing_ttl_ms: relay.limits.pairingTtlMs,
  };
  if (flags.json) process.stdout.write(`${JSON.stringify(payload)}\n`);
  else {
    process.stdout.write(
      `usb-mesh-relay listening on ${relay.url} relay_id=${relay.relay_id} tls=TLSv1.3 store-and-forward=on\n`,
    );
  }
  const shutdown = async () => {
    await relay.close();
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

void main();
