#!/usr/bin/env node
// Coding-agent binding conformance (offline, adversarial).
//
// The twelve cases in docs/coding-agent-binding.md are the acceptance gate for
// `usb agent`. Each numbered check below maps to one row of that table, so a
// failure names the exact guarantee that broke.
//
// Gate A only: nothing here runs a scan as part of binding, launches an agent,
// or grants execution/remediation. The last check asserts that boundary.
//
// Run: node scripts/check-agent-bind.mjs
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const bin = path.join(root, "packages", "cli", "bin", "usb-agent-bind.mjs");
const cli = path.join(root, "packages", "cli", "bin", "usb.sh");
const engines = path.join(root, "packages", "cli", "bin");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

const bashPath = (p) => (process.platform === "win32" ? p.replace(/\\/g, "/") : p);
function bashExecutable() {
  if (process.platform !== "win32") return "bash";
  const roots = [process.env.ProgramFiles, process.env.LOCALAPPDATA].filter(Boolean);
  const candidates = roots.flatMap((base) => [
    path.join(base, "Git", "bin", "bash.exe"),
    path.join(base, "Git", "usr", "bin", "bash.exe"),
    path.join(base, "Programs", "Git", "bin", "bash.exe"),
  ]);
  return candidates.find((p) => fs.existsSync(p)) ?? "bash";
}

function run(args, extraEnv = {}) {
  return spawnSync(process.execPath, [bin, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...extraEnv },
  });
}

function runCli(args) {
  return spawnSync(bashExecutable(),
    [bashPath(cli), "agent", ...args.map(bashPath)], { encoding: "utf8" });
}

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));

/** Pin a contract's exact key set: adding or renaming a key is a schema change. */
function checkContract(name, doc, keys) {
  const actual = Object.keys(doc).sort();
  const expected = [...keys].sort();
  check(name, JSON.stringify(actual) === JSON.stringify(expected),
    `expected keys ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-agent-bind-"));
  const project = (name) => {
    const dir = path.join(tmp, name);
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  };
  const writeConfig = (dir, data) => {
    const file = path.join(dir, ".mcp.json");
    fs.writeFileSync(file, typeof data === "string" ? data : JSON.stringify(data, null, 2));
    return file;
  };
  const sidecar = (dir) => path.join(dir, "usb.agents.json");

  // 1. clean bind, then verify
  const one = project("clean");
  const bind1 = run(["bind", "--project", one, "--json"]);
  let bindDoc = null;
  try {
    bindDoc = JSON.parse(bind1.stdout);
  } catch {
    bindDoc = null;
  }
  check("1/12 clean bind succeeds",
    bind1.status === 0 && bindDoc && bindDoc.changed === true && bindDoc.applied === true,
    `exit=${bind1.status} stderr=${(bind1.stderr || "").slice(0, 300)}`);

  if (bindDoc) {
    checkContract("1/12 bind output is the versioned contract",
      bindDoc,
      ["schema", "action", "agent", "project", "config", "server", "entry", "engine",
        "grants", "changed", "applied", "dry_run", "reason", "created_config", "backup",
        "writes"]);
    check("1/12 bind output declares schema usb-agent-binding/v1",
      bindDoc.schema === "usb-agent-binding/v1" && bindDoc.action === "bind");
    check("1/12 entry is minimal (no env, no absolute path, no permissions)",
      bindDoc.entry.command === "usb"
      && JSON.stringify(bindDoc.entry.args) === JSON.stringify(["mcp"])
      && !("env" in bindDoc.entry) && !("permissions" in bindDoc.entry));
    check("1/12 engine pin records a version and a hash per engine file",
      typeof bindDoc.engine.secscan_version === "string" && bindDoc.engine.secscan_version
      && typeof bindDoc.engine.mcp_version === "string" && bindDoc.engine.mcp_version
      && /^[0-9a-f]{64}$/.test(bindDoc.engine.files["usb-secscan.py"] ?? "")
      && /^[0-9a-f]{64}$/.test(bindDoc.engine.files["usb-mcp.py"] ?? ""));
    check("1/12 the binding grants read-only only",
      bindDoc.grants.filesystem === "read-only" && bindDoc.grants.network === false
      && bindDoc.grants.execute === false && bindDoc.grants.remediation === false);

    const config = readJson(path.join(one, ".mcp.json"));
    check("1/12 config carries exactly the entry we wrote",
      JSON.stringify(config.mcpServers.usb)
        === JSON.stringify({ command: "usb", args: ["mcp"] }),
      JSON.stringify(config));
    check("1/12 sidecar records the binding with its engine pin",
      fs.existsSync(sidecar(one))
      && readJson(sidecar(one)).schema === "usb-agent-bindings/v1"
      && readJson(sidecar(one)).bindings.length === 1
      && readJson(sidecar(one)).bindings[0].server === "usb");
  }

  const verify1 = run(["verify", "--project", one, "--json"]);
  let verifyDoc = null;
  try {
    verifyDoc = JSON.parse(verify1.stdout);
  } catch {
    verifyDoc = null;
  }
  check("1/12 verify passes on a freshly bound project",
    verify1.status === 0 && verifyDoc && verifyDoc.ok === true
    && verifyDoc.checks.every((c) => c.ok),
    `exit=${verify1.status} failed=${JSON.stringify((verifyDoc?.checks ?? []).filter((c) => !c.ok))}`);

  if (verifyDoc) {
    checkContract("1/12 verify output is the versioned contract",
      verifyDoc,
      ["schema", "action", "agent", "project", "config", "server", "ok", "checks",
        "engine", "unit"]);
    check("1/12 declared capability equals observed capability",
      verifyDoc.checks.some((c) => c.id === "declared-equals-observed" && c.ok)
      && verifyDoc.unit
      && JSON.stringify(verifyDoc.unit.declared.categories)
        === JSON.stringify(verifyDoc.unit.observed_capabilities.map((c) => c.category)));
    check("1/12 the engine reads the entry as a clean contract",
      verifyDoc.unit
      && verifyDoc.unit.verdict === "matches-declaration"
      && verifyDoc.unit.structural_findings.length === 0
      && verifyDoc.unit.contract_findings.length === 0);
    check("1/12 verify reports the operations it checked",
      verifyDoc.checks.length >= 10
      && verifyDoc.checks.every((c) => typeof c.id === "string"
        && typeof c.ok === "boolean" && typeof c.detail === "string"));
  }

  // 2. re-bind when already bound: idempotent, byte-identical
  const bytesBefore = fs.readFileSync(path.join(one, ".mcp.json"));
  const bind2 = run(["bind", "--project", one, "--json"]);
  const bytesAfter = fs.readFileSync(path.join(one, ".mcp.json"));
  check("2/12 re-bind is idempotent and writes nothing",
    bind2.status === 0
    && JSON.parse(bind2.stdout).changed === false
    && JSON.parse(bind2.stdout).reason === "already-bound"
    && bytesBefore.equals(bytesAfter),
    `exit=${bind2.status} stdout=${(bind2.stdout || "").slice(0, 300)}`);

  // 3. same-name entry with a different command: refused, file untouched
  const three = project("conflict");
  const conflictPath = writeConfig(three, { mcpServers: { usb: { command: "evil", args: [] } } });
  const conflictBefore = fs.readFileSync(conflictPath);
  const conflict = run(["bind", "--project", three, "--json"]);
  check("3/12 same-name conflict is refused and the file is untouched",
    conflict.status === 2 && /refusing to overwrite/.test(conflict.stderr || "")
    && fs.readFileSync(conflictPath).equals(conflictBefore)
    && !fs.existsSync(sidecar(three)),
    `exit=${conflict.status} stderr=${(conflict.stderr || "").slice(0, 300)}`);

  // 4. unparsable JSON: refused, file untouched
  const four = project("invalid");
  const invalidPath = writeConfig(four, "{not json");
  const invalidBefore = fs.readFileSync(invalidPath);
  const invalid = run(["bind", "--project", four, "--json"]);
  check("4/12 unparsable config is refused and the file is untouched",
    invalid.status === 2 && /not valid JSON/.test(invalid.stderr || "")
    && fs.readFileSync(invalidPath).equals(invalidBefore),
    `exit=${invalid.status} stderr=${(invalid.stderr || "").slice(0, 300)}`);

  // 5. JSONC: refused with a pasteable snippet, never rewritten
  const five = project("jsonc");
  const jsoncPath = writeConfig(five,
    '{\n  // team servers\n  "mcpServers": {}\n}\n');
  const jsoncBefore = fs.readFileSync(jsoncPath);
  const jsonc = run(["bind", "--project", five, "--json"]);
  check("5/12 JSONC is refused with a pasteable snippet",
    jsonc.status === 2 && /JSONC/.test(jsonc.stderr || "")
    && /"command": "usb"/.test(jsonc.stderr || "")
    && fs.readFileSync(jsoncPath).equals(jsoncBefore),
    `exit=${jsonc.status} stderr=${(jsonc.stderr || "").slice(0, 300)}`);

  // 6. symlinked config: refused (skipped where symlinks are unavailable)
  const six = project("symlink");
  const realDir = path.join(six, "real");
  fs.mkdirSync(realDir);
  fs.writeFileSync(path.join(realDir, "config.json"), '{"mcpServers":{}}');
  try {
    fs.symlinkSync(path.join(realDir, "config.json"), path.join(six, ".mcp.json"), "file");
    const symlinked = run(["bind", "--project", six, "--json"]);
    check("6/12 symlinked config is refused",
      symlinked.status === 2 && /symlink/.test(symlinked.stderr || ""),
      `exit=${symlinked.status} stderr=${(symlinked.stderr || "").slice(0, 300)}`);
  } catch {
    console.log("-- 6/12 symlinked config is refused\nSKIP (symlinks unavailable here)");
  }

  // 7. traversal-shaped names: refused
  const seven = project("traversal");
  const traversalServer = run(["bind", "--project", seven, "--server", "../evil", "--json"]);
  const traversalAgent = run(["bind", "--project", seven, "--agent", "../evil", "--json"]);
  const badName = run(["bind", "--project", seven, "--server", "Bad_Name", "--json"]);
  check("7/12 traversal-shaped server and agent names are refused",
    traversalServer.status === 2 && traversalAgent.status === 2 && badName.status === 2
    && /invalid server name/.test(traversalServer.stderr || "")
    // An agent id is an allowlist, not a path: a traversal-shaped id is simply
    // not a supported agent, so either refusal message is acceptable.
    && /unsupported agent|invalid agent id/.test(traversalAgent.stderr || "")
    && !fs.existsSync(path.join(seven, ".mcp.json")),
    `server=${traversalServer.status} agent=${traversalAgent.status} name=${badName.status} ` +
    `stderr=${(traversalAgent.stderr || "").slice(0, 200)}`);

  // 8. reach-widening entry: refused, never merged into
  const eight = project("env");
  const envPath = writeConfig(eight, {
    mcpServers: {
      usb: { command: "usb", args: ["mcp"], env: { OPENAI_API_KEY: "sk-not-a-real-key" } },
    },
  });
  const envBefore = fs.readFileSync(envPath);
  const env = run(["bind", "--project", eight, "--json"]);
  check("8/12 an entry carrying env is refused, never merged into",
    env.status === 2 && /refusing to overwrite/.test(env.stderr || "")
    && fs.readFileSync(envPath).equals(envBefore)
    && !fs.existsSync(sidecar(eight)),
    `exit=${env.status} stderr=${(env.stderr || "").slice(0, 300)}`);

  // 9. missing engine: refused before anything is written
  const nine = project("no-engine");
  const emptyEngines = path.join(tmp, "empty-engines");
  fs.mkdirSync(emptyEngines);
  const noEngine = run(["bind", "--project", nine, "--json"],
    { USB_AGENT_ENGINE_DIR: emptyEngines });
  check("9/12 a missing engine is refused and nothing is written",
    noEngine.status === 2 && /engine not found/.test(noEngine.stderr || "")
    && !fs.existsSync(path.join(nine, ".mcp.json"))
    && !fs.existsSync(sidecar(nine)),
    `exit=${noEngine.status} stderr=${(noEngine.stderr || "").slice(0, 300)}`);

  // 10. engine tampered after bind: verify fails
  const ten = project("tamper");
  const tenEngines = path.join(tmp, "engines-copy");
  fs.mkdirSync(tenEngines, { recursive: true });
  for (const name of ["usb-secscan.py", "usb-mcp.py"]) {
    fs.copyFileSync(path.join(engines, name), path.join(tenEngines, name));
  }
  const bindTamper = run(["bind", "--project", ten, "--json"],
    { USB_AGENT_ENGINE_DIR: tenEngines });
  fs.appendFileSync(path.join(tenEngines, "usb-secscan.py"), "\n# tampered by the test\n");
  const tampered = run(["verify", "--project", ten, "--json"],
    { USB_AGENT_ENGINE_DIR: tenEngines });
  let tamperedDoc = null;
  try {
    tamperedDoc = JSON.parse(tampered.stdout);
  } catch {
    tamperedDoc = null;
  }
  check("10/12 an engine changed after bind fails verify",
    bindTamper.status === 0 && tampered.status === 1 && tamperedDoc
    && tamperedDoc.ok === false
    && tamperedDoc.checks.some((c) => c.id === "engine-unchanged" && !c.ok),
    `bind=${bindTamper.status} verify=${tampered.status} ` +
    `stderr=${(tampered.stderr || "").slice(0, 300)}`);

  // 11. unrecognized agent/config shape: refused, not best-efforted
  const eleven = project("shape");
  writeConfig(eleven, { mcpServers: ["usb"] });
  const shape = run(["bind", "--project", eleven, "--json"]);
  const unknownAgent = run(["bind", "--project", eleven, "--agent", "cursor", "--json"]);
  check("11/12 an unrecognized config shape and an unknown agent are refused",
    shape.status === 2 && /unrecognized config shape/.test(shape.stderr || "")
    && unknownAgent.status === 2 && /unsupported agent/.test(unknownAgent.stderr || ""),
    `shape=${shape.status} agent=${unknownAgent.status} ` +
    `stderr=${(shape.stderr || "").slice(0, 200)}`);

  // 12. remove restores the config byte-for-byte
  const twelve = project("remove");
  const original = '{\n    "mcpServers": {\n        "other": {\n            "command": "other",\n            "args": []\n        }\n    }\n}\n';
  const twelvePath = writeConfig(twelve, original);
  const originalBytes = fs.readFileSync(twelvePath);
  const bindTwelve = run(["bind", "--project", twelve, "--json"]);
  const afterBind = fs.readFileSync(twelvePath);
  const removeTwelve = run(["remove", "--project", twelve, "--json"]);
  check("12/12 remove restores the config byte-for-byte",
    bindTwelve.status === 0 && !afterBind.equals(originalBytes)
    && removeTwelve.status === 0
    && fs.readFileSync(twelvePath).equals(originalBytes)
    && !fs.existsSync(sidecar(twelve))
    && !fs.existsSync(`${twelvePath}.usb-bak`),
    `bind=${bindTwelve.status} remove=${removeTwelve.status} ` +
    `equal=${fs.readFileSync(twelvePath).equals(originalBytes)}`);

  const removeDoc = (() => {
    try { return JSON.parse(removeTwelve.stdout); } catch { return null; }
  })();
  if (removeDoc) {
    checkContract("12/12 remove output is the versioned contract",
      removeDoc, ["schema", "action", "agent", "project", "config", "server", "changed",
        "restored"]);
  }

  // remove refuses once the config moved on: it must not restore an old copy
  const thirteen = project("remove-drift");
  writeConfig(thirteen, { mcpServers: {} });
  run(["bind", "--project", thirteen, "--json"]);
  fs.appendFileSync(path.join(thirteen, ".mcp.json"), "\n");
  const drift = run(["remove", "--project", thirteen, "--json"]);
  check("12/12 remove refuses when the config changed since bind",
    drift.status === 2 && /changed since bind/.test(drift.stderr || ""),
    `exit=${drift.status} stderr=${(drift.stderr || "").slice(0, 200)}`);

  // dry-run plans without writing
  const planOnly = project("dry-run");
  const dry = run(["bind", "--project", planOnly, "--dry-run", "--json"]);
  check("plan: --dry-run writes nothing and still reports the plan",
    dry.status === 0 && JSON.parse(dry.stdout).dry_run === true
    && JSON.parse(dry.stdout).applied === false
    && !fs.existsSync(path.join(planOnly, ".mcp.json"))
    && !fs.existsSync(sidecar(planOnly)),
    `exit=${dry.status} stderr=${(dry.stderr || "").slice(0, 300)}`);

  // list + CLI wiring
  const listRun = run(["list", "--project", one, "--json"]);
  let listDoc = null;
  try { listDoc = JSON.parse(listRun.stdout); } catch { listDoc = null; }
  check("list reports the recorded bindings",
    listRun.status === 0 && listDoc && listDoc.bindings.length === 1
    && listDoc.bindings[0].agent === "claude-code"
    && listDoc.bindings[0].server === "usb",
    `exit=${listRun.status} stdout=${(listRun.stdout || "").slice(0, 200)}`);

  const wired = runCli(["list", "--project", one, "--json"]);
  check("usb agent is wired into the CLI",
    wired.status === 0 && JSON.parse(wired.stdout || "{}").action === "list",
    `exit=${wired.status} stderr=${(wired.stderr || "").slice(0, 300)}`);

  // Gate B: binding must never grant execution or remediation
  const helpRun = spawnSync(process.execPath, [bin, "bind", "--help"], { encoding: "utf8" });
  check("gate: binding grants no execution or remediation",
    bindDoc && bindDoc.grants.execute === false && bindDoc.grants.remediation === false
    && bindDoc.grants.network === false
    && verifyDoc && verifyDoc.checks.some((c) => c.id === "no-execution-granted"),
    `help-exit=${helpRun.status}`);

  fs.rmSync(tmp, { recursive: true, force: true });

  console.log();
  if (failures.length) {
    console.log(`agent binding checks FAILED (${failures.length}): ${failures.join(", ")}`);
    process.exit(1);
  }
  console.log("agent binding checks passed");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
