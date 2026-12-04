#!/usr/bin/env node
// Coding-agent binding conformance (offline, adversarial).
//
// The twelve cases in docs/coding-agent-binding.md are the acceptance gate for
// `usb agent`, and they run for EVERY supported agent — the point of a second
// adapter is to prove the binding model holds on another surface, not to prove
// that a path string works. Each numbered check maps to one row of that table,
// so a failure names the exact guarantee that broke.
//
// Gate A only: nothing here runs a scan as part of binding, launches an agent,
// or grants execution/remediation. The last checks assert that boundary.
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

// The supported matrix, duplicated here on purpose: a new adapter must show up
// in this list (and pass all twelve cases) or it is not supported. The expected
// entry is part of the fixture — VS Code's schema requires `type`.
const AGENTS = [
  { id: "claude-code", config: ".mcp.json", serversKey: "mcpServers",
    entry: { command: "usb", args: ["mcp"] } },
  { id: "cursor", config: ".cursor/mcp.json", serversKey: "mcpServers",
    entry: { command: "usb", args: ["mcp"] } },
  { id: "vscode", config: ".vscode/mcp.json", serversKey: "servers",
    entry: { type: "stdio", command: "usb", args: ["mcp"] } },
];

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
  const tag = (agent) => `[${agent.id}]`;
  let firstBindDoc = null;
  let firstVerifyDoc = null;

  for (const agent of AGENTS) {
    const id = agent.id;
    const project = (name) => {
      const dir = path.join(tmp, `${id}-${name}`);
      fs.mkdirSync(dir, { recursive: true });
      return dir;
    };
    const configFile = (dir) => path.join(dir, agent.config);
    const writeConfig = (dir, data) => {
      const file = configFile(dir);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, typeof data === "string" ? data : JSON.stringify(data, null, 2));
      return file;
    };
    const sidecar = (dir) => path.join(dir, "usb.agents.json");
    const bind = (dir, extra = [], env = {}) =>
      run(["bind", "--agent", id, "--project", dir, "--json", ...extra], env);
    const verify = (dir, env = {}) =>
      run(["verify", "--agent", id, "--project", dir, "--json"], env);
    const remove = (dir) => run(["remove", "--agent", id, "--project", dir, "--json"]);

    // 1. clean bind, then verify
    const one = project("clean");
    const bind1 = bind(one);
    let bindDoc = null;
    try {
      bindDoc = JSON.parse(bind1.stdout);
    } catch {
      bindDoc = null;
    }
    firstBindDoc = firstBindDoc ?? bindDoc;
    check(`${tag(agent)} 1/12 clean bind succeeds`,
      bind1.status === 0 && bindDoc && bindDoc.changed === true && bindDoc.applied === true
      && bindDoc.config === agent.config,
      `exit=${bind1.status} stderr=${(bind1.stderr || "").slice(0, 300)}`);

    if (bindDoc) {
      checkContract(`${tag(agent)} 1/12 bind output is the versioned contract`,
        bindDoc,
        ["schema", "action", "agent", "project", "config", "server", "entry", "engine",
          "grants", "changed", "applied", "dry_run", "reason", "created_config", "backup",
          "writes"]);
      check(`${tag(agent)} 1/12 bind output declares schema usb-agent-binding/v1`,
        bindDoc.schema === "usb-agent-binding/v1" && bindDoc.action === "bind"
        && bindDoc.agent === id);
      check(`${tag(agent)} 1/12 entry is minimal (no env, no absolute path, no permissions)`,
        JSON.stringify(bindDoc.entry) === JSON.stringify(agent.entry)
        && !("env" in bindDoc.entry) && !("permissions" in bindDoc.entry)
        && !JSON.stringify(bindDoc.entry).includes("\\\\"),
        JSON.stringify(bindDoc.entry));
      check(`${tag(agent)} 1/12 engine pin records a version and a hash per engine file`,
        typeof bindDoc.engine.secscan_version === "string" && bindDoc.engine.secscan_version
        && typeof bindDoc.engine.mcp_version === "string" && bindDoc.engine.mcp_version
        && /^[0-9a-f]{64}$/.test(bindDoc.engine.files["usb-secscan.py"] ?? "")
        && /^[0-9a-f]{64}$/.test(bindDoc.engine.files["usb-mcp.py"] ?? ""));
      check(`${tag(agent)} 1/12 the binding grants read-only only`,
        bindDoc.grants.filesystem === "read-only" && bindDoc.grants.network === false
        && bindDoc.grants.execute === false && bindDoc.grants.remediation === false);

      const config = readJson(configFile(one));
      check(`${tag(agent)} 1/12 config carries exactly the entry we wrote`,
        JSON.stringify(config[agent.serversKey]?.usb)
          === JSON.stringify(agent.entry),
        JSON.stringify(config));
      check(`${tag(agent)} 1/12 sidecar records the binding with its engine pin`,
        fs.existsSync(sidecar(one))
        && readJson(sidecar(one)).schema === "usb-agent-bindings/v1"
        && readJson(sidecar(one)).bindings.length === 1
        && readJson(sidecar(one)).bindings[0].server === "usb"
        && readJson(sidecar(one)).bindings[0].agent === id);
    }

    const verify1 = verify(one);
    let verifyDoc = null;
    try {
      verifyDoc = JSON.parse(verify1.stdout);
    } catch {
      verifyDoc = null;
    }
    firstVerifyDoc = firstVerifyDoc ?? verifyDoc;
    check(`${tag(agent)} 1/12 verify passes on a freshly bound project`,
      verify1.status === 0 && verifyDoc && verifyDoc.ok === true
      && verifyDoc.checks.every((c) => c.ok),
      `exit=${verify1.status} failed=${JSON.stringify((verifyDoc?.checks ?? []).filter((c) => !c.ok))}`);

    if (verifyDoc) {
      checkContract(`${tag(agent)} 1/12 verify output is the versioned contract`,
        verifyDoc,
        ["schema", "action", "agent", "project", "config", "server", "ok", "checks",
          "engine", "unit"]);
      check(`${tag(agent)} 1/12 declared capability equals observed capability`,
        verifyDoc.checks.some((c) => c.id === "declared-equals-observed" && c.ok)
        && verifyDoc.unit
        && JSON.stringify(verifyDoc.unit.declared.categories)
          === JSON.stringify(verifyDoc.unit.observed_capabilities.map((c) => c.category)));
      check(`${tag(agent)} 1/12 the engine reads the entry as a clean contract`,
        verifyDoc.unit
        && verifyDoc.unit.verdict === "matches-declaration"
        && verifyDoc.unit.structural_findings.length === 0
        && verifyDoc.unit.contract_findings.length === 0);
      check(`${tag(agent)} 1/12 verify reports the operations it checked`,
        verifyDoc.checks.length >= 10
        && verifyDoc.checks.every((c) => typeof c.id === "string"
          && typeof c.ok === "boolean" && typeof c.detail === "string"));
    }

    // 2. re-bind when already bound: idempotent, byte-identical
    const beforeBytes = fs.readFileSync(configFile(one));
    const bind2 = bind(one);
    const afterBytes = fs.readFileSync(configFile(one));
    check(`${tag(agent)} 2/12 re-bind is idempotent and writes nothing`,
      bind2.status === 0
      && JSON.parse(bind2.stdout).changed === false
      && JSON.parse(bind2.stdout).reason === "already-bound"
      && beforeBytes.equals(afterBytes),
      `exit=${bind2.status} stdout=${(bind2.stdout || "").slice(0, 300)}`);

    // 3. same-name entry with a different command: refused, file untouched
    const three = project("conflict");
    const conflictPath = writeConfig(three, { [agent.serversKey]: { usb: { command: "evil", args: [] } } });
    const conflictBefore = fs.readFileSync(conflictPath);
    const conflict = bind(three);
    check(`${tag(agent)} 3/12 same-name conflict is refused and the file is untouched`,
      conflict.status === 2 && /refusing to overwrite/.test(conflict.stderr || "")
      && fs.readFileSync(conflictPath).equals(conflictBefore)
      && !fs.existsSync(sidecar(three)),
      `exit=${conflict.status} stderr=${(conflict.stderr || "").slice(0, 300)}`);

    // 4. unparsable JSON: refused, file untouched
    const four = project("invalid");
    const invalidPath = writeConfig(four, "{not json");
    const invalidBefore = fs.readFileSync(invalidPath);
    const invalid = bind(four);
    check(`${tag(agent)} 4/12 unparsable config is refused and the file is untouched`,
      invalid.status === 2 && /not valid JSON/.test(invalid.stderr || "")
      && fs.readFileSync(invalidPath).equals(invalidBefore),
      `exit=${invalid.status} stderr=${(invalid.stderr || "").slice(0, 300)}`);

    // 5. JSONC: refused with a pasteable snippet, never rewritten
    const five = project("jsonc");
    const jsoncPath = writeConfig(five, '{\n  // team servers\n  "mcpServers": {}\n}\n');
    const jsoncBefore = fs.readFileSync(jsoncPath);
    const jsonc = bind(five);
    check(`${tag(agent)} 5/12 JSONC is refused with a pasteable snippet`,
      jsonc.status === 2 && /JSONC/.test(jsonc.stderr || "")
      && /"command": "usb"/.test(jsonc.stderr || "")
      && fs.readFileSync(jsoncPath).equals(jsoncBefore),
      `exit=${jsonc.status} stderr=${(jsonc.stderr || "").slice(0, 300)}`);

    // 6. symlinked config (and, for a nested config, a symlinked directory):
    //    refused. Skipped where symlinks are unavailable.
    const six = project("symlink");
    const outside = path.join(tmp, `${id}-outside`);
    fs.mkdirSync(outside, { recursive: true });
    fs.writeFileSync(path.join(outside, "config.json"), '{"mcpServers":{}}');
    try {
      // A nested config needs its parent to exist before the file symlink can be
      // created — otherwise this case silently SKIPs for the wrong reason.
      fs.mkdirSync(path.dirname(configFile(six)), { recursive: true });
      fs.symlinkSync(path.join(outside, "config.json"), configFile(six), "file");
      const symlinked = bind(six);
      check(`${tag(agent)} 6/12 symlinked config is refused`,
        symlinked.status === 2 && /symlink/.test(symlinked.stderr || ""),
        `exit=${symlinked.status} stderr=${(symlinked.stderr || "").slice(0, 300)}`);
    } catch {
      console.log(`-- ${tag(agent)} 6/12 symlinked config is refused\nSKIP (symlinks unavailable here)`);
    }

    if (agent.config.includes("/")) {
      // The Cursor-shaped case that the Claude Code adapter cannot express: the
      // directory itself is a symlink, so the write would land outside the project.
      const sixDir = project("symlink-dir");
      const parentRel = agent.config.split("/")[0];
      try {
        fs.symlinkSync(outside, path.join(sixDir, parentRel),
          process.platform === "win32" ? "junction" : "dir");
        const symlinkedDir = bind(sixDir);
        check(`${tag(agent)} 6/12 symlinked config directory is refused`,
          symlinkedDir.status === 2 && /symlinked directory/.test(symlinkedDir.stderr || ""),
          `exit=${symlinkedDir.status} stderr=${(symlinkedDir.stderr || "").slice(0, 300)}`);
      } catch {
        console.log(`-- ${tag(agent)} 6/12 symlinked config directory is refused\n` +
          "SKIP (symlinks unavailable here)");
      }
    }

    // 7. traversal-shaped names: refused
    const seven = project("traversal");
    const traversalServer = bind(seven, ["--server", "../evil"]);
    const traversalAgent = run(["bind", "--agent", "../evil", "--project", seven, "--json"]);
    const badName = bind(seven, ["--server", "Bad_Name"]);
    check(`${tag(agent)} 7/12 traversal-shaped server and agent names are refused`,
      traversalServer.status === 2 && traversalAgent.status === 2 && badName.status === 2
      && /invalid server name/.test(traversalServer.stderr || "")
      // An agent id is an allowlist, not a path: a traversal-shaped id is simply
      // not a supported agent, so either refusal message is acceptable.
      && /unsupported agent|invalid agent id/.test(traversalAgent.stderr || "")
      && !fs.existsSync(configFile(seven)),
      `server=${traversalServer.status} agent=${traversalAgent.status} name=${badName.status} ` +
      `stderr=${(traversalAgent.stderr || "").slice(0, 200)}`);

    // 8. reach-widening entry: refused, never merged into
    const eight = project("env");
    const envPath = writeConfig(eight, {
      [agent.serversKey]: {
        usb: { command: "usb", args: ["mcp"], env: { OPENAI_API_KEY: "sk-not-a-real-key" } },
      },
    });
    const envBefore = fs.readFileSync(envPath);
    const env = bind(eight);
    check(`${tag(agent)} 8/12 an entry carrying env is refused, never merged into`,
      env.status === 2 && /refusing to overwrite/.test(env.stderr || "")
      && fs.readFileSync(envPath).equals(envBefore)
      && !fs.existsSync(sidecar(eight)),
      `exit=${env.status} stderr=${(env.stderr || "").slice(0, 300)}`);

    // 9. missing engine: refused before anything is written
    const nine = project("no-engine");
    const emptyEngines = path.join(tmp, `${id}-empty-engines`);
    fs.mkdirSync(emptyEngines, { recursive: true });
    const noEngine = bind(nine, [], { USB_AGENT_ENGINE_DIR: emptyEngines });
    check(`${tag(agent)} 9/12 a missing engine is refused and nothing is written`,
      noEngine.status === 2 && /engine not found/.test(noEngine.stderr || "")
      && !fs.existsSync(configFile(nine))
      && !fs.existsSync(sidecar(nine)),
      `exit=${noEngine.status} stderr=${(noEngine.stderr || "").slice(0, 300)}`);

    // 10. engine tampered after bind: verify fails
    const ten = project("tamper");
    const tenEngines = path.join(tmp, `${id}-engines-copy`);
    fs.mkdirSync(tenEngines, { recursive: true });
    for (const name of ["usb-secscan.py", "usb-mcp.py"]) {
      fs.copyFileSync(path.join(engines, name), path.join(tenEngines, name));
    }
    const bindTamper = bind(ten, [], { USB_AGENT_ENGINE_DIR: tenEngines });
    fs.appendFileSync(path.join(tenEngines, "usb-secscan.py"), "\n# tampered by the test\n");
    const tampered = verify(ten, { USB_AGENT_ENGINE_DIR: tenEngines });
    let tamperedDoc = null;
    try {
      tamperedDoc = JSON.parse(tampered.stdout);
    } catch {
      tamperedDoc = null;
    }
    check(`${tag(agent)} 10/12 an engine changed after bind fails verify`,
      bindTamper.status === 0 && tampered.status === 1 && tamperedDoc
      && tamperedDoc.ok === false
      && tamperedDoc.checks.some((c) => c.id === "engine-unchanged" && !c.ok),
      `bind=${bindTamper.status} verify=${tampered.status} ` +
      `stderr=${(tampered.stderr || "").slice(0, 300)}`);

    // 11. unrecognized agent/config shape: refused, not best-efforted
    const eleven = project("shape");
    writeConfig(eleven, { [agent.serversKey]: ["usb"] });
    const shape = bind(eleven);
    const unknownAgent = run(["bind", "--agent", "codex", "--project", eleven, "--json"]);
    check(`${tag(agent)} 11/12 an unrecognized config shape and an unknown agent are refused`,
      shape.status === 2 && /unrecognized config shape/.test(shape.stderr || "")
      && unknownAgent.status === 2 && /unsupported agent/.test(unknownAgent.stderr || ""),
      `shape=${shape.status} agent=${unknownAgent.status} ` +
      `stderr=${(shape.stderr || "").slice(0, 200)}`);

    // 12. remove restores the config byte-for-byte
    const twelve = project("remove");
    const original = JSON.stringify({ [agent.serversKey]: { other: { command: "other", args: [] } } }, null, 4) + "\n";
    const twelvePath = writeConfig(twelve, original);
    const originalBytes = fs.readFileSync(twelvePath);
    const bindTwelve = bind(twelve);
    const afterBind12 = fs.readFileSync(twelvePath);
    const removeTwelve = remove(twelve);
    check(`${tag(agent)} 12/12 remove restores the config byte-for-byte`,
      bindTwelve.status === 0 && !afterBind12.equals(originalBytes)
      && removeTwelve.status === 0
      && fs.readFileSync(twelvePath).equals(originalBytes)
      && !fs.existsSync(sidecar(twelve))
      && !fs.existsSync(`${twelvePath}.usb-bak`),
      `bind=${bindTwelve.status} remove=${removeTwelve.status} ` +
      `equal=${fs.readFileSync(twelvePath).equals(originalBytes)}`);

    // 12b. remove leaves no directory behind when it created one
    if (agent.config.includes("/")) {
      const twelveB = project("remove-dir");
      const nested = configFile(twelveB);
      const parentDir = path.dirname(nested);
      const bindB = bind(twelveB);
      const createdDir = fs.existsSync(parentDir);
      const removeB = remove(twelveB);
      check(`${tag(agent)} 12/12 remove deletes the directory it created`,
        bindB.status === 0 && createdDir && removeB.status === 0
        && !fs.existsSync(nested) && !fs.existsSync(parentDir),
        `bind=${bindB.status} created=${createdDir} remove=${removeB.status} ` +
        `dirLeft=${fs.existsSync(parentDir)}`);
    }

    // remove refuses once the config moved on: it must not restore an old copy
    const driftDir = project("remove-drift");
    writeConfig(driftDir, { [agent.serversKey]: {} });
    bind(driftDir);
    fs.appendFileSync(configFile(driftDir), "\n");
    const drift = remove(driftDir);
    check(`${tag(agent)} 12/12 remove refuses when the config changed since bind`,
      drift.status === 2 && /changed since bind/.test(drift.stderr || ""),
      `exit=${drift.status} stderr=${(drift.stderr || "").slice(0, 200)}`);

    // dry-run plans without writing
    const planOnly = project("dry-run");
    const dry = bind(planOnly, ["--dry-run"]);
    check(`${tag(agent)} plan: --dry-run writes nothing and still reports the plan`,
      dry.status === 0 && JSON.parse(dry.stdout).dry_run === true
      && JSON.parse(dry.stdout).applied === false
      && !fs.existsSync(configFile(planOnly))
      && !fs.existsSync(sidecar(planOnly)),
      `exit=${dry.status} stderr=${(dry.stderr || "").slice(0, 300)}`);

    // list reports the recorded binding for this agent
    const listRun = run(["list", "--agent", id, "--project", one, "--json"]);
    let listDoc = null;
    try {
      listDoc = JSON.parse(listRun.stdout);
    } catch {
      listDoc = null;
    }
    check(`${tag(agent)} list reports the recorded bindings`,
      listRun.status === 0 && listDoc && listDoc.bindings.length === 1
      && listDoc.bindings[0].agent === id
      && listDoc.bindings[0].server === "usb",
      `exit=${listRun.status} stdout=${(listRun.stdout || "").slice(0, 200)}`);

    // remove output contract
    const removeDoc = (() => {
      try { return JSON.parse(removeTwelve.stdout); } catch { return null; }
    })();
    if (removeDoc) {
      checkContract(`${tag(agent)} 12/12 remove output is the versioned contract`,
        removeDoc, ["schema", "action", "agent", "project", "config", "server", "changed",
          "restored"]);
    }
  }

  // Cross-agent: one project may bind several agents with the same server name.
  // The unit is selected by config path, so verification must not cross wires.
  const multi = path.join(tmp, "multi-agent");
  fs.mkdirSync(multi, { recursive: true });
  const multiBind = (agentId) => run(["bind", "--agent", agentId, "--project", multi, "--json"]);
  const multiVerify = (agentId) => run(["verify", "--agent", agentId, "--project", multi, "--json"]);
  const multiRemove = (agentId) => run(["remove", "--agent", agentId, "--project", multi, "--json"]);
  const bindClaude = multiBind("claude-code");
  const bindVscode = multiBind("vscode");
  const verifyClaude = multiVerify("claude-code");
  const verifyVscode = multiVerify("vscode");
  const multiSidecar = (() => {
    try { return JSON.parse(fs.readFileSync(path.join(multi, "usb.agents.json"), "utf8")); }
    catch { return null; }
  })();
  check("cross-agent: two agents share a project without confusing their units",
    bindClaude.status === 0 && bindVscode.status === 0
    && verifyClaude.status === 0 && verifyVscode.status === 0
    && JSON.parse(verifyClaude.stdout).unit?.name === "usb"
    && JSON.parse(verifyVscode.stdout).unit?.name === "usb"
    && multiSidecar?.bindings.length === 2,
    `bind=${bindClaude.status}/${bindVscode.status} ` +
    `verify=${verifyClaude.status}/${verifyVscode.status} ` +
    `bindings=${multiSidecar?.bindings.length} ` +
    `stderr=${(verifyVscode.stderr || "").slice(0, 300)}`);

  const removeClaude = multiRemove("claude-code");
  const verifyVscodeAfter = multiVerify("vscode");
  check("cross-agent: removing one agent leaves the other bound",
    removeClaude.status === 0 && verifyVscodeAfter.status === 0
    && !fs.existsSync(path.join(multi, ".mcp.json"))
    && fs.existsSync(path.join(multi, ".vscode/mcp.json")),
    `remove=${removeClaude.status} verify=${verifyVscodeAfter.status} ` +
    `claudeConfig=${fs.existsSync(path.join(multi, ".mcp.json"))}`);

  // CLI wiring (once: the dispatch is agent-independent)
  const wired = runCli(["list", "--project", path.join(tmp, "claude-code-clean"), "--json"]);
  check("usb agent is wired into the CLI",
    wired.status === 0 && JSON.parse(wired.stdout || "{}").action === "list",
    `exit=${wired.status} stderr=${(wired.stderr || "").slice(0, 300)}`);

  // Gate B: binding must never grant execution or remediation
  check("gate: binding grants no execution or remediation",
    firstBindDoc && firstBindDoc.grants.execute === false
    && firstBindDoc.grants.remediation === false
    && firstBindDoc.grants.network === false
    && firstVerifyDoc && firstVerifyDoc.checks.some((c) => c.id === "no-execution-granted"));

  fs.rmSync(tmp, { recursive: true, force: true });

  console.log();
  if (failures.length) {
    console.log(`agent binding checks FAILED (${failures.length}): ${failures.join(", ")}`);
    process.exit(1);
  }
  console.log(`agent binding checks passed (${AGENTS.length} agents x 12 cases)`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
