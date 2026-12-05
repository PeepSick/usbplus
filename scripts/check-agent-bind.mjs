#!/usr/bin/env node
// Coding-agent binding conformance (offline, adversarial).
//
// The twelve cases in docs/coding-agent-binding.md are the acceptance gate for
// `usb agent`, and they run for EVERY supported agent — the point of a new
// adapter is to prove the model holds on another surface, not that a path string
// works. Each numbered check maps to one row of that table, so a failure names
// the exact guarantee that broke.
//
// Codex adds three sections of its own: the 20 frozen TOML fixtures
// (contracts/fixtures/codex-toml/EXPECTED.md), the trust gate (only an
// explicitly trusted project may be bound), and a cross-agent case proving the
// JSON and TOML locators coexist without confusing each other.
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
const fixtures = path.join(root, "contracts", "fixtures", "codex-toml");
const failures = [];

// The supported matrix, duplicated here on purpose: a new adapter must show up
// in this list (and pass all twelve cases) or it is not supported.
const AGENTS = [
  { id: "claude-code", config: ".mcp.json", serversKey: "mcpServers",
    entry: { command: "usb", args: ["mcp"] } },
  { id: "cursor", config: ".cursor/mcp.json", serversKey: "mcpServers",
    entry: { command: "usb", args: ["mcp"] } },
  { id: "vscode", config: ".vscode/mcp.json", serversKey: "servers",
    entry: { type: "stdio", command: "usb", args: ["mcp"] } },
  { id: "codex", config: ".codex/config.toml", serversKey: "mcp_servers",
    entry: { command: "usb", args: ["mcp"] }, toml: true, trustGated: true },
  { id: "gemini", config: ".gemini/settings.json", serversKey: "mcpServers",
    entry: { command: "usb", args: ["mcp"] } },
  { id: "opencode", config: "opencode.json", serversKey: "mcp",
    entry: { type: "local", command: ["usb", "mcp"] } },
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

const BIND_KEYS = ["schema", "action", "agent", "project", "config", "server",
  "entry", "engine", "grants", "trust", "effective", "changed", "applied",
  "dry_run", "reason", "created_config", "backup", "writes"];
const VERIFY_KEYS = ["schema", "action", "agent", "project", "config", "server",
  "ok", "trust", "effective", "checks", "engine", "unit"];
const REMOVE_KEYS = ["schema", "action", "agent", "project", "config", "server",
  "changed", "restored"];

/**
 * Codex only loads a project config in a project the user trusted, and the trust
 * record lives in the user-level config. Each Codex project gets its own
 * CODEX_HOME, so the suite never reads (or implies) the machine's real config.
 */
function codexEnv(project, level = "trusted", homeDir = null) {
  const home = homeDir ?? path.join(path.dirname(project), "codex-home");
  fs.mkdirSync(home, { recursive: true });
  const key = project.replace(/\\/g, "/").replace(/\/+$/, "");
  fs.writeFileSync(path.join(home, "config.toml"),
    level ? `[projects."${key}"]\ntrust_level = "${level}"\n` : "");
  return { CODEX_HOME: home };
}

const tomlHasBlock = (text) => /^[ \t]*\[mcp_servers\.usb\][ \t]*$/m.test(text);

// Fixture text per format, so one case body can serve JSON and TOML agents.
function configText(agent, kind) {
  if (agent.toml) {
    if (kind === "conflict") return '[mcp_servers.usb]\ncommand = "evil"\nargs = ["mcp"]\n';
    if (kind === "invalid") return '[mcp_servers.usb\ncommand = "usb"\n';
    if (kind === "jsonc") return "# mixed\r\n[mcp_servers.other]\ncommand = \"other\"\r\n";
    if (kind === "env") {
      return '[mcp_servers.usb]\ncommand = "usb"\nargs = ["mcp"]\n'
        + 'env = { OPENAI_API_KEY = "sk-not-a-real-key" }\n';
    }
    if (kind === "shape") return 'mcp_servers = ["usb"]\n';
    if (kind === "original") return '[mcp_servers.other]\ncommand = "other"\nargs = []\n';
    return "";
  }
  if (kind === "conflict") {
    return `${JSON.stringify({ [agent.serversKey]: { usb: { command: "evil", args: [] } } }, null, 2)}\n`;
  }
  if (kind === "invalid") return "{not json";
  if (kind === "jsonc") return `{\n  // team servers\n  "${agent.serversKey}": {}\n}\n`;
  if (kind === "env") {
    return `${JSON.stringify({
      [agent.serversKey]: {
        usb: { command: "usb", args: ["mcp"], env: { OPENAI_API_KEY: "sk-not-a-real-key" } },
      },
    }, null, 2)}\n`;
  }
  if (kind === "shape") return `${JSON.stringify({ [agent.serversKey]: ["usb"] }, null, 2)}\n`;
  if (kind === "original") {
    return `${JSON.stringify({ [agent.serversKey]: { other: { command: "other", args: [] } } }, null, 4)}\n`;
  }
  return `${JSON.stringify({ [agent.serversKey]: {} }, null, 2)}\n`;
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
    const env = (dir, level) => (agent.trustGated ? codexEnv(dir, level) : {});
    const configFile = (dir) => path.join(dir, agent.config);
    const writeConfig = (dir, text) => {
      const file = configFile(dir);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, text);
      return file;
    };
    const sidecar = (dir) => path.join(dir, "usb.agents.json");
    const bind = (dir, extra = [], extraEnv = {}, level = "trusted") =>
      run(["bind", "--agent", id, "--project", dir, "--json", ...extra],
        { ...env(dir, level), ...extraEnv });
    const verify = (dir, extraEnv = {}) =>
      run(["verify", "--agent", id, "--project", dir, "--json"],
        { ...env(dir, "trusted"), ...extraEnv });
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
        bindDoc, BIND_KEYS);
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
      check(`${tag(agent)} 1/12 trust is reported separately from the artifact`,
        bindDoc.trust === (agent.trustGated ? "trusted" : "n/a")
        && bindDoc.effective === true,
        `trust=${bindDoc.trust} effective=${bindDoc.effective}`);

      const text = fs.readFileSync(configFile(one), "utf8");
      const carriesEntry = agent.toml
        ? tomlHasBlock(text) && text.includes('command = "usb"')
          && text.includes('args = ["mcp"]')
        : JSON.stringify(readJson(configFile(one))[agent.serversKey]?.usb)
          === JSON.stringify(agent.entry);
      check(`${tag(agent)} 1/12 config carries exactly the entry we wrote`, carriesEntry,
        text.slice(0, 200));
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
        verifyDoc, VERIFY_KEYS);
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

    // 3. same-name entry with a different definition: refused, file untouched
    const three = project("conflict");
    const conflictPath = writeConfig(three, configText(agent, "conflict"));
    const conflictBefore = fs.readFileSync(conflictPath);
    const conflict = bind(three);
    check(`${tag(agent)} 3/12 same-name conflict is refused and the file is untouched`,
      conflict.status === 2 && /refusing to overwrite/.test(conflict.stderr || "")
      && fs.readFileSync(conflictPath).equals(conflictBefore)
      && !fs.existsSync(sidecar(three)),
      `exit=${conflict.status} stderr=${(conflict.stderr || "").slice(0, 300)}`);

    // 4. unparsable config: refused, file untouched
    const four = project("invalid");
    const invalidPath = writeConfig(four, configText(agent, "invalid"));
    const invalidBefore = fs.readFileSync(invalidPath);
    const invalid = bind(four);
    const invalidRex = agent.toml ? /not valid TOML/ : /not valid JSON/;
    check(`${tag(agent)} 4/12 unparsable config is refused and the file is untouched`,
      invalid.status === 2 && invalidRex.test(invalid.stderr || "")
      && fs.readFileSync(invalidPath).equals(invalidBefore),
      `exit=${invalid.status} stderr=${(invalid.stderr || "").slice(0, 300)}`);

    // 5. a config USB cannot edit safely: JSONC comments (JSON) or mixed line
    //    endings (TOML). Refused, never rewritten.
    const five = project("uneditable");
    const fivePath = writeConfig(five, configText(agent, "jsonc"));
    const fiveBefore = fs.readFileSync(fivePath);
    const fiveRun = bind(five);
    const fiveRex = agent.toml ? /mixes CRLF and LF/ : /JSONC/;
    check(`${tag(agent)} 5/12 a config USB cannot edit safely is refused`,
      fiveRun.status === 2 && fiveRex.test(fiveRun.stderr || "")
      && fs.readFileSync(fivePath).equals(fiveBefore),
      `exit=${fiveRun.status} stderr=${(fiveRun.stderr || "").slice(0, 300)}`);

    // 6. symlinked config, and (for a nested config) a symlinked directory
    const six = project("symlink");
    const outside = path.join(tmp, `${id}-outside`);
    fs.mkdirSync(outside, { recursive: true });
    fs.writeFileSync(path.join(outside, "config.json"), "{}");
    try {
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
      && /unsupported agent|invalid agent id/.test(traversalAgent.stderr || "")
      && !fs.existsSync(configFile(seven)),
      `server=${traversalServer.status} agent=${traversalAgent.status} name=${badName.status} ` +
      `stderr=${(traversalAgent.stderr || "").slice(0, 200)}`);

    // 8. reach-widening entry: refused, never merged into
    const eight = project("env");
    const envPath = writeConfig(eight, configText(agent, "env"));
    const envBefore = fs.readFileSync(envPath);
    const envRun = bind(eight);
    check(`${tag(agent)} 8/12 an entry carrying env is refused, never merged into`,
      envRun.status === 2 && /refusing to overwrite/.test(envRun.stderr || "")
      && fs.readFileSync(envPath).equals(envBefore)
      && !fs.existsSync(sidecar(eight)),
      `exit=${envRun.status} stderr=${(envRun.stderr || "").slice(0, 300)}`);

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
    writeConfig(eleven, configText(agent, "shape"));
    const shape = bind(eleven);
    const unknownAgent = run(["bind", "--agent", "windsurf", "--project", eleven, "--json"]);
    check(`${tag(agent)} 11/12 an unrecognized config shape and an unknown agent are refused`,
      shape.status === 2 && /unrecognized config shape/.test(shape.stderr || "")
      && unknownAgent.status === 2 && /unsupported agent/.test(unknownAgent.stderr || ""),
      `shape=${shape.status} agent=${unknownAgent.status} ` +
      `stderr=${(shape.stderr || "").slice(0, 200)}`);

    // 12. remove restores the config byte-for-byte
    const twelve = project("remove");
    const originalBytes = Buffer.from(configText(agent, "original"));
    const twelvePath = writeConfig(twelve, originalBytes.toString());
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
    writeConfig(driftDir, agent.toml ? "[mcp_servers.other]\ncommand = \"other\"\n"
      : `${JSON.stringify({ [agent.serversKey]: {} })}\n`);
    bind(driftDir);
    fs.appendFileSync(configFile(driftDir), agent.toml ? "\n" : "\n");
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

    const removeDoc = (() => {
      try { return JSON.parse(removeTwelve.stdout); } catch { return null; }
    })();
    if (removeDoc) {
      checkContract(`${tag(agent)} 12/12 remove output is the versioned contract`,
        removeDoc, REMOVE_KEYS);
    }
  }

  // ---- Codex: the 20 frozen fixtures -----------------------------------------
  const codex = AGENTS.find((a) => a.id === "codex");
  const fxRoot = path.join(tmp, "codex-fixtures");
  fs.mkdirSync(fxRoot, { recursive: true });
  const APPEND = ["01-empty", "02-other-server", "03-full-settings", "04-crlf",
    "05-no-final-newline", "06-spacing", "15-string-trap", "20-unrelated-mcp-parent"];
  const NOOP = ["09-identical"];
  const REFUSE = ["07-conflict-different-command", "08-conflict-env", "10-inline-table",
    "11-dotted-keys", "12-quoted-key", "13-subtable", "14-duplicate-table",
    "16-invalid", "17-bom", "18-http-server-usb", "19-mixed-endings"];
  const frozen = [...APPEND, ...NOOP, ...REFUSE].sort();
  const onDisk = fs.readdirSync(fixtures).filter((n) => n.endsWith(".toml"))
    .map((n) => n.replace(/\.toml$/, "")).sort();
  check("codex corpus: 20 frozen fixtures are present",
    JSON.stringify(frozen) === JSON.stringify(onDisk), onDisk);

  for (const stem of [...APPEND, ...NOOP, ...REFUSE]) {
    const proj = path.join(fxRoot, stem);
    fs.mkdirSync(proj, { recursive: true });
    const source = fs.readFileSync(path.join(fixtures, `${stem}.toml`));
    const cfg = path.join(proj, ".codex", "config.toml");
    fs.mkdirSync(path.dirname(cfg), { recursive: true });
    fs.writeFileSync(cfg, source);
    const env = codexEnv(proj, "trusted");
    const bindRun = run(["bind", "--agent", "codex", "--project", proj, "--json"], env);
    const after = fs.readFileSync(cfg);
    const expect = APPEND.includes(stem) ? "append"
      : NOOP.includes(stem) ? "noop" : "refuse";
    let ok = false;
    if (expect === "append") {
      ok = bindRun.status === 0 && after.length > source.length
        && after.subarray(0, source.length).equals(source);
    } else if (expect === "noop") {
      ok = bindRun.status === 0 && after.equals(source)
        && JSON.parse(bindRun.stdout).changed === false;
    } else {
      ok = bindRun.status === 2 && after.equals(source)
        && !fs.existsSync(path.join(proj, "usb.agents.json"));
    }
    check(`codex fixture ${stem}: ${expect}`, ok,
      `exit=${bindRun.status} size ${source.length}->${after.length} ` +
      `stderr=${(bindRun.stderr || "").slice(0, 200)}`);

    if (expect === "append" && ok) {
      const verifyRun = run(["verify", "--agent", "codex", "--project", proj, "--json"], env);
      const removeRun = run(["remove", "--agent", "codex", "--project", proj, "--json"]);
      check(`codex fixture ${stem}: verify + remove restore the original bytes`,
        verifyRun.status === 0 && removeRun.status === 0
        && fs.readFileSync(cfg).equals(source),
        `verify=${verifyRun.status} remove=${removeRun.status} ` +
        `restored=${fs.readFileSync(cfg).equals(source)}`);
    }
  }

  // The freeze means byte preservation, not just semantic equality.
  const crlfText = fs.readFileSync(path.join(fixtures, "04-crlf.toml")).toString("utf8");
  check("codex corpus: the CRLF fixture still carries CRLF",
    crlfText.includes("\r\n") && !crlfText.replace(/\r\n/g, "").includes("\n"));
  const noEolText = fs.readFileSync(path.join(fixtures, "05-no-final-newline.toml")).toString("utf8");
  check("codex corpus: the missing-final-newline fixture still has none",
    !noEolText.endsWith("\n"));

  // ---- Codex: the trust gate -------------------------------------------------
  const trustProj = path.join(tmp, "codex-trust");
  fs.mkdirSync(trustProj, { recursive: true });
  const unknownHome = path.join(tmp, "codex-home-unknown");
  const untrustedHome = path.join(tmp, "codex-home-untrusted");
  const trustedHome = path.join(tmp, "codex-home-trusted");

  const unknownEnv = codexEnv(trustProj, null, unknownHome);
  const unknownBind = run(["bind", "--agent", "codex", "--project", trustProj, "--json"], unknownEnv);
  check("codex trust: an unknown trust value is refused, fail-closed",
    unknownBind.status === 2 && /trust is 'unknown'/.test(unknownBind.stderr || "")
    && !fs.existsSync(path.join(trustProj, ".codex")),
    `exit=${unknownBind.status} stderr=${(unknownBind.stderr || "").slice(0, 250)}`);

  const untrustedEnv = codexEnv(trustProj, "untrusted", untrustedHome);
  const untrustedBind = run(["bind", "--agent", "codex", "--project", trustProj, "--json"],
    untrustedEnv);
  check("codex trust: an explicitly untrusted project is refused",
    untrustedBind.status === 2 && /trust is 'untrusted'/.test(untrustedBind.stderr || ""),
    `exit=${untrustedBind.status} stderr=${(untrustedBind.stderr || "").slice(0, 250)}`);

  const trustedEnv = codexEnv(trustProj, "trusted", trustedHome);
  const userFile = path.join(trustedHome, "config.toml");
  const userBeforeBind = fs.readFileSync(userFile);
  const trustedBind = run(["bind", "--agent", "codex", "--project", trustProj, "--json"],
    trustedEnv);
  check("codex trust: a trusted project binds, and reports effective: true",
    trustedBind.status === 0 && JSON.parse(trustedBind.stdout).trust === "trusted"
    && JSON.parse(trustedBind.stdout).effective === true,
    `exit=${trustedBind.status} stderr=${(trustedBind.stderr || "").slice(0, 250)}`);
  check("codex trust: bind never writes the user-level config",
    fs.readFileSync(userFile).equals(userBeforeBind));

  // The user revokes trust. The artifact is intact; the binding is not effective,
  // and verify says so instead of reporting a clean binding.
  codexEnv(trustProj, "untrusted", trustedHome);
  const afterFlip = run(["verify", "--agent", "codex", "--project", trustProj, "--json"],
    { CODEX_HOME: trustedHome });
  let flipDoc = null;
  try {
    flipDoc = JSON.parse(afterFlip.stdout);
  } catch {
    flipDoc = null;
  }
  check("codex trust: verify separates ok from effective when trust is revoked",
    afterFlip.status === 1 && flipDoc && flipDoc.ok === false
    && flipDoc.effective === false && flipDoc.trust === "untrusted"
    && flipDoc.checks.some((c) => c.id === "project-trusted" && !c.ok)
    && flipDoc.checks.some((c) => c.id === "entry-present" && c.ok),
    `exit=${afterFlip.status} ` +
    `failed=${JSON.stringify((flipDoc?.checks ?? []).filter((c) => !c.ok).map((c) => c.id))}`);

  // ---- Cross-agent: JSON and TOML in one project ----------------------------
  const cross = path.join(tmp, "cross-agent");
  fs.mkdirSync(cross, { recursive: true });
  const crossEnv = codexEnv(cross, "trusted", path.join(tmp, "codex-home-cross"));
  const claudeBind = run(["bind", "--agent", "claude-code", "--project", cross, "--json"]);
  const codexBind = run(["bind", "--agent", "codex", "--project", cross, "--json"], crossEnv);
  const claudeVerify = run(["verify", "--agent", "claude-code", "--project", cross, "--json"]);
  const codexVerify = run(["verify", "--agent", "codex", "--project", cross, "--json"], crossEnv);
  check("cross-agent: Claude Code and Codex coexist in one project",
    claudeBind.status === 0 && codexBind.status === 0
    && claudeVerify.status === 0 && codexVerify.status === 0
    && JSON.parse(fs.readFileSync(path.join(cross, "usb.agents.json"), "utf8")).bindings.length === 2,
    `bind=${claudeBind.status}/${codexBind.status} verify=${claudeVerify.status}/${codexVerify.status}`);

  let cdoc = null;
  let xdoc = null;
  try {
    cdoc = JSON.parse(claudeVerify.stdout);
    xdoc = JSON.parse(codexVerify.stdout);
  } catch {
    cdoc = null;
    xdoc = null;
  }
  check("cross-agent: the locators differ (#mcpServers vs #mcp_servers)",
    cdoc && xdoc && cdoc.unit && xdoc.unit
    && cdoc.unit.source.endsWith("#mcpServers/usb")
    && xdoc.unit.source.endsWith("#mcp_servers/usb"),
    `claude=${cdoc?.unit?.source} codex=${xdoc?.unit?.source}`);

  const crossRemove = run(["remove", "--agent", "claude-code", "--project", cross, "--json"]);
  const codexAfter = run(["verify", "--agent", "codex", "--project", cross, "--json"], crossEnv);
  check("cross-agent: removing Claude Code leaves Codex bound",
    crossRemove.status === 0 && codexAfter.status === 0
    && !fs.existsSync(path.join(cross, ".mcp.json"))
    && fs.existsSync(path.join(cross, ".codex", "config.toml")),
    `remove=${crossRemove.status} verify=${codexAfter.status}`);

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
  console.log(`agent binding checks passed (${AGENTS.length} agents x 12 cases, `
    + "20 codex fixtures, trust gate, cross-agent)");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
