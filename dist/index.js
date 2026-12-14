// src/landrun.ts
import fs3 from "node:fs";
import os5 from "node:os";
import path4 from "node:path";
import { Type } from "typebox";
import { createBashToolDefinition } from "@earendil-works/pi-coding-agent";

// src/config.ts
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
var defaults = {
  enabled: true,
  extraReadPaths: [],
  extraWritePaths: [],
  envIgnore: [],
  timeout: 600
};
var FIELD_KEYS = ["enabled", "extraReadPaths", "extraWritePaths", "envIgnore", "timeout"];
function expandTilde(p) {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}
function readLevel(file, warnings) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return {};
  }
  try {
    return JSON.parse(text);
  } catch (e) {
    warnings.push(`${file}: invalid JSON (${e.message}), ignoring this level`);
    return {};
  }
}
async function loadLandrunConfig(cwd) {
  const warnings = [];
  const global = readLevel(path.join(os.homedir(), ".pi", "agent", "landrun.json"), warnings);
  const project = readLevel(path.join(cwd, ".pi", "landrun.json"), warnings);
  const merged = { ...defaults };
  for (const key of FIELD_KEYS) {
    const value = project[key] ?? global[key];
    if (value !== void 0) merged[key] = value;
  }
  if (merged.timeout <= 0 || !Number.isFinite(merged.timeout)) {
    warnings.push(`invalid timeout ${merged.timeout}, using default`);
    merged.timeout = defaults.timeout;
  }
  merged.extraReadPaths = merged.extraReadPaths.map(expandTilde);
  merged.extraWritePaths = merged.extraWritePaths.map(expandTilde);
  return { ...merged, warnings };
}

// src/policy.ts
import os2 from "node:os";
import path2 from "node:path";
function policyDirGroups(cfg, cwd, env = process.env) {
  const home = env.HOME && env.HOME !== "" ? env.HOME : os2.homedir();
  const ignore = cfg.envIgnore.map((re) => new RegExp(re));
  return {
    rwx: [cwd, "/tmp", "/var/tmp", `${home}/.pi`, `${home}/.local`, ...cfg.extraWritePaths],
    ro: ["/etc", "/usr/share", "/proc", "/sys", `${home}/.pi`, `${home}/.local`, ...cfg.extraReadPaths],
    rw: ["/dev/null", "/dev/shm"],
    rox: ["/usr", "/bin", "/sbin", "/lib", "/lib64"]
  };
}
function envIgnoreRegexp(cfg) {
  return cfg.envIgnore.map((re) => new RegExp(re));
}
function buildLandrunArgs(cfg, cwd, grants = [], env = process.env) {
  const ignore = envIgnoreRegexp(cfg);
  const groups = policyDirGroups(cfg, cwd, env);
  const unix = ["/run/systemd/resolve"];
  const g = [...groups.rwx];
  for (const grant of grants) {
    const p = path2.resolve(grant.path);
    if (p.startsWith("/dev/") || p.startsWith("/proc/") || p.startsWith("/sys/")) continue;
    g.push(p);
  }
  const envKeys = Object.keys(env).filter((k) => env[k] !== void 0).filter((k) => !ignore.some((re) => re.test(k))).sort();
  const argv = ["--ignore-missing", "--best-effort"];
  argv.push("--unrestricted-network");
  for (const u of unix) argv.push("--unix", u);
  for (const group of [
    ["--rwx", g],
    ["--ro", groups.ro],
    ["--rw", groups.rw],
    ["--rox", groups.rox]
  ]) {
    if (group[1].length > 0) argv.push(group[0], group[1].join(","));
  }
  argv.push("--add-exec");
  for (const key of envKeys) argv.push("--env", key);
  return argv;
}

// src/hint.ts
var DENIAL_EXIT_CODES = /* @__PURE__ */ new Set([1, 126]);
function looksLikeSandboxDenial(exitCode, stdoutTail, stderrTail) {
  if (exitCode === 0) return false;
  if (exitCode !== null && !DENIAL_EXIT_CODES.has(exitCode)) return false;
  const output = `${stdoutTail}
${stderrTail}`;
  return /permission denied|operation not permitted|\beacces\b/i.test(output);
}
var MAX_SUGGESTED = 3;
function extractPaths(output) {
  const re = /(?:^|\s|['"(])((?:\/|~\/)[^\s'"#:|;&<>()[\]]+)/g;
  const seen = /* @__PURE__ */ new Set();
  const out = [];
  let m;
  re.lastIndex = 0;
  while ((m = re.exec(output)) !== null) {
    let p = m[1].replace(/[.,;:!?)"'`]+$/, "");
    if (p === "" || p === "/") continue;
    if (seen.has(p)) continue;
    seen.add(p);
    out.push(p);
  }
  return out.slice(-MAX_SUGGESTED).reverse();
}
function buildHint(output) {
  const paths = extractPaths(output);
  if (paths.length === 0) {
    return "\n\n[pi-landrun] This command ran inside the landrun sandbox and hit filesystem permissions. The output does not name a path \u2014 identify the denied path from the output above, or run it with details, and call the grant tool with that path, or rerun the command.";
  }
  const listed = paths.map((p) => `- suggested path: ${p}`).join("\n");
  return `

[pi-landrun] This command ran inside the landrun sandbox and hit filesystem permissions. If one of these is what you need, call the grant tool with it,
${listed}
then rerun the command. If the path you need is not listed, identify it from the output above and grant it explicitly.`;
}

// src/landrunOps.ts
import { spawn, spawnSync } from "node:child_process";
function detectAbi(landrunBin, run = () => {
  const r = spawnSync(landrunBin, ["--log-level", "debug", "--rox", "/usr", "--", "/bin/true"], {
    encoding: "utf8",
    timeout: 3e4
  });
  if (r.error) throw new Error(`pi-landrun: cannot run ${landrunBin}: ${r.error.message}`);
  return { stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}) {
  const { stdout, stderr } = run();
  const combined = `${stdout}
${stderr}`;
  const m = /Detected Landlock ABI v(\d+)/.exec(combined);
  if (!m) {
    throw new Error(`pi-landrun: could not detect Landlock ABI (is landrun supported?). Output: ${combined.slice(0, 300)}`);
  }
  const abi = Number(m[1]);
  return { abi, netTight: abi >= 10 };
}
function killSignalNumber(name) {
  const map = { SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 };
  return map[name] ?? 15;
}
function createLandrunOperations(opts) {
  const TAIL_BYTES = 8192;
  let stdoutTail = "";
  let stderrTail = "";
  let chain = Promise.resolve();
  const ops = {
    async exec(command, cwd, options) {
      const run = () => execOnce(command, cwd, options);
      const result = chain.then(run, run);
      chain = result.catch(() => {
      });
      return result;
    }
  };
  async function execOnce(command, cwd, options) {
    stdoutTail = "";
    stderrTail = "";
    const shell = opts.shellPath ?? "/bin/bash";
    const args = [...opts.getArgs(), "--", shell, "-c", command];
    return await new Promise((resolve, reject) => {
      const child = spawn(opts.landrunBin, args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
      let settled = false;
      const fail = (message) => {
        if (!settled) {
          settled = true;
          reject(new Error(message));
        }
      };
      const done = (exitCode) => {
        if (!settled) {
          settled = true;
          resolve({ exitCode });
        }
      };
      child.on("error", (e) => {
        fail(
          e.code === "ENOENT" ? `pi-landrun: sandbox binary unavailable at ${opts.landrunBin}` : `pi-landrun: ${e.message}`
        );
      });
      if (child.stdout)
        child.stdout.on("data", (d) => {
          stdoutTail = (stdoutTail + d.toString()).slice(-TAIL_BYTES);
          options.onData(d);
        });
      if (child.stderr)
        child.stderr.on("data", (d) => {
          stderrTail = (stderrTail + d.toString()).slice(-TAIL_BYTES);
          options.onData(d);
        });
      let timer;
      const timeoutMs = options.timeout;
      if (timeoutMs && timeoutMs > 0) {
        timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
      }
      options.signal?.addEventListener("abort", () => child.kill("SIGKILL"), { once: true });
      child.on("close", (code, signal) => {
        if (timer) clearTimeout(timer);
        done(code ?? (signal ? 128 + killSignalNumber(signal) : null));
      });
    });
  }
  return Object.assign(ops, {
    getLastTail() {
      return { stdoutTail, stderrTail };
    }
  });
}

// src/dialog.ts
import fs2 from "node:fs";
import os3 from "node:os";
import path3 from "node:path";

// src/inputDialog.ts
import { Input } from "@earendil-works/pi-tui";
function inputOverlayComponent(tui, theme, done, title, prefill) {
  const input = new Input({ prompt: "> " });
  input.setValue(prefill);
  input.onSubmit = (value) => {
    const trimmed = value.trim();
    if (trimmed === "") {
      done(void 0);
      return;
    }
    done(trimmed);
  };
  input.onEscape = () => done(void 0);
  let cachedLines;
  const refresh = () => {
    cachedLines = void 0;
    tui.requestRender();
  };
  return {
    input,
    render(width) {
      if (cachedLines) return cachedLines;
      const lines2 = [
        theme.fg("accent", "\u2500".repeat(width)),
        theme.fg("text", title),
        ...input.render(width).map((l) => ` ${l}`),
        theme.fg("dim", "Enter to allow what's shown (edit it if you want) \u2022 Esc to cancel"),
        theme.fg("accent", "\u2500".repeat(width))
      ];
      cachedLines = lines2;
      return lines2;
    },
    invalidate: () => {
      cachedLines = void 0;
    },
    handleInput(data) {
      input.handleInput(data);
      refresh();
    }
  };
}
async function askPathInput(ui, title, prefill) {
  if (typeof ui.custom !== "function") {
    return await ui.input(title, prefill);
  }
  return await ui.custom(
    (tui, theme, _kb, done) => inputOverlayComponent(tui, theme, done, title, prefill),
    { blocked: { kind: "question", message: title } }
  );
}

// src/dialog.ts
function expandTilde2(p) {
  if (p === "~") return os3.homedir();
  if (p.startsWith("~/")) return path3.join(os3.homedir(), p.slice(2));
  return p;
}
var PATH_ALLOW = "Allow a path for this session";
var PREFIX_ALLOW = "Allow a prefix for this session";
var DENY = "Deny";
async function askAccessDialog(ui, basePath, ownerTool) {
  const title = "Access outside sandbox";
  const choice = await ui.select(title, [PATH_ALLOW, PREFIX_ALLOW, DENY]);
  if (!choice || choice === DENY) return void 0;
  if (choice === PREFIX_ALLOW) {
    let preset;
    try {
      preset = fs2.statSync(basePath).isDirectory() ? basePath : path3.dirname(basePath);
    } catch {
      preset = path3.dirname(basePath);
    }
    const entered2 = await askPathInput(ui, "Prefix to allow (directory)", preset);
    if (entered2 === void 0 || entered2.trim() === "") return void 0;
    return { tool: ownerTool, kind: "prefix", path: path3.resolve(expandTilde2(entered2.trim())) };
  }
  const entered = await askPathInput(ui, "Path to allow", basePath);
  if (entered === void 0 || entered.trim() === "") return void 0;
  return { tool: ownerTool, kind: "path", path: path3.resolve(expandTilde2(entered.trim())) };
}

// src/allowlists.ts
var OUTSIDE_ALLOWLIST = [
  "/dev/null",
  "/dev/stdin",
  "/dev/stdout",
  "/dev/stderr",
  "/dev/tty"
];
var READ_ALLOWLIST = [
  "/tmp",
  "/var/tmp",
  "/var/cache",
  "/etc",
  "/usr/share",
  "/proc",
  "/sys",
  "/usr",
  "/bin",
  "/sbin",
  "/lib",
  "/lib64"
];

// src/persist.ts
var GRANTS_ENTRY_TYPE = "pi-landrun.grants";
var EMPTY = { grants: [], gateApproved: [] };
function isEntry(x) {
  return typeof x === "object" && x !== null && typeof x.tool === "string" && (x.kind === "path" || x.kind === "prefix") && typeof x.path === "string";
}
function isRecordData(x) {
  return typeof x === "object" && x !== null && x.v === 1 && Array.isArray(x.grants) && x.grants.every(isEntry) && Array.isArray(x.gateApproved) && x.gateApproved.every(isEntry);
}
function appendGrantRecord(pi, grants, gateApproved) {
  if (typeof pi?.appendEntry !== "function") return false;
  const data = { v: 1, grants: [...grants], gateApproved: [...gateApproved] };
  try {
    pi.appendEntry(GRANTS_ENTRY_TYPE, data);
    return true;
  } catch {
    return false;
  }
}
function loadGrantRecord(sm) {
  if (typeof sm !== "object" || sm === null) return { ...EMPTY };
  const getEntries = typeof sm.getBranch === "function" ? sm.getBranch.bind(sm) : typeof sm.getEntries === "function" ? sm.getEntries.bind(sm) : void 0;
  if (!getEntries) return { ...EMPTY };
  try {
    const entries = getEntries();
    if (!Array.isArray(entries)) return { ...EMPTY };
    for (let i = entries.length - 1; i >= 0; i--) {
      const entry = entries[i];
      if (entry?.type !== "custom" || entry.customType !== GRANTS_ENTRY_TYPE) continue;
      if (isRecordData(entry.data)) {
        return { grants: entry.data.grants, gateApproved: entry.data.gateApproved };
      }
    }
  } catch {
  }
  return { ...EMPTY };
}

// src/describe.ts
import os4 from "node:os";
function lines(title, entries) {
  return [`${title}:`, ...entries.length ? entries.map((e) => `  - ${e}`) : ["  - (none)"]];
}
function describeEffectiveAccess(cfg, cwd, grants, gateApproved) {
  const home = os4.homedir();
  const groups = policyDirGroups(
    { enabled: true, extraReadPaths: cfg.extraReadPaths, extraWritePaths: cfg.extraWritePaths, envIgnore: [], timeout: 600 },
    cwd,
    { HOME: home }
  );
  const out = [];
  out.push(...lines("sandbox (bash: read+write)", groups.rwx));
  out.push(...lines("sandbox (bash: read-only)", groups.ro.filter((d) => !groups.rwx.includes(d))));
  out.push(...lines("file gate (read without prompt)", [...READ_ALLOWLIST, ...OUTSIDE_ALLOWLIST]));
  out.push(...lines("session grants", [
    ...grants.map((e) => describeEntry(e, "sandbox")),
    ...gateApproved.map((e) => describeEntry(e, "gate"))
  ]));
  return out.join("\n");
  function describeEntry(e, scope) {
    const kind = e.kind === "prefix" ? `prefix (covers ${e.path}/**)` : "path";
    return `${e.tool} ${scope} ${kind} ${e.path}`;
  }
}

// src/landrun.ts
function isInside(root, candidate) {
  const rel = path4.relative(root, candidate);
  return rel === "" || !rel.startsWith("../") && rel !== ".." && !path4.isAbsolute(rel);
}
function expandTilde3(p) {
  if (p === "~") return os5.homedir();
  if (p.startsWith("~/")) return path4.join(os5.homedir(), p.slice(2));
  return p;
}
function fileGateReason(tool, rawPath, cwd, cfg = {
  extraReadPaths: [],
  extraWritePaths: []
}) {
  let p = String(rawPath ?? "").trim().replace(/:\d+$/, "");
  if (p === "") return null;
  p = expandTilde3(p);
  const resolved = path4.resolve(cwd, p);
  if (isInside(cwd, resolved)) return null;
  const policyDirs = ["/tmp", "/var/tmp", `${os5.homedir()}/.pi`, `${os5.homedir()}/.local`, ...OUTSIDE_ALLOWLIST];
  if (tool === "read") policyDirs.push(...READ_ALLOWLIST, ...cfg.extraReadPaths);
  else policyDirs.push(...cfg.extraWritePaths);
  for (const base of policyDirs) {
    if (resolved === base || resolved.startsWith(base + "/")) return null;
  }
  return resolved;
}
function findLandrunBin() {
  const candidates = [path4.join(os5.homedir(), ".pi", "agent", "bin", "landrun")];
  for (const candidate of candidates) {
    try {
      fs3.accessSync(candidate, fs3.constants.X_OK);
      return candidate;
    } catch {
    }
  }
  for (const dir of (process.env.PATH ?? "").split(":")) {
    if (!dir) continue;
    const candidate = path4.join(dir, "landrun");
    try {
      fs3.accessSync(candidate, fs3.constants.X_OK);
      return candidate;
    } catch {
    }
  }
  return void 0;
}
function isCovered(entries, tool, resolved) {
  return entries.some(
    (e) => e.tool === tool && (resolved === e.path || e.kind === "prefix" && resolved.startsWith(e.path.endsWith("/") ? e.path : e.path + "/"))
  );
}
var MISSING_BIN = "/.landrun-missing";
function piLandrun(pi) {
  const linux = process.platform === "linux";
  const cwd = process.cwd();
  let cfg = {
    enabled: true,
    extraReadPaths: [],
    extraWritePaths: [],
    envIgnore: [],
    timeout: 600,
    warnings: []
  };
  let sandboxActive = linux;
  let netAllowed = true;
  let blockMode = false;
  let abiInfo;
  const grants = [];
  const gateApproved = [];
  const record = () => appendGrantRecord(pi, grants, gateApproved);
  const seed = (sm) => {
    const loaded = loadGrantRecord(sm);
    grants.length = 0;
    grants.push(...loaded.grants);
    gateApproved.length = 0;
    gateApproved.push(...loaded.gateApproved);
  };
  const getArgs = () => {
    const argv = buildLandrunArgs(cfg, cwd, grants);
    if (!netAllowed) return argv.filter((a) => a !== "--unrestricted-network");
    return argv;
  };
  const createOps = (bin2) => createLandrunOperations({ landrunBin: bin2, getArgs });
  let bin = findLandrunBin() ?? MISSING_BIN;
  let sandOps = createOps(bin);
  const syncStatus = (ui) => {
    let icon = "\u{1F512}";
    let color = "success";
    if (!linux) {
      icon = "n/a";
      color = "muted";
    } else if (blockMode) {
      icon = "\u{1F6AB} blocked";
      color = "error";
    } else if (!sandboxActive) {
      icon = "\u{1F513} yolo";
      color = "error";
    } else if (!netAllowed) {
      icon = "\u{1F512}\u{1F4E1}";
      color = "warning";
    }
    const text = `landrun: ${icon}`;
    const colored = ui.theme?.fg?.(color, text) ?? text;
    ui.setStatus?.("pi-landrun", colored);
  };
  pi.registerCommand("yolo", {
    description: "Toggle the landrun sandbox off entirely (yolo mode)",
    handler: async (_args, ctx) => {
      sandboxActive = !sandboxActive;
      ctx.ui.notify(
        sandboxActive ? "pi-landrun: sandbox active" : "pi-landrun: YOLO \u2014 sandbox disabled (/yolo again to re-enable)",
        "info"
      );
      syncStatus(ctx.ui);
    }
  });
  pi.registerCommand("net", {
    description: "Toggle network restriction inside the sandbox (/net on, /net off)",
    handler: async (args, ctx) => {
      const arg = args.trim().split(/\s+/)[0];
      if (arg === "on" || arg === "off") netAllowed = arg === "on";
      else netAllowed = !netAllowed;
      if (!netAllowed && (!abiInfo || !abiInfo.netTight)) {
        ctx.ui.notify("pi-landrun: network restricted \u2014 TCP denied, UDP/DNS still allowed (kernel ABI <10)", "info");
      } else if (!netAllowed) {
        ctx.ui.notify("pi-landrun: network restricted (TCP+UDP denied)", "info");
      } else {
        ctx.ui.notify("pi-landrun: network allowed", "info");
      }
      syncStatus(ctx.ui);
    }
  });
  pi.registerCommand("grants", {
    description: "Show the currently effective landrun permissions (policy, config extras, session grants)",
    handler: async (_args, ctx) => {
      ctx.ui.notify(
        describeEffectiveAccess(cfg, ctx.cwd ?? cwd, grants, gateApproved),
        "info"
      );
    }
  });
  pi.on("session_start", async (_event, ctx) => {
    if (process.platform !== "linux") {
      ctx.ui.notify(`pi-landrun: unsupported on ${process.platform}, sandbox off`, "warning");
      return;
    }
    cfg = await loadLandrunConfig(ctx.cwd ?? cwd);
    for (const w of cfg.warnings) ctx.ui.notify(`pi-landrun: ${w}`, "warning");
    if (!cfg.enabled) sandboxActive = false;
    const found = findLandrunBin();
    if (!found) {
      blockMode = true;
      ctx.ui.notify(
        "pi-landrun: landrun binary not found \u2014 bash calls will be BLOCKED until it is available (~/.pi/agent/bin/landrun)",
        "warning"
      );
    } else {
      if (found !== bin) {
        bin = found;
        sandOps = createOps(bin);
      }
      try {
        abiInfo = detectAbi(bin);
      } catch (e) {
        blockMode = true;
        ctx.ui.notify(`pi-landrun: ${e.message}`, "warning");
      }
    }
    seed(ctx.sessionManager);
    syncStatus(ctx.ui);
  });
  pi.on("tool_call", async (event, ctx) => {
    if (!linux || !sandboxActive) return void 0;
    const tool = String(event.toolName ?? "").toLowerCase();
    if (tool !== "read" && tool !== "write" && tool !== "edit") return void 0;
    const target = event.input?.path;
    const reason = fileGateReason(tool, String(target ?? ""), ctx.cwd ?? cwd, cfg);
    if (!reason) return void 0;
    if (isCovered(gateApproved, tool, reason) || isCovered(grants, tool, reason)) return void 0;
    if (!ctx.hasUI) {
      return {
        block: true,
        reason: `pi-landrun: "${tool}" targets a path outside the working directory/policy (${reason}) and cannot be approved in non-interactive mode.`
      };
    }
    const entry = await askAccessDialog(ctx.ui, reason, tool);
    if (!entry) return { block: true, reason: `pi-landrun: user denied ${tool} access to ${reason}` };
    gateApproved.push(entry);
    record();
    return void 0;
  });
  const localDef = createBashToolDefinition(cwd);
  const unsandboxedDescription = "If true, run this command outside the sandbox. Use when you know the command requires unsandboxed access (e.g., podman, docker, buildah, nerdctl) or when retrying a command that previously failed with sandbox errors like 'Read-only file system' or 'Permission denied'. Do NOT use unsandboxed for ordinary commands.";
  const errResult = (text) => ({
    content: [{ type: "text", text }],
    details: void 0,
    isError: true
  });
  pi.registerTool({
    name: "bash",
    label: "Bash",
    description: (localDef.description ?? "Run a shell command in the current working directory.") + "\n\nThis tool runs commands inside a Landlock sandbox by default: the working directory, /tmp, ~/.pi and ~/.local are read-write; system binaries are executable; /etc, /usr/share, /proc and /sys are readable; ANYTHING ELSE is denied \u2014 including most of $HOME. If a command fails with 'Permission denied' for a path outside this policy, call the `grant` tool with that path to ask the user, then rerun. Set `unsandboxed: true` only for container tools or retrying sandbox-related failures; the user will confirm each time.",
    parameters: Type.Object({
      command: Type.String(),
      timeout: Type.Optional(Type.Number()),
      unsandboxed: Type.Optional(Type.Boolean({ description: unsandboxedDescription, default: false }))
    }),
    execute: async (toolCallId, params, signal, onUpdate, ctx) => {
      const input = params;
      if (input.unsandboxed === true) {
        if (!ctx.hasUI) {
          return errResult("pi-landrun: unsandboxed execution is blocked in non-interactive mode.");
        }
        const ok = await ctx.ui.confirm(
          "Run outside sandbox",
          `The agent wants to run this command outside the sandbox:

$ ${input.command}

Allow?`
        );
        if (!ok) {
          return errResult("pi-landrun: user denied unsandboxed execution. Run it sandboxed instead.");
        }
        return await localDef.execute(toolCallId, input, signal, onUpdate, ctx);
      }
      if (!sandboxActive) {
        return await localDef.execute(toolCallId, input, signal, onUpdate, ctx);
      }
      if (blockMode || bin === MISSING_BIN || !sandOps) {
        return errResult(
          "pi-landrun: sandbox is on but the landrun binary is unavailable, so this command could not be run inside OR outside the sandbox. The user must provide ~/.pi/agent/bin/landrun."
        );
      }
      const sandboxedDef = createBashToolDefinition(cwd, { operations: sandOps });
      const result = await sandboxedDef.execute(toolCallId, input, signal, onUpdate, ctx);
      const { stdoutTail, stderrTail } = sandOps.getLastTail();
      const output = `${stdoutTail}
${stderrTail}`;
      if (looksLikeSandboxDenial(null, stdoutTail, stderrTail)) {
        const suggestions = extractPaths(output);
        const allGranted = suggestions.length > 0 && suggestions.every((p) => isCovered(grants, "bash", p));
        const hint = allGranted ? `[pi-landrun] path${suggestions.length > 1 ? "s" : ""} ${suggestions.join(", ")} ${suggestions.length > 1 ? "are" : "is"} already granted but still failing \u2014 likely a prefix/file mismatch; report to the user before retrying.` : buildHint(output);
        result.content.push({ type: "text", text: hint });
      }
      return result;
    }
  });
  pi.registerTool({
    name: "grant",
    label: "Grant sandbox access",
    description: "Ask the user to grant filesystem access that the landrun sandbox denied. Pass the path that showed up in the permission-denied output. The user can allow the path itself, an ancestor prefix (whole session), or deny. After a grant, RERUN the denied command.",
    parameters: Type.Object({
      path: Type.String({ description: "Absolute path that was denied by the sandbox" })
    }),
    execute: async (_toolCallId, params, _signal, _onUpdate, ctx) => {
      const grantOk = (text) => ({
        content: [{ type: "text", text }],
        details: void 0
      });
      if (!ctx.hasUI) {
        return errResult("pi-landrun: grants require interactive pi; ask the user to run pi interactively and grant access themselves.");
      }
      let p = expandTilde3(params.path.trim());
      p = path4.resolve(ctx.cwd ?? cwd, p);
      if (!fs3.existsSync(p)) {
        return errResult(`pi-landrun: "${p}" does not exist \u2014 the path is probably wrong. Re-read the command output and grant the path that was actually denied.`);
      }
      const entry = await askAccessDialog(ctx.ui, p, "bash");
      if (!entry) {
        return errResult(`pi-landrun: user denied access to ${p}. Do not ask again for it this session; find another way.`);
      }
      grants.push(entry);
      record();
      return grantOk(
        `pi-landrun: granted ${entry.path}${entry.kind === "prefix" ? " (and everything under it)" : ""} for this session. Rerun the command now.`
      );
    }
  });
}
export {
  piLandrun as default,
  fileGateReason,
  isCovered
};
