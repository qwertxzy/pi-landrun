/**
 * pi-landrun — Landlock sandbox for pi's bash tool.
 *
 * Design: docs/superpowers/specs/2026-11-29-landrun-bash-sandbox-design.md
 * Spike findings: docs/spike-notes.md
 *
 * Replaces the built-in bash tool: agent-run commands run inside landrun
 * (kernel Landlock ruleset). Denials surface as EACCES in the command
 * output; the agent can call the `grant` tool to ask the user — allow the
 * path, allow an editable prefix (whole session), or deny.
 *
 * Commands: /yolo (toggle sandbox off entirely), /net (toggle network).
 *
 * Non-Linux or missing landrun: sandbox blocked — never silently unsandboxed.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Type } from "typebox";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { createBashToolDefinition } from "@earendil-works/pi-coding-agent";
import { loadLandrunConfig, type LandrunConfig, type LoadedConfig } from "./config.ts";
import { buildLandrunArgs, type Grant } from "./policy.ts";
import { buildHint, extractPaths, looksLikeSandboxDenial } from "./hint.ts";
import { createLandrunOperations, detectAbi, type AbiInfo } from "./landrunOps.ts";
import { appendGrantRecord, loadGrantRecord, type AccessEntry } from "./persist.ts";
import { describeEffectiveAccess } from "./describe.ts";

export type { AccessEntry } from "./persist.ts";

// Outside-cwd locations considered harmless for the file-tool gate
// (ported from the retired workspace-guard).
const OUTSIDE_ALLOWLIST = [
	"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty",
];

// The sandbox READS these (policy ro/rox groups) — the read tool needs no prompt for them.
const READ_ALLOWLIST = [
	"/tmp", "/var/tmp", "/var/cache",
	"/etc", "/usr/share", "/proc", "/sys",
	"/usr", "/bin", "/sbin", "/lib", "/lib64",
];

function isInside(root: string, candidate: string): boolean {
	const rel = path.relative(root, candidate);
	return rel === "" || (!rel.startsWith("../") && rel !== ".." && !path.isAbsolute(rel));
}

function expandTilde(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

export function fileGateReason(
	tool: string,
	rawPath: string,
	cwd: string,
	cfg: Pick<LandrunConfig, "extraReadPaths" | "extraWritePaths"> = {
		extraReadPaths: [],
		extraWritePaths: [],
	},
): string | null {
	let p = String(rawPath ?? "").trim().replace(/:\d+$/, "");
	if (p === "") return null;
	p = expandTilde(p);
	const resolved = path.resolve(cwd, p);
	if (isInside(cwd, resolved)) return null;
	const policyDirs = ["/tmp", "/var/tmp", `${os.homedir()}/.pi`, `${os.homedir()}/.local`, ...OUTSIDE_ALLOWLIST];
	// reads additionally skip the policy's own ro groups
	if (tool === "read") policyDirs.push(...READ_ALLOWLIST, ...cfg.extraReadPaths);
	else policyDirs.push(...cfg.extraWritePaths);
	for (const base of policyDirs) {
		if (resolved === base || resolved.startsWith(base + "/")) return null;
	}
	return resolved;
}

/**
 * The shared access dialog: allow the path (default, Enter), allow an
 * editable prefix (whole session), or deny. Returns an AccessEntry owned by
 * tool, or undefined on deny/abort.
 */
async function askAccessDialog(
	ui: { select(title: string, options: string[]): Promise<string | undefined>; input(title: string, placeholder?: string): Promise<string | undefined> },
	basePath: string,
	ownerTool: string,
): Promise<AccessEntry | undefined> {
	const choice = await ui.select("Access outside sandbox", [
		`Allow ${basePath} for this session`,
		"Allow a prefix for this session",
		"Deny",
	]);
	if (!choice || choice === "Deny") return undefined;
	if (choice === "Allow a prefix for this session") {
		const prefill = fs.statSync(basePath).isDirectory() ? basePath : path.dirname(basePath);
		const entered = await ui.input("Prefix to allow (directory)", prefill);
		if (entered === undefined || entered.trim() === "") return undefined;
		return { tool: ownerTool, kind: "prefix", path: path.resolve(expandTilde(entered.trim())) };
	}
	return { tool: ownerTool, kind: "path", path: basePath };
}

function findLandrunBin(): string | undefined {
	const candidates = [path.join(os.homedir(), ".pi", "agent", "bin", "landrun")];
	for (const candidate of candidates) {
		try {
			fs.accessSync(candidate, fs.constants.X_OK);
			return candidate;
		} catch {
			/* next */
		}
	}
	for (const dir of (process.env.PATH ?? "").split(":")) {
		if (!dir) continue;
		const candidate = path.join(dir, "landrun");
		try {
			fs.accessSync(candidate, fs.constants.X_OK);
			return candidate;
		} catch {
			/* next */
		}
	}
	return undefined;
}

/** True when the entry list covers the resolved path for this tool. */
export function isCovered(entries: readonly AccessEntry[], tool: string, resolved: string): boolean {
	return entries.some(
		(e) =>
			e.tool === tool &&
			(resolved === e.path ||
				(e.kind === "prefix" && resolved.startsWith(e.path.endsWith("/") ? e.path : e.path + "/"))),
	);
}

const MISSING_BIN = "/.landrun-missing";

export default function piLandrun(pi: ExtensionAPI) {
	const linux = process.platform === "linux";
	const cwd = process.cwd();
	let cfg: LoadedConfig = {
		enabled: true, extraReadPaths: [], extraWritePaths: [], envIgnore: [], timeout: 600, warnings: [],
	};
	let sandboxActive = linux;
	let netAllowed = true;
	let blockMode = false; // landrun unusable while sandbox on
	let abiInfo: AbiInfo | undefined;
	const grants: AccessEntry[] = []; // sandbox ruleset entries (tool "bash")
	const gateApproved: AccessEntry[] = []; // file-tool gate approvals, tool-scoped

	// grants recorded as session-file entries so resume/fork restore them
	const record = () => appendGrantRecord(pi, grants, gateApproved);
	const seed = (sm: unknown) => {
		const loaded = loadGrantRecord(sm);
		grants.length = 0;
		grants.push(...loaded.grants);
		gateApproved.length = 0;
		gateApproved.push(...loaded.gateApproved);
	};

	const getArgs = (): string[] => {
		const argv = buildLandrunArgs(cfg, cwd, grants);
		if (!netAllowed) return argv.filter((a) => a !== "--unrestricted-network");
		return argv;
	};

	const createOps = (bin: string) =>
		createLandrunOperations({ landrunBin: bin, getArgs }) as ReturnType<typeof createLandrunOperations> & {
			getLastTail(): { stdoutTail: string; stderrTail: string };
		};
	let bin = findLandrunBin() ?? MISSING_BIN;
	let sandOps = createOps(bin);

	const syncStatus = (ui: {
		setStatus?: (k: string, t: string | undefined) => void;
		theme?: { fg?: (name: string, text: string) => string };
	}) => {
		let icon = "🔒";
		let color = "success";
		if (!linux) {
			icon = "n/a";
			color = "muted";
		} else if (blockMode) {
			icon = "🚫 blocked";
			color = "error";
		} else if (!sandboxActive) {
			icon = "🔓 yolo";
			color = "error";
		} else if (!netAllowed) {
			icon = "🔒📡";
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
				sandboxActive
					? "pi-landrun: sandbox active"
					: "pi-landrun: YOLO — sandbox disabled (/yolo again to re-enable)",
				"info",
			);
			syncStatus(ctx.ui);
		},
	});

	pi.registerCommand("net", {
		description: "Toggle network restriction inside the sandbox (/net on, /net off)",
		handler: async (args, ctx) => {
			const arg = args.trim().split(/\s+/)[0];
			if (arg === "on" || arg === "off") netAllowed = arg === "on";
			else netAllowed = !netAllowed;
			if (!netAllowed && (!abiInfo || !abiInfo.netTight)) {
				ctx.ui.notify("pi-landrun: network restricted — TCP denied, UDP/DNS still allowed (kernel ABI <10)", "info");
			} else if (!netAllowed) {
				ctx.ui.notify("pi-landrun: network restricted (TCP+UDP denied)", "info");
			} else {
				ctx.ui.notify("pi-landrun: network allowed", "info");
			}
			syncStatus(ctx.ui);
		},
	});

	pi.registerCommand("grants", {
		description: "Show the currently effective landrun permissions (policy, config extras, session grants)",
		handler: async (_args, ctx) => {
			ctx.ui.notify(
				describeEffectiveAccess(cfg, ctx.cwd ?? cwd, grants, gateApproved),
				"info",
			);
		},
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
				"pi-landrun: landrun binary not found — bash calls will be BLOCKED until it is available (~/.pi/agent/bin/landrun)",
				"warning",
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
				ctx.ui.notify(`pi-landrun: ${(e as Error).message}`, "warning");
			}
		}
		seed(ctx.sessionManager);
		syncStatus(ctx.ui);
	});

	// File-tool gate: prompt for read/write/edit outside cwd + policy dirs.
	pi.on("tool_call", async (event, ctx) => {
		if (!linux || !sandboxActive) return undefined;
		const tool = String(event.toolName ?? "").toLowerCase();
		if (tool !== "read" && tool !== "write" && tool !== "edit") return undefined;
		const target = (event.input as { path?: unknown } | undefined)?.path;
		const reason = fileGateReason(tool, String(target ?? ""), ctx.cwd ?? cwd, cfg);
		if (!reason) return undefined;
		if (isCovered(gateApproved, tool, reason) || isCovered(grants, tool, reason)) return undefined;
		if (!ctx.hasUI) {
			return {
				block: true,
				reason: `pi-landrun: "${tool}" targets a path outside the working directory/policy (${reason}) and cannot be approved in non-interactive mode.`,
			};
		}
		const entry = await askAccessDialog(ctx.ui, reason, tool);
		if (!entry) return { block: true, reason: `pi-landrun: user denied ${tool} access to ${reason}` };
		gateApproved.push(entry);
		record();
		return undefined;
	});

	// Replacement bash tool.
	const localDef = createBashToolDefinition(cwd);
	const unsandboxedDescription =
		"If true, run this command outside the sandbox. Use when you know the command requires " +
		"unsandboxed access (e.g., podman, docker, buildah, nerdctl) or when retrying a command " +
		"that previously failed with sandbox errors like 'Read-only file system' or 'Permission " +
		"denied'. Do NOT use unsandboxed for ordinary commands.";
	const errResult = (text: string) => ({
		content: [{ type: "text", text } as const],
		details: undefined,
		isError: true,
	});

	pi.registerTool({
		name: "bash",
		label: "Bash",
		description:
			(localDef.description ?? "Run a shell command in the current working directory.") +
			"\n\nThis tool runs commands inside a Landlock sandbox by default: the working directory, " +
			"/tmp, ~/.pi and ~/.local are read-write; system binaries are executable; /etc, /usr/share, " +
			"/proc and /sys are readable; ANYTHING ELSE is denied — including most of $HOME. If a command " +
			"fails with 'Permission denied' for a path outside this policy, call the `grant` tool with " +
			"that path to ask the user, then rerun. Set `unsandboxed: true` only for container tools or " +
			"retrying sandbox-related failures; the user will confirm each time.",
		parameters: Type.Object({
			command: Type.String(),
			timeout: Type.Optional(Type.Number()),
			unsandboxed: Type.Optional(Type.Boolean({ description: unsandboxedDescription, default: false })),
		}),
		execute: async (toolCallId, params, signal, onUpdate, ctx) => {
			const input = params as { command: string; timeout?: number; unsandboxed?: boolean };

			if (input.unsandboxed === true) {
				if (!ctx.hasUI) {
					return errResult("pi-landrun: unsandboxed execution is blocked in non-interactive mode.");
				}
				const ok = await ctx.ui.confirm(
					"Run outside sandbox",
					`The agent wants to run this command outside the sandbox:\n\n$ ${input.command}\n\nAllow?`,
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
					"pi-landrun: sandbox is on but the landrun binary is unavailable, so this command could not be " +
						"run inside OR outside the sandbox. The user must provide ~/.pi/agent/bin/landrun.",
				);
			}

			const sandboxedDef = createBashToolDefinition(cwd, { operations: sandOps });
			const result = await sandboxedDef.execute(toolCallId, input, signal, onUpdate, ctx);

			// Denial sniffing + hint (Review Focus #2 / rerun cap).
			const { stdoutTail, stderrTail } = sandOps.getLastTail();
			const output = `${stdoutTail}\n${stderrTail}`;
			if (looksLikeSandboxDenial(null, stdoutTail, stderrTail)) {
				const suggestions = extractPaths(output);
				const allGranted = suggestions.length > 0 && suggestions.every((p) => isCovered(grants, "bash", p));
				const hint = allGranted
					? `[pi-landrun] path${suggestions.length > 1 ? "s" : ""} ${suggestions.join(", ")} ${
							suggestions.length > 1 ? "are" : "is"
						} already granted but still failing — likely a prefix/file mismatch; report to the user before retrying.`
					: buildHint(output);
				result.content.push({ type: "text", text: hint } as const);
			}
			return result;
		},
	});

	// Grant tool.
	pi.registerTool({
		name: "grant",
		label: "Grant sandbox access",
		description:
			"Ask the user to grant filesystem access that the landrun sandbox denied. Pass the path " +
			"that showed up in the permission-denied output. The user can allow the path itself, an " +
			"ancestor prefix (whole session), or deny. After a grant, RERUN the denied command.",
		parameters: Type.Object({
			path: Type.String({ description: "Absolute path that was denied by the sandbox" }),
		}),
		execute: async (_toolCallId, params, _signal, _onUpdate, ctx) => {
			const grantOk = (text: string) => ({
				content: [{ type: "text", text } as const],
				details: undefined,
			});
			if (!ctx.hasUI) {
				return errResult("pi-landrun: grants require interactive pi; ask the user to run pi interactively and grant access themselves.");
			}
			let p = expandTilde(params.path.trim());
			p = path.resolve(ctx.cwd ?? cwd, p);
			if (!fs.existsSync(p)) {
				return errResult(`pi-landrun: "${p}" does not exist — the path is probably wrong. Re-read the command output and grant the path that was actually denied.`);
			}
			const entry = await askAccessDialog(ctx.ui, p, "bash");
			if (!entry) {
				return errResult(`pi-landrun: user denied access to ${p}. Do not ask again for it this session; find another way.`);
			}
			grants.push(entry);
			record();
			return grantOk(
				`pi-landrun: granted ${entry.path}${entry.kind === "prefix" ? " (and everything under it)" : ""} for this session. Rerun the command now.`,
			);
		},
	});
}
