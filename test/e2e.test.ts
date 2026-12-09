/**
 * In-process e2e of the extension tool layer — no LLM, no TUI.
 * Loads the extension factory with a stub pi and drives bash/grant directly.
 * Skips when no landrun binary is available (spike copy or deployed one).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const BIN_CANDIDATES = [
	"/tmp/landrun-spike/landrun-linux-amd64",
	path.join(os.homedir(), ".pi", "agent", "bin", "landrun"),
];
const BIN = BIN_CANDIDATES.find((p) => fs.existsSync(p));
const INSTALLED = path.join(os.homedir(), ".pi", "agent", "bin", "landrun");
const HAVE_USABLE_BIN = BIN !== undefined && (BIN === INSTALLED || fs.existsSync(INSTALLED));

function stubCtx(cwd: string) {
	return {
		hasUI: false,
		cwd,
		sessionManager: { getSessionId: () => "e2e", getSessionFile: () => undefined, getEntries: () => [] },
	};
}

test("extension tool layer: sandbox denies outside reads, hints, grants need UI", { skip: !HAVE_USABLE_BIN }, async (t) => {
	const factory = (await import("../src/landrun.ts")).default;

	// fake pi
	const tools = new Map();
	const commands = new Map();
	const handlers: Record<string, Array<(e: unknown, c: unknown) => Promise<unknown>>> = {};
	let status: Record<string, string> = {};
	{
		const pi = {
			cwd: os.tmpdir(),
			registerTool: (tool: { name: string }) => tools.set(tool.name, tool),
			registerCommand: (name: string, cmd: unknown) => commands.set(name, cmd),
			on: (ev: string, fn: (e: unknown, c: unknown) => Promise<unknown>) => (handlers[ev] ??= []).push(fn),
		};

		await (factory as (p: unknown) => Promise<void> | void)(pi);
		for (const fn of handlers["session_start"] ?? []) {
			await fn(
				{},
				{ ui: { notify: () => {}, setStatus: (k: string, v: string) => (status[k] = v) }, cwd: os.tmpdir() },
			);
		}
	}

	const bash = tools.get("bash") as { execute: (id: string, params: unknown, s?: unknown, u?: unknown, c?: unknown) => Promise<{ content: { text?: string }[]; isError?: boolean }> };
	const grant = tools.get("grant") as (typeof bash);
	const textOf = (r: { content: { text?: string }[] }) => r.content.map((c) => c.text ?? "").join("\n");

	// grant without UI must refuse, never grant silently
	const noUiGrant = await grant.execute("g1", { path: "/etc/passwd" }, undefined, undefined, stubCtx(os.tmpdir()));
	assert.equal(noUiGrant.isError, true);

	// outside-policy read: denied with hint attached
	const denied = await bash.execute("b1", { command: "head -1 $HOME/.ssh/id_ed25519_ansible.pub" }, undefined, undefined, stubCtx(os.tmpdir()));
	const deniedText = textOf(denied);
	assert.match(deniedText, /Permission denied|cannot open/);
	assert.ok(deniedText.includes("[pi-landrun]"), "hint appended to denied result");
	assert.ok(deniedText.includes("suggested path"), "hint names candidate path");

	// inside-policy command: plain success
	const ok = await bash.execute("b2", { command: "echo inside-ok && cat /etc/hostname >/dev/null; echo etc-readable" }, undefined, undefined, stubCtx(os.tmpdir()));
	assert.equal(ok.isError, undefined);
	assert.match(textOf(ok), /inside-ok/);

	// unsandboxed without UI: blocked, never silently unsandboxed
	const unsand = await bash.execute("b3", { command: "true", unsandboxed: true }, undefined, undefined, stubCtx(os.tmpdir()));
	assert.equal(unsand.isError, true);
	assert.match(textOf(unsand), /blocked/);

	// /net and /yolo commands registered
	assert.ok(commands.has("yolo"));
	assert.ok(commands.has("net"));
});

import { fileGateReason } from "../src/landrun.ts";
import type { LandrunConfig } from "../src/config.ts";

const base: LandrunConfig = {
	enabled: true, extraReadPaths: [], extraWritePaths: [], envIgnore: [], timeout: 600,
};

test("file gate: extraReadPaths silence the read prompt but not write", () => {
	const cfg = { ...base, extraReadPaths: ["/srv/data"], extraWritePaths: ["/opt/cache"] };
	const cwd = "/tmp/wk";
	assert.equal(fileGateReason("read", "/srv/data/x", cwd, cfg), null, "read of extraReadPath allowed");
	assert.notEqual(fileGateReason("write", "/srv/data/x", cwd, cfg), null, "write still prompts");
	assert.equal(fileGateReason("write", "/opt/cache/x", cwd, cfg), null, "write of extraWritePath allowed");
	assert.notEqual(fileGateReason("read", "/opt/cache/x", cwd, cfg), null, "read of write-only extraPath still prompts");
});

test("file gate: read tool skips policy ro dirs, write does not", () => {
	const cwd = "/tmp/wk";
	assert.equal(fileGateReason("read", "/usr/share/doc/x", cwd, base), null);
	assert.notEqual(fileGateReason("write", "/usr/share/doc/x", cwd, base), null);
});

test("file gate: inside cwd never prompts", () => {
	assert.equal(fileGateReason("write", "/tmp/wk/x", "/tmp/wk", base), null);
});

import { isCovered, type AccessEntry } from "../src/landrun.ts";

test("isCovered: entry tool scoping — read approvals don't leak to write", () => {
	const entries: AccessEntry[] = [{ tool: "read", kind: "prefix", path: "/home/leopu" }];
	assert.equal(isCovered(entries, "read", "/home/leopu/fedora-update.sh"), true);
	assert.equal(isCovered(entries, "write", "/home/leopu/fedora-update.sh"), false);
});

test("isCovered: exact path entry covers only itself", () => {
	const entries: AccessEntry[] = [{ tool: "bash", kind: "path", path: "/opt/x/file" }];
	assert.equal(isCovered(entries, "bash", "/opt/x/file"), true);
	assert.equal(isCovered(entries, "bash", "/opt/x/file2"), false);
	assert.equal(isCovered(entries, "bash", "/opt/x/file/child"), false, "path grants are not prefixes");
});

test("isCovered: prefix covers descendants, grants apply to bash tool", () => {
	const entries: AccessEntry[] = [{ tool: "bash", kind: "prefix", path: "/opt/x" }];
	assert.equal(isCovered(entries, "bash", "/opt/x/sub/deep"), true);
	assert.equal(isCovered(entries, "bash", "/opt/other"), false);
});

test("resume: grants/gate entries recorded and restored across sessions", async () => {
	const factory = (await import("../src/landrun.ts")).default;
	const recorded: { customType: string; data?: unknown }[] = [];
	const tools = new Map();
	const commands = new Map();
	const handlers: Record<string, Array<(e: unknown, c: unknown) => Promise<unknown>>> = {};
	const pi = {
		registerTool: (tool: { name: string }) => tools.set(tool.name, tool),
		registerCommand: (name: string, cmd: unknown) => commands.set(name, cmd),
		on: (ev: string, fn: (e: unknown, c: unknown) => Promise<unknown>) => (handlers[ev] ??= []).push(fn),
		appendEntry: (customType: string, data?: unknown) => recorded.push({ customType, data }),
	};
	await (factory as (p: unknown) => Promise<void> | void)(pi);
	assert.ok(commands.has("grants"), "/grants registered");

	const branch = () => recorded.map((r) => ({ type: "custom", customType: r.customType, data: r.data }));
	const startCtx = (sm: unknown) => ({ ui: { notify: () => {}, setStatus: () => {} }, cwd: os.tmpdir(), sessionManager: sm });

	// session A: approve a write-gate path via the dialog stub
	const uiA = { select: async (_t: string, options: string[]) => options[0], input: async (_t: string, ph?: string) => ph };
	await handlers["session_start"][0]({}, startCtx({ getBranch: () => [] }));
	const ev = (path: string) => ({ toolName: "write", input: { path } });
	const approved = await handlers["tool_call"][0](ev("/opt/x/file"), { hasUI: true, ui: uiA, cwd: os.tmpdir(), sessionManager: { getBranch: () => [] } });
	assert.equal(approved, undefined, "approved write goes through");
	assert.equal(recorded.length, 1, "grant recorded as session entry");
	// while session A is live: same path is covered (path grants cover exactly one node)
	const covered = await handlers["tool_call"][0](ev("/opt/x/file"), { hasUI: true, ui: uiA, cwd: os.tmpdir(), sessionManager: { getBranch: () => [] } });
	assert.equal(covered, undefined, "covered by gate approval");
	assert.equal(recorded.length, 1, "covered call records nothing new");

	// session B (resume): fresh instance state, branch carries the record
	const tools2 = new Map(); const handlers2: Record<string, Array<(e: unknown, c: unknown) => Promise<unknown>>> = {};
	const pi2 = { registerTool: (tool: { name: string }) => tools2.set(tool.name, tool), registerCommand: () => {}, on: (ev2: string, fn: (e: unknown, c: unknown) => Promise<unknown>) => (handlers2[ev2] ??= []).push(fn) };
	await (factory as (p: unknown) => Promise<void> | void)(pi2);
	await handlers2["session_start"][0]({}, startCtx({ getBranch: branch }));
	// restored gate approval covers the exact granted write...
	const resumed = await handlers2["tool_call"][0](ev("/opt/x/file"), { hasUI: false, cwd: os.tmpdir(), sessionManager: { getBranch: branch } });
	assert.equal(resumed, undefined, "resumed approval covers writes without prompting");
	// ...but stays tool-scoped: read of the same file still prompts (block under hasUI:false)
	const readPrompt = await handlers2["tool_call"][0]({ toolName: "read", input: { path: "/opt/x/file" } }, { hasUI: false, cwd: os.tmpdir(), sessionManager: { getBranch: () => [] } });
	assert.equal(readPrompt?.block, true, "gate approval does not leak across tools");
});

test("resume of a session with no recorded entries starts clean", async () => {
	const factory = (await import("../src/landrun.ts")).default;
	const tools = new Map();
	const handlers: Record<string, Array<(e: unknown, c: unknown) => Promise<unknown>>> = {};
	await (factory as (p: unknown) => Promise<void> | void)({
		registerTool: (tool: { name: string }) => tools.set(tool.name, tool),
		registerCommand: () => {},
		on: (ev: string, fn: (e: unknown, c: unknown) => Promise<unknown>) => (handlers[ev] ??= []).push(fn),
	}); // no appendEntry on this stub
	await handlers["session_start"][0]({}, { ui: { notify: () => {}, setStatus: () => {} }, cwd: os.tmpdir(), sessionManager: { getBranch: () => [] } });
	const blocked = await handlers["tool_call"][0]({ toolName: "write", input: { path: "/opt/y/f" } }, { hasUI: false, cwd: os.tmpdir(), sessionManager: { getBranch: () => [] } });
	assert.equal(blocked?.block, true, "clean session still gates outside writes");
});
