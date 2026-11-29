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
