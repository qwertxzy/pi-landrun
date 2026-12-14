import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { askAccessDialog } from "../src/dialog.ts";

// ---- fakes -----------------------------------------------------------------

const stubTui = { requestRender() {} };
const stubTheme = { fg: (_name: string, t: string) => t };

/** Fake ui that presses Enter on whatever the component shows (no typing). */
function uiCustomEnter(selectResult: string | undefined, capture: { prefill?: string }) {
	return {
		select: async (_t: string, _o: string[]) => selectResult,
		input: async (_t: string, ph?: string) => ph,
		custom: async <T>(
			factory: (tui: unknown, theme: unknown, kb: unknown, done: (v: T | undefined) => void) => Record<string, unknown>,
		): Promise<T | undefined> => {
			return await new Promise<T | undefined>((resolve) => {
				const component = factory(stubTui, stubTheme, {}, (v: T | undefined) => resolve(v));
				const input = component.input as { getValue(): string; handleInput(data: string): void };
				capture.prefill = input.getValue();
				input.handleInput("\n"); // Enter
			});
		},
	};
}

/** Fake ui for the no-custom (non-tui) fallback. */
function ui(selectResult: string | undefined, inputCapture?: { placeholder?: string; result?: string | undefined }) {
	return {
		select: async (_t: string, _o: string[]) => selectResult,
		input: async (_t: string, ph?: string) => {
			if (inputCapture) inputCapture.placeholder = ph;
			return inputCapture?.result ?? ph;
		},
	};
}

// ---- tests -----------------------------------------------------------------

test("path choice: input is PRE-FILLED with the requested path; Enter accepts as-is", async () => {
	const cap: { prefill?: string } = {};
	const entry = await askAccessDialog(uiCustomEnter("Allow a path for this session", cap), "/etc/hosts", "bash");
	assert.equal(cap.prefill, "/etc/hosts", "requested path pre-filled in the textbox itself");
	assert.deepEqual(entry, { tool: "bash", kind: "path", path: "/etc/hosts" });
});

test("path choice: typing continues the prefilled value (subpath edit)", async () => {
	let inputRef: { getValue(): string; handleInput(data: string): void };
	const ui = {
		select: async () => "Allow a path for this session",
		input: async (_t: string, ph?: string) => ph,
		custom: async <T>(
			factory: (tui: unknown, theme: unknown, kb: unknown, done: (v: T | undefined) => void) => Record<string, unknown>,
		): Promise<T | undefined> =>
			await new Promise<T | undefined>((resolve) => {
				const component = factory(stubTui, stubTheme, {}, (v: T | undefined) => resolve(v));
				inputRef = component.input as { getValue(): string; handleInput(data: string): void };
				inputRef.handleInput(".txt"); // edit from the end of the prefill
				inputRef.handleInput("\n");
			}),
	};
	const entry = await askAccessDialog(ui, "/var/log", "bash");
	assert.deepEqual(entry, { tool: "bash", kind: "path", path: "/var/log.txt" });
});

test("path choice: Escape cancels (no grant)", async () => {
	const ui = {
		select: async () => "Allow a path for this session",
		input: async (_t: string, ph?: string) => ph,
		custom: async <T>(
			factory: (tui: unknown, theme: unknown, kb: unknown, done: (v: T | undefined) => void) => Record<string, unknown>,
		): Promise<T | undefined> =>
			await new Promise<T | undefined>((resolve) => {
				const component = factory(stubTui, stubTheme, {}, (v: T | undefined) => resolve(v));
				assert.equal(
					(component.input as { getValue(): string }).getValue(),
					"/etc/hosts",
					"prefilled even on the cancel path",
				);
				(component.input as { handleInput(data: string): void }).handleInput("\x1b");
			}),
	};
	assert.equal(await askAccessDialog(ui, "/etc/hosts", "bash"), undefined);
});

test("prefix choice: input pre-filled with the nearest directory; Enter accepts", async () => {
	const cap: { prefill?: string } = {};
	const file = path.join(os.tmpdir(), "pi-landrun-dialog-test", "file.txt");
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, "x");
	const entry = await askAccessDialog(uiCustomEnter("Allow a prefix for this session", cap), file, "bash");
	assert.equal(cap.prefill, path.dirname(file), "directory pre-filled, not the file");
	assert.deepEqual(entry, { tool: "bash", kind: "prefix", path: path.dirname(file) });
});

test("prefix choice: missing target still prefills (dirname), no stat crash", async () => {
	const cap: { prefill?: string } = {};
	const ghost = path.join(os.tmpdir(), "pi-landrun-dialog-test", "does-not-exist.bin");
	const entry = await askAccessDialog(uiCustomEnter("Allow a prefix for this session", cap), ghost, "bash");
	assert.equal(cap.prefill, path.dirname(ghost));
	assert.deepEqual(entry, { tool: "bash", kind: "prefix", path: path.dirname(ghost) });
});

// fallback when no custom UI (non-tui): old placeholder hint, Enter = placeholder
test("no-custom fallback keeps placeholder hint semantics", async () => {
	const cap: { placeholder?: string } = {};
	const entry = await askAccessDialog(ui("Allow a path for this session", cap), "/etc/hosts", "bash");
	assert.equal(cap.placeholder, "/etc/hosts");
	assert.deepEqual(entry, { tool: "bash", kind: "path", path: "/etc/hosts" });
});

test("selection with Deny or undefined returns undefined", async () => {
	assert.equal(await askAccessDialog(ui("Deny"), "/etc/hosts", "bash"), undefined);
	assert.equal(await askAccessDialog(ui(undefined), "/etc/hosts", "bash"), undefined);
});
