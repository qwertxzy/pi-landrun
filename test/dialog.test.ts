import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { askAccessDialog, nearestExistingPath } from "../src/dialog.ts";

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
function ui(selectResult: string | undefined, inputCapture?: { title?: string; placeholder?: string; result?: string | undefined }) {
	return {
		select: async (_t: string, _o: string[]) => selectResult,
		input: async (t: string, ph?: string) => {
			if (inputCapture) {
				inputCapture.title = t;
				inputCapture.placeholder = ph;
			}
			return inputCapture?.result ?? ph;
		},
	};
}

/** Fake ui where any input/custom call is a bug (quick-allow must not open an editor). */
function uiThrowingOnInput(selectResult: string | undefined, selectCapture?: { options?: string[] }) {
	return {
		select: async (_t: string, options: string[]) => {
			if (selectCapture) selectCapture.options = options;
			return selectResult;
		},
		input: async (): Promise<string | undefined> => {
			throw new Error("input must not open for the quick grant");
		},
		custom: async (): Promise<string | undefined> => {
			throw new Error("custom input must not open for the quick grant");
		},
	};
}

// ---- nearestExistingPath ---------------------------------------------------

test("nearestExistingPath: returns the path itself when it exists", () => {
	assert.equal(nearestExistingPath(os.tmpdir()), os.tmpdir());
	assert.equal(nearestExistingPath("/"), "/");
});

test("nearestExistingPath: missing leaf but existing ancestor → nearest existing ancestor", () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-landrun-anchor-"));
	try {
		assert.equal(nearestExistingPath(path.join(dir, "ghost", "leaf")), dir);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

// ---- tests -----------------------------------------------------------------

test("path choice: grants immediately, never opens an input", async () => {
	const entry = await askAccessDialog(uiThrowingOnInput("Allow /etc/hosts for this session"), "/etc/hosts", "bash");
	assert.deepEqual(entry, { tool: "bash", kind: "path", path: "/etc/hosts" });
});

test("options are the dynamic quick-allow label, the prefix option, and Deny", async () => {
	const cap: { options?: string[] } = {};
	await askAccessDialog(uiThrowingOnInput(undefined, cap), "/etc/hosts", "bash");
	assert.deepEqual(cap.options, ["Allow /etc/hosts for this session", "Allow a prefix for this session", "Deny"]);
});

test("prefix choice: editor pre-filled with the asked path itself (not the dirname)", async () => {
	const cap: { prefill?: string } = {};
	const entry = await askAccessDialog(uiCustomEnter("Allow a prefix for this session", cap), "/etc/hosts", "bash");
	assert.equal(cap.prefill, "/etc/hosts");
	assert.deepEqual(entry, { tool: "bash", kind: "prefix", path: "/etc/hosts" });
});

test("prefix choice: typing continues the prefilled value (trim to a directory)", async () => {
	let inputRef: { getValue(): string; handleInput(data: string): void };
	const ui = {
		select: async () => "Allow a prefix for this session",
		input: async (_t: string, ph?: string) => ph,
		custom: async <T>(
			factory: (tui: unknown, theme: unknown, kb: unknown, done: (v: T | undefined) => void) => Record<string, unknown>,
		): Promise<T | undefined> =>
			await new Promise<T | undefined>((resolve) => {
				const component = factory(stubTui, stubTheme, {}, (v: T | undefined) => resolve(v));
				inputRef = component.input as { getValue(): string; handleInput(data: string): void };
				// emulate trimming "/etc/hosts" back to "/etc": backspaces then Enter
				for (let i = 0; i < "/hosts".length; i++) inputRef.handleInput("\x7f"); // backspace
				inputRef.handleInput("\n");
			}),
	};
	const entry = await askAccessDialog(ui, "/etc/hosts", "bash");
	assert.deepEqual(entry, { tool: "bash", kind: "prefix", path: "/etc" });
});

test("prefix choice: Escape cancels (no grant)", async () => {
	const ui = {
		select: async () => "Allow a prefix for this session",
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

test("prefix choice: empty submit cancels", async () => {
	const ui = {
		select: async () => "Allow a prefix for this session",
		input: async (_t: string, ph?: string) => ph,
		custom: async <T>(
			factory: (tui: unknown, theme: unknown, kb: unknown, done: (v: T | undefined) => void) => Record<string, unknown>,
		): Promise<T | undefined> =>
			await new Promise<T | undefined>((resolve) => {
				const component = factory(stubTui, stubTheme, {}, (v: T | undefined) => resolve(v));
				const input = component.input as { getValue(): string; handleInput(data: string): void };
				const len = input.getValue().length; // snapshot: getValue() shrinks as we delete
				for (let i = 0; i < len; i++) input.handleInput("\x7f");
				input.handleInput("\n");
			}),
	};
	assert.equal(await askAccessDialog(ui, "/etc/hosts", "bash"), undefined);
});

// fallback when no custom UI (non-tui): input(title, prefill) semantics
test("no-custom fallback: prefix option goes through input() with the prefilled path", async () => {
	const cap: { title?: string; placeholder?: string } = {};
	const entry = await askAccessDialog(ui("Allow a prefix for this session", cap), "/etc/hosts", "bash");
	assert.equal(cap.title, "Prefix to allow for this session");
	assert.equal(cap.placeholder, "/etc/hosts");
	assert.deepEqual(entry, { tool: "bash", kind: "prefix", path: "/etc/hosts" });
});

test("selection with Deny or undefined returns undefined", async () => {
	assert.equal(await askAccessDialog(ui("Deny"), "/etc/hosts", "bash"), undefined);
	assert.equal(await askAccessDialog(ui(undefined), "/etc/hosts", "bash"), undefined);
});
