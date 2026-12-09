import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { askAccessDialog } from "../src/dialog.ts";

function ui(selectResult: string | undefined, inputCapture?: { placeholder?: string; result?: string | undefined }) {
	return {
		select: async (_t: string, _o: string[]) => selectResult,
		input: async (_t: string, ph?: string) => {
			if (inputCapture) inputCapture.placeholder = ph;
			return inputCapture?.result ?? ph;
		},
	};
}

test("path choice prefills the requested path in the input; Enter accepts as-is", async () => {
	const cap: { placeholder?: string } = {};
	const entry = await askAccessDialog(ui("Allow a path for this session", cap), "/etc/hosts", "bash");
	assert.equal(cap.placeholder, "/etc/hosts", "requested path prefilled");
	assert.deepEqual(entry, { tool: "bash", kind: "path", path: "/etc/hosts" });
});

test("path choice: edited input is used resolved and tilde-expanded", async () => {
	const cap: { placeholder?: string; result?: string | undefined } = { result: "~/Documents/x" };
	const entry = await askAccessDialog(ui("Allow a path for this session", cap), "/etc/hosts", "bash");
	assert.deepEqual(entry, { tool: "bash", kind: "path", path: path.join(os.homedir(), "Documents/x") });
});

test("path choice: empty input cancels (no grant)", async () => {
	const cap: { placeholder?: string; result?: string | undefined } = { result: "  " };
	assert.equal(await askAccessDialog(ui("Allow a path for this session", cap), "/etc/hosts", "bash"), undefined);
});

test("prefix choice prefills the nearest directory", async () => {
	const cap: { placeholder?: string } = {};
	const file = path.join(os.tmpdir(), "pi-landrun-dialog-test", "file.txt");
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, "x");
	const entry = await askAccessDialog(ui("Allow a prefix for this session", cap), file, "bash");
	assert.equal(cap.placeholder, path.dirname(file), "directory prefilled, not the file");
	assert.deepEqual(entry, { tool: "bash", kind: "prefix", path: path.dirname(file) });
});

test("selection with Deny or undefined returns undefined", async () => {
	assert.equal(await askAccessDialog(ui("Deny"), "/etc/hosts", "bash"), undefined);
	assert.equal(await askAccessDialog(ui(undefined), "/etc/hosts", "bash"), undefined);
});
