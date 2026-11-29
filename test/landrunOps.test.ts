import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { detectAbi, createLandrunOperations } from "../src/landrunOps.ts";

const SPIKE_BIN = "/tmp/landrun-spike/landrun-linux-amd64";

const DEBUG_V10 = `
[landrun:debug] 2026/11/29 21:25:37 sandbox prepared
[landrun:debug] 2026/11/29 21:25:37 Detected Landlock ABI v10
[landrun:debug] 2026/11/29 21:25:37 applying ruleset
`;

test("detectAbi parses the debug line: v10 → netTight", () => {
	const abi = detectAbi("landrun", () => ({ stdout: "", stderr: DEBUG_V10 }));
	assert.deepEqual(abi, { abi: 10, netTight: true });
});

test("detectAbi: ABI v5 → netTight false (UDP/DNS not restricted)", () => {
	const abi = detectAbi("landrun", () => ({
		stdout: "",
		stderr: "[landrun:debug] x Detected Landlock ABI v5",
	}));
	assert.deepEqual(abi, { abi: 5, netTight: false });
});

test("detectAbi: no ABI line throws", () => {
	assert.throws(
		() => detectAbi("landrun", () => ({ stdout: "", stderr: "nothing here" })),
		/ABI/,
	);
});

test("exec with missing binary rejects and runs nothing locally", async () => {
	const ops = createLandrunOperations({
		landrunBin: "/nonexistent/landrun-nowhere",
		getArgs: () => ["--ignore-missing"],
	});
	const marker = "/tmp/landrun-must-not-exist-marker";
	try {
		await assert.rejects(
			ops.exec(`touch ${marker}`, os.tmpdir(), { onData: () => {} }),
			/sandbox binary unavailable/,
		);
		assert.equal(fs.existsSync(marker), false, "command must NOT have run locally");
	} finally {
		if (fs.existsSync(marker)) fs.unlinkSync(marker);
	}
});

test("exec runs a simple command through landrun (integration; skips without spike binary)", { skip: !fs.existsSync(SPIKE_BIN) }, async () => {
	const chunks: Buffer[] = [];
	const ops = createLandrunOperations({
		landrunBin: SPIKE_BIN,
		getArgs: () => ["--ignore-missing", "--unrestricted-network", "--rox", "/usr,/bin", "--rwx", os.tmpdir()],
	});
	const r = await ops.exec("/bin/echo hello-landrun", os.tmpdir(), {
		onData: (d) => chunks.push(d),
	});
	assert.equal(r.exitCode, 0);
	assert.ok(Buffer.concat(chunks).toString().includes("hello-landrun"));
});
