import { test } from "node:test";
import assert from "node:assert/strict";
import { describeEffectiveAccess } from "../src/describe.ts";

test("describes policy, grants, and gate approvals", () => {
	const out = describeEffectiveAccess(
		{ extraReadPaths: ["/srv/r"], extraWritePaths: ["/srv/w"] },
		"/work",
		[{ tool: "bash", kind: "prefix", path: "/opt/x" }],
		[{ tool: "read", kind: "path", path: "/etc/hosts" }],
	);
	assert.match(out, /sandbox \(bash: read\+write\)/);
	assert.match(out, /\/work/); // cwd listed
	assert.match(out, /\/srv\/w/); // extra write path listed
	assert.match(out, /sandbox \(bash: read-only\)/);
	assert.match(out, /\/srv\/r/);
	assert.match(out, /session grants/);
	assert.match(out, /bash.*prefix.*\/opt\/x/);
	assert.match(out, /read.*gate.*path.*\/etc\/hosts/);
});

test("empty input renders (none), renders all lines before grants", () => {
	const out = describeEffectiveAccess({ extraReadPaths: [], extraWritePaths: [] }, "/work", [], []);
	assert.match(out, /\(none\)/);
});

test("file gate read allowlist is listed (reads that never prompt)", () => {
	const out = describeEffectiveAccess({ extraReadPaths: [], extraWritePaths: [] }, "/work", [], []);
	assert.match(out, /file gate \(read without prompt\)/, "gate section present");
	assert.match(out, /\/var\/cache/, "var/cache is readable without prompt");
	assert.match(out, /\/dev\/null/, "allowlisted device reads shown");
});
