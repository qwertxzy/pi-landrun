import { test } from "node:test";
import assert from "node:assert/strict";
import type { LandrunConfig } from "../src/config.ts";
import { defaults } from "../src/config.ts";
import { buildLandrunArgs, type Grant } from "../src/policy.ts";

function run(
	env: Record<string, string | undefined>,
	grants: readonly Grant[] = [],
	cwd = "/tmp/wk",
	cfgOverrides: Partial<LandrunConfig> = {},
): string[] {
	return buildLandrunArgs({ ...defaults, ...cfgOverrides }, cwd, grants, env);
}

test("minimal call emits the pinned base groups exactly once each", () => {
	const argv = run({ PATH: "/bin", HOME: "/home/u" });
	for (const flag of [
		"--ignore-missing",
		"--unrestricted-network",
		"--unix",
		"--add-exec",
		"--best-effort",
	]) {
		assert.ok(argv.includes(flag), `expected ${flag} in [${argv.join(" ")}]`);
		assert.equal(argv.filter((a) => a === flag).length, 1, `${flag} appears exactly once`);
	}
	const rwxFlagPos = argv.indexOf("--rwx");
	assert.equal(argv[rwxFlagPos + 1], "/tmp/wk,/tmp,/var/tmp,/home/u/.pi,/home/u/.local");
	const roFlagPos = argv.indexOf("--ro");
	assert.equal(argv[roFlagPos + 1], "/etc,/usr/share,/proc,/sys,/home/u/.pi,/home/u/.local");
	const rwPos = argv.indexOf("--rw");
	assert.equal(argv[rwPos + 1], "/dev/null,/dev/shm");
	const roxPos = argv.indexOf("--rox");
	assert.equal(argv[roxPos + 1], "/usr,/bin,/sbin,/lib,/lib64");
	// resolved socket path follows the single --unix flag
	assert.equal(argv[argv.indexOf("--unix") + 1], "/run/systemd/resolve");
});

test("whole env passed per key, envIgnore regexes excluded", () => {
	const argv = run(
		{ PATH: "/bin", HOME: "/home/u", SECRET_TOKEN: "x", PI_SESSION: "y" },
		[],
		"/tmp/wk",
		{ envIgnore: ["^PI_", ".*_TOKEN$"] },
	);
	const envKeys: string[] = [];
	for (let i = 0; i < argv.length - 1; i++) {
		if (argv[i] === "--env") envKeys.push(argv[i + 1]);
	}
	assert.deepEqual(envKeys, ["HOME", "PATH"]); // sorted, no SECRET_TOKEN, no PI_SESSION
});

test("env keys sorted ascending", () => {
	const argv = run({ ZZZ: "1", AAA: "2", MMM: "3" });
	const envKeys: string[] = [];
	for (let i = 0; i < argv.length - 1; i++) {
		if (argv[i] === "--env") envKeys.push(argv[i + 1]);
	}
	assert.deepEqual(envKeys, ["AAA", "MMM", "ZZZ"]);
});

test("path grant adds --rwx for the exact path; prefix grant adds the prefix dir", () => {
	const argv = run({ PATH: "/bin" }, [
		{ kind: "path", path: "/home/u/other/file.txt" },
		{ kind: "prefix", path: "/home/u/other2" },
	]);
	const rwxEntries = argv.flatMap((a, i) => (a === "--rwx" ? argv[i + 1].split(",") : []));
	const extra = rwxEntries.filter((p) => p.startsWith("/home/u/other"));
	assert.deepEqual(extra, ["/home/u/other/file.txt", "/home/u/other2"]);
});

test("extraWritePaths and extraReadPaths are included", () => {
	const argv = run({ PATH: "/bin" }, [], "/tmp/wk", {
		extraWritePaths: ["/opt/write"],
		extraReadPaths: ["/srv/read"],
	});
	const rwxEntries = argv.flatMap((a, i) => (a === "--rwx" ? argv[i + 1].split(",") : []));
	const roEntries = argv.flatMap((a, i) => (a === "--ro" ? argv[i + 1].split(",") : []));
	assert.ok(rwxEntries.includes("/opt/write"));
	assert.ok(roEntries.includes("/srv/read"));
});

test("policyDirGroups matches buildLandrunArgs base groups", async () => {
	const { policyDirGroups } = await import("../src/policy.ts");
	const cfg = { enabled: true, extraReadPaths: ["/srv/r"], extraWritePaths: ["/srv/w"], envIgnore: [], timeout: 600 };
	const g = policyDirGroups(cfg, "/work", { HOME: "/home/t" });
	assert.equal(g.rwx.join(","), "/work,/tmp,/var/tmp,/home/t/.pi,/home/t/.local,/srv/w");
	assert.equal(g.ro.join(","), "/etc,/usr/share,/proc,/sys,/home/t/.pi,/home/t/.local,/srv/r");
	assert.equal(g.rw.join(","), "/dev/null,/dev/shm");
	assert.equal(g.rox.join(","), "/usr,/bin,/sbin,/lib,/lib64");
});
