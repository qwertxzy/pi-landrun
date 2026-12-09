/**
 * Landrun argv builder — the pinned v1 policy from the approved spec
 * (docs/superpowers/specs/2026-11-29-landrun-bash-sandbox-design.md),
 * adjusted by spike findings (docs/spike-notes.md):
 *   - --rw /dev/null,/dev/shm  (redirects to /dev/null are writes)
 *   - --unix /run/systemd/resolve  (DNS via resolved varlink socket,
 *     restricted at Landlock ABI v9+ independent of network flags)
 */
import os from "node:os";
import path from "node:path";
import type { LandrunConfig } from "./config.ts";

export type Grant = { kind: "path" | "prefix"; path: string };

/**
 * The base policy dir groups (before grants), as the argv builder uses them.
 * Exported so the /grants listing can describe the effective policy.
 */
export function policyDirGroups(
	cfg: LandrunConfig,
	cwd: string,
	env: NodeJS.ProcessEnv = process.env,
): { rwx: string[]; ro: string[]; rw: string[]; rox: string[] } {
	const home = env.HOME && env.HOME !== "" ? env.HOME : os.homedir();
	const ignore = cfg.envIgnore.map((re) => new RegExp(re));
	return {
		rwx: [cwd, "/tmp", "/var/tmp", `${home}/.pi`, `${home}/.local`, ...cfg.extraWritePaths],
		ro: ["/etc", "/usr/share", "/proc", "/sys", `${home}/.pi`, `${home}/.local`, ...cfg.extraReadPaths],
		rw: ["/dev/null", "/dev/shm"],
		rox: ["/usr", "/bin", "/sbin", "/lib", "/lib64"],
	};
}

function envIgnoreRegexp(cfg: LandrunConfig): RegExp[] {
	return cfg.envIgnore.map((re) => new RegExp(re));
}

export function buildLandrunArgs(
	cfg: LandrunConfig,
	cwd: string,
	grants: readonly Grant[] = [],
	env: NodeJS.ProcessEnv = process.env,
): string[] {
	const ignore = envIgnoreRegexp(cfg);
	const groups = policyDirGroups(cfg, cwd, env);

	const unix = ["/run/systemd/resolve"];

	const g = [...groups.rwx];
	for (const grant of grants) {
		// prefix grants grant a directory; path grants the exact node
		const p = path.resolve(grant.path);
		if (p.startsWith("/dev/") || p.startsWith("/proc/") || p.startsWith("/sys/")) continue; // refuse kernel-pseudofs grants
		g.push(p);
	}

	const envKeys = Object.keys(env)
		.filter((k) => env[k] !== undefined)
		.filter((k) => !ignore.some((re) => re.test(k)))
		.sort();

	const argv: string[] = ["--ignore-missing", "--best-effort"];
	argv.push("--unrestricted-network");
	for (const u of unix) argv.push("--unix", u);
	for (const group of [
		["--rwx", g],
		["--ro", groups.ro],
		["--rw", groups.rw],
		["--rox", groups.rox],
	] as const) {
		if (group[1].length > 0) argv.push(group[0], group[1].join(","));
	}
	argv.push("--add-exec");
	for (const key of envKeys) argv.push("--env", key);
	return argv;
}
