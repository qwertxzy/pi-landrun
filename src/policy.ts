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

export function buildLandrunArgs(
	cfg: LandrunConfig,
	cwd: string,
	grants: readonly Grant[] = [],
	env: NodeJS.ProcessEnv = process.env,
): string[] {
	const home = env.HOME && env.HOME !== "" ? env.HOME : os.homedir();
	const ignore = cfg.envIgnore.map((re) => new RegExp(re));

	const rwx = [cwd, "/tmp", "/var/tmp", `${home}/.pi`, `${home}/.local`, ...cfg.extraWritePaths];
	const ro = ["/etc", "/usr/share", "/proc", "/sys", `${home}/.pi`, `${home}/.local`, ...cfg.extraReadPaths];
	const rw = ["/dev/null", "/dev/shm"];
	const rox = ["/usr", "/bin", "/sbin", "/lib", "/lib64"];

	const unix = ["/run/systemd/resolve"];

	for (const grant of grants) {
		// prefix grants grant a directory; path grants the exact node
		const p = path.resolve(grant.path);
		if (p.startsWith("/dev/") || p.startsWith("/proc/") || p.startsWith("/sys/")) continue; // refuse kernel-pseudofs grants
		rwx.push(p);
	}

	const envKeys = Object.keys(env)
		.filter((k) => env[k] !== undefined)
		.filter((k) => !ignore.some((re) => re.test(k)))
		.sort();

	const argv: string[] = ["--ignore-missing", "--best-effort"];
	argv.push("--unrestricted-network");
	for (const u of unix) argv.push("--unix", u);
	for (const group of [
		["--rwx", rwx],
		["--ro", ro],
		["--rw", rw],
		["--rox", rox],
	] as const) {
		if (group[1].length > 0) argv.push(group[0], group[1].join(","));
	}
	argv.push("--add-exec");
	for (const key of envKeys) argv.push("--env", key);
	return argv;
}
