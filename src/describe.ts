/**
 * Effective-allowlist renderer for the /grants command.
 *
 * Describes exactly what landrun currently allows: the base policy groups
 * (same values buildLandrunArgs/policyDirGroups use), the config extras,
 * and the live session grants + file-tool gate approvals.
 */
import os from "node:os";
import type { LandrunConfig } from "./config.ts";
import { policyDirGroups } from "./policy.ts";
import { OUTSIDE_ALLOWLIST, READ_ALLOWLIST } from "./allowlists.ts";
import type { AccessEntry } from "./persist.ts";

type Config = Pick<LandrunConfig, "extraReadPaths" | "extraWritePaths">;

function lines(title: string, entries: readonly string[]): string[] {
	return [`${title}:`, ...(entries.length ? entries.map((e) => `  - ${e}`) : ["  - (none)"])];
}

export function describeEffectiveAccess(
	cfg: Config,
	cwd: string,
	grants: readonly AccessEntry[],
	gateApproved: readonly AccessEntry[],
): string {
	const home = os.homedir();
	const groups = policyDirGroups(
		{ enabled: true, extraReadPaths: cfg.extraReadPaths, extraWritePaths: cfg.extraWritePaths, envIgnore: [], timeout: 600 },
		cwd,
		{ HOME: home },
	);
	const out: string[] = [];
	out.push(...lines("sandbox (bash: read+write)", groups.rwx));
	out.push(...lines("sandbox (bash: read-only)", groups.ro.filter((d) => !groups.rwx.includes(d))));
	out.push(...lines("file gate (read without prompt)", [...READ_ALLOWLIST, ...OUTSIDE_ALLOWLIST]));
	out.push(...lines("session grants", [
		...grants.map((e) => describeEntry(e, "sandbox")),
		...gateApproved.map((e) => describeEntry(e, "gate")),
	]));
	return out.join("\n");

	function describeEntry(e: AccessEntry, scope: "sandbox" | "gate"): string {
		const kind = e.kind === "prefix" ? `prefix (covers ${e.path}/**)` : "path";
		return `${e.tool} ${scope} ${kind} ${e.path}`;
	}
}
