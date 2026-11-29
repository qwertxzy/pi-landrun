/**
 * Config loading for pi-landrun.
 *
 * Two levels, merged; project-local wins per field:
 *   - ~/.pi/agent/landrun.json   (global)
 *   - <cwd>/.pi/landrun.json     (project)
 *
 * Invalid JSON → that level is ignored and a warning recorded (callers
 * may surface loaded.warnings). Tilde in path values expands to $HOME.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface LandrunConfig {
	enabled: boolean;
	extraReadPaths: string[];
	extraWritePaths: string[];
	envIgnore: string[];
	timeout: number;
}

export type LoadedConfig = LandrunConfig & { warnings: string[] };

export const defaults: LandrunConfig = {
	enabled: true,
	extraReadPaths: [],
	extraWritePaths: [],
	envIgnore: [],
	timeout: 600,
};

const FIELD_KEYS = ["enabled", "extraReadPaths", "extraWritePaths", "envIgnore", "timeout"] as const;
type FieldKey = (typeof FIELD_KEYS)[number];

function expandTilde(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

function readLevel(file: string, warnings: string[]): Partial<LandrunConfig> {
	let text: string;
	try {
		text = fs.readFileSync(file, "utf8");
	} catch {
		return {}; // missing file: fine
	}
	try {
		return JSON.parse(text) as Partial<LandrunConfig>;
	} catch (e) {
		warnings.push(`${file}: invalid JSON (${(e as Error).message}), ignoring this level`);
		return {};
	}
}

export async function loadLandrunConfig(cwd: string): Promise<LoadedConfig> {
	const warnings: string[] = [];
	const global = readLevel(path.join(os.homedir(), ".pi", "agent", "landrun.json"), warnings);
	const project = readLevel(path.join(cwd, ".pi", "landrun.json"), warnings);

	const merged = { ...defaults } as LandrunConfig;
	for (const key of FIELD_KEYS) {
		const value = project[key] ?? global[key];
		if (value !== undefined) (merged as Record<FieldKey, unknown>)[key] = value as never;
	}
	if (merged.timeout <= 0 || !Number.isFinite(merged.timeout)) {
		warnings.push(`invalid timeout ${merged.timeout}, using default`);
		merged.timeout = defaults.timeout;
	}
	merged.extraReadPaths = merged.extraReadPaths.map(expandTilde);
	merged.extraWritePaths = merged.extraWritePaths.map(expandTilde);

	return { ...merged, warnings };
}
