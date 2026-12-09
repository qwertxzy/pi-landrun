/**
 * The shared access dialog: allow a path (editable, prefilled with the
 * requested one — Enter accepts as-is), allow an editable prefix (whole
 * session), or deny. Returns an AccessEntry owned by tool, or undefined
 * on deny/abort.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { AccessEntry } from "./persist.ts";

function expandTilde(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

const PATH_ALLOW = "Allow a path for this session";
const PREFIX_ALLOW = "Allow a prefix for this session";
const DENY = "Deny";

export async function askAccessDialog(
	ui: { select(title: string, options: string[]): Promise<string | undefined>; input(title: string, placeholder?: string): Promise<string | undefined> },
	basePath: string,
	ownerTool: string,
): Promise<AccessEntry | undefined> {
	const title = "Access outside sandbox";
	const choice = await ui.select(title, [PATH_ALLOW, PREFIX_ALLOW, DENY]);
	if (!choice || choice === DENY) return undefined;
	if (choice === PREFIX_ALLOW) {
		const prefill = fs.statSync(basePath).isDirectory() ? basePath : path.dirname(basePath);
		const entered = await ui.input("Prefix to allow (directory)", prefill);
		if (entered === undefined || entered.trim() === "") return undefined;
		return { tool: ownerTool, kind: "prefix", path: path.resolve(expandTilde(entered.trim())) };
	}
	// PATH_ALLOW: the requested path prefilled — edit it if the sandbox
	// sniffed a sibling/parent instead of what you want to allow.
	const entered = await ui.input("Path to allow", basePath);
	if (entered === undefined || entered.trim() === "") return undefined;
	return { tool: ownerTool, kind: "path", path: path.resolve(expandTilde(entered.trim())) };
}
