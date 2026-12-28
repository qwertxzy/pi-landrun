/**
 * The shared access dialog — three options, one Enter each:
 *   1. "Allow <path> for this session" — granted, no editor (default, Enter)
 *   2. "Allow a prefix for this session" — opens an input PRE-FILLED with the
 *      asked path; the user edits it (e.g. trims to a directory) and presses
 *      Enter to grant that prefix. Esc/empty cancels.
 *   3. "Deny"
 * Returns an AccessEntry owned by tool, or undefined on deny/abort.
 *
 * (Ported from pi-seatbelt's access.ts dialog flow.)
 */
import path from "node:path";
import os from "node:os";
import type { AccessEntry } from "./persist.ts";
import { askPathInput, type PathInputUI } from "./inputDialog.ts";

function expandTilde(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

const PREFIX_ALLOW = "Allow a prefix for this session";
const DENY = "Deny";

export async function askAccessDialog(
	ui: PathInputUI,
	basePath: string,
	ownerTool: string,
): Promise<AccessEntry | undefined> {
	const quick = `Allow ${basePath} for this session`;
	const choice = await ui.select("Access outside sandbox", [quick, PREFIX_ALLOW, DENY]);
	if (!choice || choice === DENY) return undefined;
	if (choice === quick) return { tool: ownerTool, kind: "path", path: basePath };
	// prefix: editor pre-fills with the asked path itself; Enter submits,
	// Esc cancels (undefined)
	const entered = await askPathInput(ui, "Prefix to allow for this session", basePath);
	const firstLine = entered?.split("\n").find((l) => l.trim() !== "") ?? "";
	if (firstLine.trim() === "") return undefined;
	return { tool: ownerTool, kind: "prefix", path: path.resolve(expandTilde(firstLine.trim())) };
}
