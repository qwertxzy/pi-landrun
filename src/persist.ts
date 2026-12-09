/**
 * Grant persistence for pi-landrun.
 *
 * The live grant state (sandbox ruleset grants + file-tool gate approvals)
 * is recorded as one `custom` session entry after every change and restored
 * on session_start (any reason — resume, fork all come through it). A fresh
 * session starts clean; trust never leaks to disk outside the session file.
 */
export const GRANTS_ENTRY_TYPE = "pi-landrun.grants";

export type AccessEntry = { tool: string; kind: "path" | "prefix"; path: string };

export type GrantRecord = { grants: AccessEntry[]; gateApproved: AccessEntry[] };

export type GrantRecordData = { v: 1; grants: AccessEntry[]; gateApproved: AccessEntry[] };

const EMPTY: GrantRecord = { grants: [], gateApproved: [] };

function isEntry(x: unknown): x is AccessEntry {
	return (
		typeof x === "object" &&
		x !== null &&
		typeof (x as { tool?: unknown }).tool === "string" &&
		((x as { kind?: unknown }).kind === "path" || (x as { kind?: unknown }).kind === "prefix") &&
		typeof (x as { path?: unknown }).path === "string"
	);
}

function isRecordData(x: unknown): x is GrantRecordData {
	return (
		typeof x === "object" &&
		x !== null &&
		(x as { v?: unknown }).v === 1 &&
		Array.isArray((x as { grants?: unknown }).grants) &&
		(x as { grants?: unknown[] }).grants!.every(isEntry) &&
		Array.isArray((x as { gateApproved?: unknown }).gateApproved) &&
		(x as { gateApproved?: unknown[] }).gateApproved!.every(isEntry)
	);
}

type RecordPi = { appendEntry?: (customType: string, data?: unknown) => void };

/** Append one entry holding the complete current grant state. */
export function appendGrantRecord(
	pi: RecordPi,
	grants: readonly AccessEntry[],
	gateApproved: readonly AccessEntry[],
): boolean {
	if (typeof pi?.appendEntry !== "function") return false;
	const data: GrantRecordData = { v: 1, grants: [...grants], gateApproved: [...gateApproved] };
	try {
		pi.appendEntry(GRANTS_ENTRY_TYPE, data);
		return true;
	} catch {
		return false;
	}
}

/** Restore the newest valid landrun record on the current branch (or empty). */
export function loadGrantRecord(sm: unknown): GrantRecord {
	if (typeof sm !== "object" || sm === null) return { ...EMPTY };
	const getEntries =
		typeof (sm as { getBranch?: unknown }).getBranch === "function"
			? (sm as { getBranch: () => unknown }).getBranch.bind(sm)
			: typeof (sm as { getEntries?: unknown }).getEntries === "function"
				? (sm as { getEntries: () => unknown }).getEntries.bind(sm)
				: undefined;
	if (!getEntries) return { ...EMPTY };
	try {
		const entries = getEntries();
		if (!Array.isArray(entries)) return { ...EMPTY };
		for (let i = entries.length - 1; i >= 0; i--) {
			const entry = entries[i] as { type?: unknown; customType?: unknown; data?: unknown };
			if (entry?.type !== "custom" || entry.customType !== GRANTS_ENTRY_TYPE) continue;
			if (isRecordData(entry.data)) {
				return { grants: entry.data.grants, gateApproved: entry.data.gateApproved };
			}
		}
	} catch {
		/* fall through */
	}
	return { ...EMPTY };
}
