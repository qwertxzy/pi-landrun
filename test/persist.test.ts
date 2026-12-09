import { test } from "node:test";
import assert from "node:assert/strict";
import { appendGrantRecord, loadGrantRecord, GRANTS_ENTRY_TYPE } from "../src/persist.ts";

const E = (tool: string, kind: "path" | "prefix", path: string) => ({ tool, kind, path });

test("append → load roundtrip restores both arrays", () => {
	const captured: { customType: string; data?: unknown }[] = [];
	const pi = { appendEntry: (customType: string, data?: unknown) => captured.push({ customType, data }) };
	const ok = appendGrantRecord(pi, [E("bash", "prefix", "/opt/x")], [E("write", "path", "/etc/hosts")]);
	assert.equal(ok, true);
	assert.equal(captured.length, 1);
	assert.equal(captured[0].customType, GRANTS_ENTRY_TYPE);
	const sm = { getBranch: () => [{ type: "custom", customType: GRANTS_ENTRY_TYPE, data: captured[0].data }] };
	assert.deepEqual(loadGrantRecord(sm), {
		grants: [E("bash", "prefix", "/opt/x")],
		gateApproved: [E("write", "path", "/etc/hosts")],
	});
});

test("newest entry on the branch wins", () => {
	const sm = {
		getBranch: () => [
			{ type: "custom", customType: GRANTS_ENTRY_TYPE, data: { v: 1, grants: [E("bash", "path", "/old")], gateApproved: [] } },
			{ type: "custom", customType: GRANTS_ENTRY_TYPE, data: { v: 1, grants: [E("bash", "path", "/new")], gateApproved: [] } },
		],
	};
	assert.deepEqual(loadGrantRecord(sm).grants, [E("bash", "path", "/new")]);
});

test("malformed data entries are ignored, never throw", () => {
	const sm = {
		getBranch: () => [
			{ type: "custom", customType: GRANTS_ENTRY_TYPE, data: { v: 1, grants: "not-an-array", gateApproved: [] } },
			{ type: "custom", customType: GRANTS_ENTRY_TYPE, data: null },
			{ type: "message", customType: GRANTS_ENTRY_TYPE },
		],
	};
	assert.deepEqual(loadGrantRecord(sm), { grants: [], gateApproved: [] });
});

test("missing capabilities degrade to empty/no-op", () => {
	assert.equal(appendGrantRecord({}, [], []), false);
	assert.deepEqual(loadGrantRecord({}), { grants: [], gateApproved: [] });
	assert.deepEqual(loadGrantRecord(undefined), { grants: [], gateApproved: [] });
});
