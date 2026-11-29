/**
 * pi-landrun — Landlock sandbox for pi's bash tool.
 *
 * Design: ../docs/superpowers/specs/2026-11-29-landrun-bash-sandbox-design.md
 *
 * NOT YET IMPLEMENTED — this file is a placeholder skeleton. The
 * implementation follows the approved design doc:
 *
 *   - wrap bash tool calls in landrun with the v1 policy
 *     (cwd/tmp/~/.pi/~/.local rw; /etc,/usr/share ro; system bins rox;
 *     whole env via --env; --unrestricted-network; --unrestricted-scoped)
 *   - on EACCES-style failures, hint the agent toward grant(path)
 *   - grant tool: ctx.ui.select — allow path / allow editable prefix /
 *     deny — session-cached
 *   - /yolo toggles the sandbox off for the session
 *   - /net toggles network restriction, ABI-aware notify
 */
export default function piLandrun() {
	// TODO: implement per design doc.
}
