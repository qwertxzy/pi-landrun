# pi-landrun

Landlock sandbox for the pi coding agent's `bash` tool — replaces the
bwrap-based pi-bash-wrap extension and the regex-guessing workspace-guard.

Every agent-run bash command executes under
[landrun](https://github.com/zouuup/landrun) with a kernel-enforced
Landlock ruleset:

- **read + write**: the working directory, `/tmp`, `~/.pi`, `~/.local`
- **read**: `/etc`, `/usr/share`; **execute**: system binaries and libraries
- **whole environment** passed through (`--env` per variable, `envIgnore`
  config to carve out keys)
- **reads of anything else**: denied by the kernel, with a follow-up
  `grant(path)` tool so the agent can ask the user — who can allow the path,
  an editable prefix of it (whole session), or deny
- network allowed by default (parity with bwrap), toggleable per session

## Extension commands

| Command | Effect |
|---------|--------|
| `/yolo` | Toggle the sandbox off entirely for the session |
| `/net`  | Toggle network restriction (ON = allowed, OFF = Landlock denies TCP — UDP/DNS too on kernel ≥7.2) |

## Why landrun / Landlock

Denies happen at the syscall level for every binary the command spawns —
no shell parsing, no regex heuristics. No namespaces or capabilities needed,
so it works unprivileged in small LXC containers (bwrap, which relies on
user namespaces, often doesn't).

## Layout

```
src/landrun.ts          # the pi extension (deployed verbatim)
```

Deployed by the sys-setup ansible role (`roles/pi_setup`) as a single file
copied to `~/.pi/agent/extensions/pi-landrun.ts`; the landrun binary is
vendored separately in the role, pinned by version and checksum.

## Status

Design: `../docs/superpowers/specs/2026-05-30-landrun-bash-sandbox-design.md`
implementation in progress.
