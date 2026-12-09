/**
 * The file-tool gate's no-prompt allowlists (paths the sandbox itself can
 * read or write under the base policy). Shared by the gate in landrun.ts
 * and the /grants listing in describe.ts.
 */
export const OUTSIDE_ALLOWLIST = [
	"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty",
];

export const READ_ALLOWLIST = [
	"/tmp", "/var/tmp", "/var/cache",
	"/etc", "/usr/share", "/proc", "/sys",
	"/usr", "/bin", "/sbin", "/lib", "/lib64",
];
