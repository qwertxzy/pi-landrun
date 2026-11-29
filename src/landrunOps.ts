/**
 * Landlock sandboxed execution for pi's bash tool: a BashOperations
 * implementation that spawns `landrun -- <shell> -c <command>`.
 *
 * Guarantees (Review Focus #1): if the landrun binary is missing or
 * unusable, exec() REJECTS — it never falls back to unsandboxed execution.
 */
import { spawn, spawnSync } from "node:child_process";
import type { BashOperations } from "@earendil-works/pi-coding-agent";

export interface AbiInfo {
	abi: number;
	netTight: boolean; // ABI >= 10: UDP/DNS also restricted when net is off
}

/**
 * Detect the Landlock ABI by running landrun's debug output.
 * `run` injectable for tests: returns the combined debug output.
 */
export function detectAbi(
	landrunBin: string,
	run: () => { stdout: string; stderr: string } = () => {
		const r = spawnSync(landrunBin, ["--log-level", "debug", "--rox", "/usr", "--", "/bin/true"], {
			encoding: "utf8",
			timeout: 30_000,
		});
		if (r.error) throw new Error(`pi-landrun: cannot run ${landrunBin}: ${r.error.message}`);
		return { stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
	},
): AbiInfo {
	const { stdout, stderr } = run();
	const combined = `${stdout}\n${stderr}`;
	const m = /Detected Landlock ABI v(\d+)/.exec(combined);
	if (!m) {
		throw new Error(`pi-landrun: could not detect Landlock ABI (is landrun supported?). Output: ${combined.slice(0, 300)}`);
	}
	const abi = Number(m[1]);
	return { abi, netTight: abi >= 10 };
}

function killSignalNumber(name: string): number {
	const map: Record<string, number> = { SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 };
	return map[name] ?? 15;
}

export interface LandrunOperationsOptions {
	landrunBin: string;
	getArgs: () => string[];
	shellPath?: string;
}

export function createLandrunOperations(opts: LandrunOperationsOptions): BashOperations {
	const TAIL_BYTES = 8192;
	let stdoutTail = "";
	let stderrTail = "";
	// Landlock tails are per-call state; pi executes bash tools in parallel,
	// so sandboxed executions run serialized to keep the tail matched to
	// the call being post-processed.
	let chain: Promise<unknown> = Promise.resolve();
	const ops: BashOperations = {
		async exec(command, cwd, options) {
			const run = () => execOnce(command, cwd, options);
			const result = chain.then(run, run);
			chain = result.catch(() => {});
			return result;
		},
	};
	async function execOnce(command: string, cwd: string, options: Parameters<BashOperations["exec"]>[2]) {
			stdoutTail = "";
			stderrTail = "";
			const shell = opts.shellPath ?? "/bin/bash";
			const args = [...opts.getArgs(), "--", shell, "-c", command];
			return await new Promise<{ exitCode: number | null }>((resolve, reject) => {
				const child = spawn(opts.landrunBin, args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
				let settled = false;
				const fail = (message: string) => {
					if (!settled) {
						settled = true;
						reject(new Error(message));
					}
				};
				const done = (exitCode: number | null) => {
					if (!settled) {
						settled = true;
						resolve({ exitCode });
					}
				};

				child.on("error", (e: NodeJS.ErrnoException) => {
					fail(
						e.code === "ENOENT"
							? `pi-landrun: sandbox binary unavailable at ${opts.landrunBin}`
							: `pi-landrun: ${e.message}`,
					);
				});

				if (child.stdout)
					child.stdout.on("data", (d: Buffer) => {
						stdoutTail = (stdoutTail + d.toString()).slice(-TAIL_BYTES);
						options.onData(d);
					});
				if (child.stderr)
					child.stderr.on("data", (d: Buffer) => {
						stderrTail = (stderrTail + d.toString()).slice(-TAIL_BYTES);
						options.onData(d);
					});

				let timer: NodeJS.Timeout | undefined;
				const timeoutMs = options.timeout;
				if (timeoutMs && timeoutMs > 0) {
					timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
				}
				options.signal?.addEventListener("abort", () => child.kill("SIGKILL"), { once: true });

					child.on("close", (code, signal) => {
						if (timer) clearTimeout(timer);
						done(code ?? (signal ? 128 + killSignalNumber(signal) : null));
					});
				});
	}
	return Object.assign(ops, {
		getLastTail(): { stdoutTail: string; stderrTail: string } {
			return { stdoutTail, stderrTail };
		},
	});
}
