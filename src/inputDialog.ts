/**
 * Path-input stage of the access dialog. pi's `ui.input()` cannot prefill —
 * its second argument is a placeholder, so passing the requested path there
 * leaves an empty box that Enter abandons. Uses pi-tui's Input via
 * `ui.custom()` instead: the box starts with the suggested value (Enter
 * accepts it as-is; typing continues it), Esc cancels. Falls back to
 * `ui.input()` when no custom UI exists (non-tui).
 */
import { Input } from "@earendil-works/pi-tui";

export interface PathInputUI {
	select(title: string, options: string[]): Promise<string | undefined>;
	input(title: string, placeholder?: string): Promise<string | undefined>;
	custom?(
		factory: (
			tui: { requestRender(): void },
			theme: { fg(name: string, text: string): string },
			kb: unknown,
			done: (result: string | undefined) => void,
		) => { render(width: number): string[]; invalidate(): void; input: Input; dispose?(): void },
		options?: { blocked?: { kind: string; message: string } },
	): Promise<string | undefined>;
}

function inputOverlayComponent(
	tui: { requestRender(): void },
	theme: { fg(name: string, text: string): string },
	done: (result: string | undefined) => void,
	title: string,
	prefill: string,
) {
	const input = new Input({ prompt: "> " });
	input.setValue(prefill); // real prefill: cursor at end, typing continues the value
	input.onSubmit = (value) => {
		const trimmed = value.trim();
		if (trimmed === "") {
			done(undefined); // cleared box + Enter = cancel, same as Esc
			return;
		}
		done(trimmed);
	};
	input.onEscape = () => done(undefined);

	let cachedLines: string[] | undefined;
	const refresh = () => {
		cachedLines = undefined;
		tui.requestRender();
	};

	return {
		input,
		render(width: number): string[] {
			if (cachedLines) return cachedLines;
			const lines = [
				theme.fg("accent", "─".repeat(width)),
				theme.fg("text", title),
				...input.render(width).map((l) => ` ${l}`),
				theme.fg("dim", "Enter to allow what's shown (edit it if you want) • Esc to cancel"),
				theme.fg("accent", "─".repeat(width)),
			];
			cachedLines = lines;
			return lines;
		},
		invalidate: () => {
			cachedLines = undefined;
		},
		handleInput(data: string): void {
			input.handleInput(data);
			refresh();
		},
	};
}

/** Ask for a path/prefix with a truly prefilled single-line input. */
export async function askPathInput(
	ui: PathInputUI,
	title: string,
	prefill: string,
): Promise<string | undefined> {
	if (typeof ui.custom !== "function") {
		return await ui.input(title, prefill);
	}
	return await ui.custom(
		(tui, theme, _kb, done) => inputOverlayComponent(tui, theme, done, title, prefill),
		{ blocked: { kind: "question", message: title } },
	);
}
