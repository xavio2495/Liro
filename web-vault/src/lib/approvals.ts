// The one question the vault's window asks at a time. `ask` resolves true only when the person presses the button in THIS window;
// a second question while one is open is declined at once (the door already serialises requests, so this is a backstop).
import type { Approval } from './service.ts';

export interface Pending {
	approval: Approval;
}

export function createApprovals() {
	let current: { approval: Approval; resolve(ok: boolean): void } | null = null;
	const subs = new Set<(p: Pending | null) => void>();
	const emit = () => {
		for (const f of subs) f(current ? { approval: current.approval } : null);
	};
	return {
		ask(approval: Approval): Promise<boolean> {
			if (current) return Promise.resolve(false);
			return new Promise<boolean>((resolve) => {
				current = { approval, resolve };
				emit();
			});
		},
		/** Called by the window's buttons. Does nothing when no question is open. */
		decide(ok: boolean): void {
			const c = current;
			if (!c) return;
			current = null;
			emit();
			c.resolve(ok);
		},
		subscribe(f: (p: Pending | null) => void): () => void {
			subs.add(f);
			f(current ? { approval: current.approval } : null);
			return () => subs.delete(f);
		}
	};
}
