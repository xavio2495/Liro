import { afterEach, describe, expect, it, vi } from 'vitest';
import { pageMorph } from '../src/lib/motion/pageMorph.ts';

const node = {} as Element;
afterEach(() => vi.unstubAllGlobals());

describe('the route transition', () => {
	it('drifts, scales and blurs by default', () => {
		vi.stubGlobal('matchMedia', () => ({ matches: false }));
		const t = pageMorph(node);
		expect(t.duration).toBe(760);
		expect((t as { css: (a: number, b: number) => string }).css(0.5, 0.5)).toMatch(
			/blur\(2\.5px\)/
		);
	});

	it('swaps at once when the system asks for less motion', () => {
		vi.stubGlobal('matchMedia', (q: string) => ({ matches: /reduce/.test(q) }));
		const t = pageMorph(node, { duration: 760 });
		expect(t).toEqual({ duration: 0 });
	});

	it('still works where there is no matchMedia', () => {
		vi.stubGlobal('matchMedia', undefined);
		expect(pageMorph(node).duration).toBe(760);
	});
});
