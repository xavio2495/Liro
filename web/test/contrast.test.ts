import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

// The palette claims WCAG AA for every text pair the site uses. This reads the real tokens.css, so a colour change
// that breaks the claim fails here.
const css = readFileSync(new URL('../src/lib/styles/tokens.css', import.meta.url), 'utf8');

function vars(block: string): Record<string, string> {
	const out: Record<string, string> = {};
	for (const m of block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b/g))
		out[m[1] as string] = m[2] as string;
	return out;
}
const light = vars(css.slice(css.indexOf(':root {'), css.indexOf(":root[data-theme='dark']")));
const darkOnly = vars(css.slice(css.indexOf(":root[data-theme='dark']")));
const dark = { ...light, ...darkOnly };

function luminance(hex: string): number {
	const [r, g, b] = [1, 3, 5].map((i) => {
		const c = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
		return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
	}) as [number, number, number];
	return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
const ratio = (a: string, b: string) => {
	const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
	return (hi + 0.05) / (lo + 0.05);
};

const SURFACES = ['paper', 'surface-0', 'surface-1'] as const;
const TEXT = ['ink-0', 'ink-1', 'ink-2', 'accent', 'status-error'] as const;

describe.each([
	['light', light],
	['dark', dark]
] as const)('%s theme meets WCAG AA (4.5:1) for the text it uses', (_name, t) => {
	it('has every colour it is checked against', () => {
		for (const k of [...SURFACES, ...TEXT, 'accent-deep'])
			expect(t[k], k).toMatch(/^#[0-9a-f]{6}$/i);
	});

	for (const fg of TEXT) {
		for (const bg of SURFACES) {
			it(`${fg} on ${bg}`, () => {
				expect(ratio(t[fg] as string, t[bg] as string)).toBeGreaterThanOrEqual(4.5);
			});
		}
	}

	it('status badges: surface-0 text on the error fill, ink-1 text on the neutral badge fill', () => {
		expect(ratio(t['surface-0'] as string, t['status-error'] as string)).toBeGreaterThanOrEqual(
			4.5
		);
		expect(ratio(t['ink-1'] as string, t['surface-1'] as string)).toBeGreaterThanOrEqual(4.5);
	});

	it('button text (surface-0) on the accent and on the hover accent', () => {
		expect(ratio(t['surface-0'] as string, t.accent as string)).toBeGreaterThanOrEqual(4.5);
		expect(ratio(t['surface-0'] as string, t['accent-deep'] as string)).toBeGreaterThanOrEqual(4.5);
	});
});

describe("the palette is Liro's, not Atmos's", () => {
	it('uses the indigo accent and no leftover chart-series colours', () => {
		expect(light.accent).toBe('#4046c8');
		expect(dark.accent).toBe('#8f93ff');
		expect(css).not.toMatch(/--series-/);
	});
});
