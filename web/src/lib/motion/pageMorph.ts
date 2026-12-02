import { cubicOut } from 'svelte/easing';

/** Whether the person asked their system for less motion. */
export const prefersReducedMotion = (): boolean =>
	typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

// Route-to-route transition: the old page fades, drifts and blurs out while the new one
// sharpens in. Used as both in: and out: on a keyed wrapper so the two overlap. With reduced
// motion the pages swap at once: no drift, no blur, no overlap.
export function pageMorph(_node: Element, { duration = 760 }: { duration?: number } = {}) {
	if (prefersReducedMotion()) return { duration: 0 };
	return {
		duration,
		easing: cubicOut,
		css: (t: number, u: number) =>
			`opacity:${t}; transform: translateY(${u * 14}px) scale(${1 - u * 0.02}); filter: blur(${u * 5}px);`
	};
}
