import { describe, expect, it } from 'vitest';
import {
	ARRIVES,
	CYCLE,
	BEHIND_WORDS,
	MEET_AT,
	quietAt,
	RECORDED_AT,
	SEAL_END,
	sceneAt,
	stageFor,
	STILL_AT
} from '../src/lib/motion/roomScene.ts';

const stage = stageFor(110, 62);
const every = (f: (t: number) => void) => {
	for (let t = 0; t < CYCLE * 3; t += 0.05) f(t);
};
const near = (a: [number, number], b: [number, number]) => Math.hypot(a[0] - b[0], a[1] - b[1]);

describe('the lander’s picture', () => {
	it('never lights the outsider, and nothing ever travels to it', () => {
		every((t) => {
			const s = sceneAt(t, stage);
			expect(s.outsider).toBe(0);
			for (const tr of s.travellers) expect(near(tr.at, stage.outsider)).toBeGreaterThan(6);
		});
	});

	it('lights each member only once its copy has arrived, one after another', () => {
		for (const [i, at] of ARRIVES.entries()) {
			expect(sceneAt(at - 0.01, stage).members[i]).toBe(0);
			expect(sceneAt(at + 0.01, stage).members[i]).toBeGreaterThan(0.9);
		}
		expect(ARRIVES[0]).toBeLessThan(ARRIVES[1]);
		expect(ARRIVES[1]).toBeLessThan(ARRIVES[2]);
	});

	it('sends one sealed document to the meeting point, then one copy to each member', () => {
		expect(sceneAt(0.1, stage).travellers).toEqual([]);
		const leaving = sceneAt(SEAL_END + 0.01, stage).travellers;
		expect(leaving.map((x) => x.kind)).toEqual(['document']);
		expect(near(leaving[0]!.at, stage.owner)).toBeLessThan(2);
		expect(sceneAt(MEET_AT + 0.01, stage).travellers.map((x) => x.kind)).toEqual([
			'copy',
			'copy',
			'copy'
		]);
	});

	it('lights a chain block only when the document is recorded, and the next one each round', () => {
		expect(sceneAt(RECORDED_AT - 0.01, stage).blockLight).toBe(0);
		expect(sceneAt(RECORDED_AT + 0.01, stage).blockLight).toBeGreaterThan(0.9);
		expect(sceneAt(1, stage).block).toBe(0);
		expect(sceneAt(CYCLE + 1, stage).block).toBe(1);
		expect(sceneAt(CYCLE * stage.blocks.length + 1, stage).block).toBe(0);
	});

	it('has a still frame, for reduced motion, with every member opened and the record made', () => {
		const s = sceneAt(STILL_AT, stage);
		expect(s.members.every((m) => m > 0.5)).toBe(true);
		expect(s.blockLight).toBeGreaterThan(0.5);
		expect(s.outsider).toBe(0);
	});

	it('keeps every node and block on the board, also when it is small', () => {
		for (const [c, r] of [
			[110, 62],
			[56, 70],
			[28, 44],
			[1, 1]
		] as const) {
			const s = stageFor(c, r);
			for (const [x, y] of [s.owner, s.meet, s.outsider, ...s.members]) {
				expect(x).toBeGreaterThanOrEqual(0);
				expect(x).toBeLessThanOrEqual(c);
				expect(y).toBeLessThanOrEqual(r);
			}
			expect(s.blockTop).toBeGreaterThanOrEqual(0);
			expect(s.blocks.length).toBeGreaterThanOrEqual(3);
		}
	});
});

describe('on a phone', () => {
	const phone = stageFor(29, 58);
	it('keeps the room above and below the words, never across them', () => {
		for (const [, y] of [phone.owner, ...phone.members, phone.outsider]) {
			const f = y / phone.rows;
			expect(f < 0.18 || f > 0.74).toBe(true);
		}
	});
	it('still never sends anything to the outsider', () => {
		for (let t = 0; t < CYCLE; t += 0.05)
			for (const tr of sceneAt(t, phone).travellers)
				expect(near(tr.at, phone.outsider)).toBeGreaterThan(5);
	});
});

describe('the dimming behind the words', () => {
	it('is darkest in the middle of a wide board and full at its corners', () => {
		expect(quietAt(55, 29, 110, 62)).toBeCloseTo(BEHIND_WORDS, 2);
		expect(quietAt(0, 0, 110, 62)).toBe(1);
	});
	it('on a phone runs from edge to edge across the words, and lower on a short screen', () => {
		for (const x of [0, 14, 28]) expect(quietAt(x, 29, 29, 58)).toBeLessThan(0.2);
		// the last line of text on a short screen sits at about three quarters of the height
		expect(quietAt(2, Math.round(49 * 0.75), 28, 49)).toBeLessThan(0.2);
		expect(quietAt(2, 57, 29, 58)).toBe(1);
	});
});
