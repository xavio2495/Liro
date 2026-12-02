// The lander's picture as plain geometry and timing, apart from the drawing: an owner on the left seals a document, it crosses
// to a meeting point, a trail drops to a row of chain blocks and one block lights as the document is recorded, and three copies
// go on to three members, each lighting as its key unwraps it. A fourth node, the outsider, is never reached and never lights.
// Nothing here is data: it is a picture of what a room does.

/** seconds one round of the picture takes */
export const CYCLE = 8;
export const MEMBERS = 3;
export const SEAL_END = 0.8;
export const MEET_AT = 2.2;
export const RECORDED_AT = 3.0;
const SPLIT_AT = MEET_AT;
/** when each member's copy arrives, one after another */
export const ARRIVES = [3.4, 3.9, 4.4] as const;
/** the still frame shown when motion is reduced: every member opened, the block recorded */
export const STILL_AT = 5.0;

export type Point = [number, number];

export interface Stage {
	cols: number;
	rows: number;
	owner: Point;
	meet: Point;
	members: Point[];
	outsider: Point;
	/** left cell of each chain block, and the rows the strip sits on */
	blocks: number[];
	blockTop: number;
	blockSize: number;
}

export function stageFor(cols: number, rows: number): Stage {
	const at = (fx: number, fy: number): Point => [Math.round(cols * fx), Math.round(rows * fy)];
	const blockSize = 3;
	const step = blockSize + 3;
	const count = Math.max(3, Math.floor((cols - 4) / step));
	const start = Math.round((cols - (count * step - 3)) / 2);
	return {
		cols,
		rows,
		owner: at(0.08, 0.44),
		meet: at(0.62, 0.3),
		members: [at(0.91, 0.17), at(0.93, 0.43), at(0.9, 0.67)],
		outsider: at(0.12, 0.65),
		blocks: Array.from({ length: count }, (_, i) => start + i * step),
		// above the links at the foot of the lander
		blockTop: Math.max(0, rows - blockSize - 7),
		blockSize
	};
}

const clamp = (x: number) => Math.min(1, Math.max(0, x));
const ease = (x: number) => {
	const t = clamp(x);
	return t * t * (3 - 2 * t);
};

/** A point on a gently bowed line from `a` to `b`. */
export function along(a: Point, b: Point, k: number, bow: number): Point {
	const t = clamp(k);
	return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t - Math.sin(Math.PI * t) * bow];
}

export interface Traveller {
	at: Point;
	/** the sealed document itself, or a member's copy */
	kind: 'document' | 'copy';
}

export interface Scene {
	/** how brightly the owner node glows beyond its resting light, 0..1 */
	owner: number;
	/** the same for each member; 0 until its copy has arrived */
	members: number[];
	/** always 0: the outsider is never reached */
	outsider: number;
	travellers: Traveller[];
	/** the cells of the trail from the meeting point down to the block being recorded, 0..1 of the way */
	trail: number;
	/** which block is being recorded this round, and how lit it is */
	block: number;
	blockLight: number;
}

export function sceneAt(seconds: number, s: Stage): Scene {
	const round = Math.floor(seconds / CYCLE);
	const t = seconds - round * CYCLE;
	const fade = t > CYCLE - 1 ? CYCLE - t : 1;
	const travellers: Traveller[] = [];
	if (t >= SEAL_END && t < MEET_AT)
		travellers.push({
			at: along(s.owner, s.meet, ease((t - SEAL_END) / (MEET_AT - SEAL_END)), s.rows * 0.07),
			kind: 'document'
		});
	s.members.forEach((m, i) => {
		const end = ARRIVES[i] as number;
		if (t >= SPLIT_AT && t < end)
			travellers.push({
				at: along(s.meet, m, ease((t - SPLIT_AT) / (end - SPLIT_AT)), 2),
				kind: 'copy'
			});
	});
	return {
		owner: t < SEAL_END + 0.4 ? 1 - Math.abs(t - SEAL_END) / 1.2 : 0,
		members: s.members.map((_, i) => {
			const since = t - (ARRIVES[i] as number);
			if (since < 0) return 0;
			// a bright flash as the key unwraps, settling to a steady light until the round ends
			return (0.62 + 0.38 * Math.max(0, 1 - since / 0.8)) * fade;
		}),
		outsider: 0,
		travellers,
		trail:
			t < MEET_AT || t > RECORDED_AT + 0.4 ? 0 : clamp((t - MEET_AT) / (RECORDED_AT - MEET_AT)),
		block: ((round % s.blocks.length) + s.blocks.length) % s.blocks.length,
		blockLight: t < RECORDED_AT ? 0 : 0.55 + 0.45 * Math.max(0, 1 - (t - RECORDED_AT) / 1.2)
	};
}
