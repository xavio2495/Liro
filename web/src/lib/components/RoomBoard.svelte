<!--
  RoomBoard: the lander's background, a display of identical rounded pixels. The picture on it is a room: the owner on the
  left, a sealed document crossing to three members on the right, each lighting as its key unwraps it, an outsider that stays
  dark, and a row of chain blocks along the bottom where one lights as the document is recorded. Nothing here is data. The
  board dims behind the hero so the text stays quiet; colours follow the theme; with reduced motion it is a still frame.
-->
<script lang="ts">
	import { theme } from '#lib/motion/theme.svelte.ts';
	import {
		CYCLE,
		type Point,
		sceneAt,
		type Stage,
		stageFor,
		STILL_AT
	} from '#lib/motion/roomScene.ts';

	let canvas: HTMLCanvasElement;

	const PITCH = 13;
	const SIZE = 10;
	const RADIUS = 2.4;
	const NODE_RADIUS = 4.4;
	/** cells of the sealed document: a page with a folded corner and a seal */
	const PAGE: Point[] = [];
	for (let y = -3; y <= 3; y++)
		for (let x = -2; x <= 2; x++) if (!(x === 2 && y === -3)) PAGE.push([x, y]);

	$effect(() => {
		// re-read colours whenever the theme flips
		void theme.value;
		const ctx = canvas.getContext('2d');
		if (!ctx) return;

		const css = getComputedStyle(document.documentElement);
		const colour = (name: string, fallback: string) =>
			css.getPropertyValue(name).trim() || fallback;
		const accent = colour('--accent', '#4046c8');
		const ink = colour('--ink-0', '#102028');
		const faint = colour('--ink-2', '#8a9aa2');
		const label = colour('--ink-1', '#4d5f68');
		const font = colour('--font-body', 'sans-serif');
		const dark = theme.value === 'dark';
		const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
		const board = document.createElement('canvas');

		let w = 0;
		let h = 0;
		let quiet = new Float32Array(0); // per-cell dimming behind the hero
		let green = new Float32Array(0);
		let white = new Float32Array(0);
		const lit = new Set<number>();
		let stage: Stage = stageFor(1, 1);

		const smooth = (a: number, b: number, x: number) => {
			const t = Math.min(1, Math.max(0, (x - a) / (b - a)));
			return t * t * (3 - 2 * t);
		};
		function cell(c: CanvasRenderingContext2D, x: number, y: number) {
			c.beginPath();
			c.roundRect(
				x * PITCH + (PITCH - SIZE) / 2,
				y * PITCH + (PITCH - SIZE) / 2,
				SIZE,
				SIZE,
				RADIUS
			);
			c.fill();
		}
		function glow(x: number, y: number, [cx, cy]: Point, r: number) {
			const d = Math.hypot(x - cx, (y - cy) * 0.85) / r;
			return d >= 1 ? 0 : Math.pow(1 - d * d, 2);
		}
		function light(buf: Float32Array, x: number, y: number, v: number) {
			x = Math.round(x);
			y = Math.round(y);
			if (x < 0 || y < 0 || x >= stage.cols || y >= stage.rows) return;
			const i = y * stage.cols + x;
			lit.add(i);
			if (v > (buf[i] as number)) buf[i] = v;
		}
		function node(buf: Float32Array, at: Point, strength: number, radius: number) {
			const r = Math.ceil(radius);
			for (let dy = -r; dy <= r; dy++)
				for (let dx = -r; dx <= r; dx++) {
					const g = glow(at[0] + dx, at[1] + dy, at, radius);
					if (g > 0.02) light(buf, at[0] + dx, at[1] + dy, strength * g);
				}
		}

		function layout() {
			const dpr = Math.min(devicePixelRatio || 1, 2);
			w = canvas.clientWidth;
			h = canvas.clientHeight;
			canvas.width = board.width = Math.max(1, w * dpr);
			canvas.height = board.height = Math.max(1, h * dpr);
			ctx!.setTransform(dpr, 0, 0, dpr, 0, 0);
			const cols = Math.max(1, Math.ceil(w / PITCH));
			const rows = Math.max(1, Math.ceil(h / PITCH));
			stage = stageFor(cols, rows);
			quiet = new Float32Array(cols * rows);
			green = new Float32Array(cols * rows);
			white = new Float32Array(cols * rows);
			lit.clear();
			for (let y = 0; y < rows; y++)
				for (let x = 0; x < cols; x++) {
					const dx = (x / cols - 0.5) / 0.34;
					const dy = (y / rows - 0.47) / 0.4;
					quiet[y * cols + x] = 0.28 + 0.72 * smooth(0.55, 1.15, Math.hypot(dx, dy));
				}

			// the board itself: every cell faint, the outsider's place and the empty chain blocks a little stronger
			const b = board.getContext('2d')!;
			b.setTransform(dpr, 0, 0, dpr, 0, 0);
			b.clearRect(0, 0, w, h);
			for (let y = 0; y < rows; y++)
				for (let x = 0; x < cols; x++) {
					const q = quiet[y * cols + x] as number;
					b.fillStyle = faint;
					b.globalAlpha = (dark ? 0.11 : 0.085) * q;
					cell(b, x, y);
					const out = glow(x, y, stage.outsider, NODE_RADIUS);
					if (out > 0.02) {
						b.fillStyle = ink;
						b.globalAlpha = 0.2 * out * q;
						cell(b, x, y);
					}
				}
			b.fillStyle = faint;
			for (const left of stage.blocks)
				for (let dy = 0; dy < stage.blockSize; dy++)
					for (let dx = 0; dx < stage.blockSize; dx++) {
						b.globalAlpha = dark ? 0.24 : 0.2;
						cell(b, left + dx, stage.blockTop + dy);
					}
			// names, only where there is room for them beside the hero
			if (w >= 640) {
				b.globalAlpha = 0.75;
				b.fillStyle = label;
				b.font = `600 11px ${font}`;
				b.textBaseline = 'top';
				const under = (at: Point, text: string) => {
					const half = b.measureText(text).width / 2;
					const x = Math.min(w - half - 10, Math.max(half + 10, (at[0] + 0.5) * PITCH));
					b.textAlign = 'center';
					b.fillText(text, x, (at[1] + 5.4) * PITCH);
				};
				under(stage.owner, 'Owner');
				under(stage.members[2] as Point, 'Members');
				under(stage.outsider, 'Outsider');
				b.textAlign = 'left';
				b.fillText('QoreChain', 14, (stage.blockTop - 1.6) * PITCH);
			}
		}

		function draw(seconds: number) {
			for (const i of lit) green[i] = white[i] = 0;
			lit.clear();
			const scene = sceneAt(seconds, stage);
			const breath = 0.5 + 0.5 * Math.sin(seconds * 0.9);

			node(white, stage.owner, 0.34 + 0.08 * breath, NODE_RADIUS);
			if (scene.owner > 0) node(green, stage.owner, scene.owner, NODE_RADIUS + scene.owner);
			stage.members.forEach((m, i) => {
				const on = scene.members[i] as number;
				node(white, m, 0.2, NODE_RADIUS);
				if (on > 0) node(green, m, on, NODE_RADIUS + on);
			});

			for (const tr of scene.travellers) {
				if (tr.kind === 'document') {
					for (const [dx, dy] of PAGE)
						light(
							Math.abs(dx) + Math.abs(dy - 1) <= 1 ? green : white,
							tr.at[0] + dx,
							tr.at[1] + dy,
							0.9
						);
				} else {
					for (let dy = -1; dy <= 1; dy++)
						for (let dx = -1; dx <= 1; dx++)
							light(green, tr.at[0] + dx, tr.at[1] + dy, dx || dy ? 0.55 : 1);
				}
			}

			const left = stage.blocks[scene.block] as number;
			const mid: Point = [left + 1, stage.blockTop - 1];
			if (scene.trail > 0)
				for (let k = 0; k <= 1; k += 0.04) {
					const x = stage.meet[0] + (mid[0] - stage.meet[0]) * k * scene.trail;
					const y = stage.meet[1] + (mid[1] - stage.meet[1]) * k * scene.trail;
					light(green, x, y, 0.22 + 0.5 * k);
				}
			// the blocks recorded in earlier rounds stay faintly lit; this round's anchor lights as it is recorded
			const round = Math.floor(seconds / CYCLE);
			stage.blocks.forEach((x, i) => {
				const age = (scene.block - i + stage.blocks.length) % stage.blocks.length;
				const past = age > 0 && age <= Math.min(3, round) ? 0.34 - 0.08 * age : 0;
				const v = i === scene.block ? scene.blockLight : past;
				if (v <= 0) return;
				for (let dy = 0; dy < stage.blockSize; dy++)
					for (let dx = 0; dx < stage.blockSize; dx++)
						light(green, x + dx, stage.blockTop + dy, dx === 1 && dy === 1 ? v : v * 0.6);
			});

			ctx!.clearRect(0, 0, w, h);
			ctx!.globalAlpha = 1;
			ctx!.drawImage(board, 0, 0, w, h);
			for (const [buf, fill] of [
				[white, ink],
				[green, accent]
			] as const) {
				ctx!.fillStyle = fill;
				for (const i of lit) {
					const v = buf[i] as number;
					if (!v) continue;
					ctx!.globalAlpha = Math.min(1, v) * (quiet[i] as number);
					cell(ctx!, i % stage.cols, Math.floor(i / stage.cols));
				}
			}
			ctx!.globalAlpha = 1;
		}

		let raf = 0;
		const began = performance.now();
		const tick = (now: number) => {
			draw((now - began) / 1000);
			raf = requestAnimationFrame(tick);
		};
		const again = () => {
			layout();
			if (reduced) draw(STILL_AT);
		};
		again();
		const ro = new ResizeObserver(again);
		ro.observe(canvas);
		// the names are drawn in the web font, which may still be loading
		void document.fonts?.ready.then(again);
		if (!reduced) raf = requestAnimationFrame(tick);
		return () => {
			cancelAnimationFrame(raf);
			ro.disconnect();
		};
	});
</script>

<div class="sky" aria-hidden="true">
	<canvas bind:this={canvas}></canvas>
</div>

<style>
	.sky {
		position: absolute;
		inset: 0;
		z-index: 0;
		background: var(--sky);
		transition: background 400ms ease;
	}
	canvas {
		width: 100%;
		height: 100%;
		display: block;
	}
</style>
