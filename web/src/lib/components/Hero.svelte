<!--
  Hero: the persistent left tile. The wordmark, one line of pitch, two doors (the docs for
  builders, the verifier for the sceptical), and the one command that runs the demo.
-->
<script lang="ts">
	import CopyLine from '#lib/components/CopyLine.svelte';
	import { sendCopy } from '#lib/copy/strings.ts';
	import { nav } from '#lib/data/nav.ts';
	import { CAN_TRY_DEMO } from '#lib/services.ts';

	// the two hero buttons come from the nav data: moving `cta` to another entry changes the primary one
	const primary = nav.find((l) => l.cta);
	const secondary = nav.find((l) => l.secondary);

	let { open = false }: { open?: boolean } = $props();
</script>

<div class="hero" class:open>
	<div class="block">
		<svelte:element this={open ? 'p' : 'h1'} class="mark">liro</svelte:element>
		<p class="tag">
			Confidential rooms that still hold after Q-Day. Seal once, and anyone can check who signed it
			and for whom.
		</p>

		<div class="ctas">
			{#if primary}
				<a class="cta primary" href={primary.href}>
					{primary.heroLabel ?? primary.label} <span aria-hidden="true">→</span>
				</a>
			{/if}
			{#if secondary}
				<a class="cta ghost" href={secondary.href}>{secondary.heroLabel ?? secondary.label}</a>
			{/if}
			{#if CAN_TRY_DEMO}
				<a class="try" href="/send/demo/">{sendCopy.tryDemo}</a>
			{/if}
		</div>

		<div class="install">
			<p class="step">Run the exploit-to-fix demo on your machine (offline)</p>
			<CopyLine text="pnpm run demo" />
			<p class="note">
				Needs Node 22.13 or newer and pnpm. <a href="/docs/quickstart/">CLI quickstart</a>
			</p>
		</div>
	</div>

	<nav class="essentials" aria-label="More">
		{#each nav.filter((l) => !l.cta && !l.secondary) as l (l.href)}
			<a href={l.href}>{l.label}</a>
		{/each}
	</nav>
</div>

<style>
	.hero {
		position: relative;
		z-index: 1;
		height: 100%;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		place-items: center;
		padding: clamp(24px, 4vw, 56px);
	}
	.block {
		width: min(100%, 560px);
		min-width: 0;
		display: flex;
		flex-direction: column;
		align-items: center;
		text-align: center;
	}
	.mark {
		margin: 0;
		font: 400 clamp(2.8rem, 7.4vw, 5.8rem) / 1 var(--font-title);
		letter-spacing: 0.04em;
		color: var(--ink-0);
	}
	.tag {
		margin: clamp(18px, 2.6vw, 28px) 0 0;
		max-width: 26rem;
		font: 400 clamp(1.02rem, 1.6vw, 1.3rem) / 1.4 var(--font-body);
		color: var(--ink-1);
	}

	.ctas {
		margin-top: clamp(22px, 3vw, 32px);
		display: flex;
		flex-wrap: wrap;
		justify-content: center;
		gap: 10px;
	}
	.cta {
		display: inline-flex;
		align-items: center;
		gap: 9px;
		padding: 13px 22px;
		border-radius: 999px;
		font: 600 0.86rem/1 var(--font-body);
		transition:
			background 180ms ease,
			border-color 180ms ease;
	}
	.cta.primary {
		background: var(--accent);
		color: var(--surface-0);
		border: 1px solid var(--accent);
	}
	.cta.primary:hover {
		background: var(--accent-deep);
		border-color: var(--accent-deep);
	}
	.cta.primary span {
		transition: transform 220ms ease;
	}
	.cta.primary:hover span {
		transform: translateX(4px);
	}
	.cta.ghost {
		border: 1px solid var(--control-edge);
		background: color-mix(in srgb, var(--surface-0) 45%, transparent);
		backdrop-filter: blur(10px);
		-webkit-backdrop-filter: blur(10px);
	}
	.cta.ghost:hover {
		background: color-mix(in srgb, var(--surface-0) 75%, transparent);
	}

	/* a line of its own under the two buttons */
	.try {
		flex-basis: 100%;
		display: inline-flex;
		justify-content: center;
		align-items: center;
		min-height: 24px;
		font: 600 0.8rem/1.4 var(--font-body);
		color: var(--accent);
		text-decoration: underline;
		text-underline-offset: 3px;
	}

	.install {
		margin-top: clamp(28px, 4vw, 44px);
		width: min(100%, 540px);
		display: flex;
		flex-direction: column;
		gap: 8px;
		text-align: left;
	}
	.step {
		margin: 6px 0 0;
		font: 600 0.8rem/1.3 var(--font-body);
		color: var(--ink-1);
	}
	.note {
		margin: 4px 0 0;
		font: 400 0.76rem/1.5 var(--font-body);
		color: var(--ink-2);
	}
	.note a {
		color: var(--accent);
		font-weight: 600;
		white-space: nowrap;
	}
	.install :global(.line) {
		margin: 0;
	}

	.essentials {
		position: absolute;
		left: 0;
		right: 0;
		bottom: 0;
		min-height: 52px;
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		justify-content: center;
		gap: 4px 20px;
		padding: 6px 16px;
	}
	.essentials a {
		display: inline-flex;
		align-items: center;
		min-height: 24px;
		font: 500 0.78rem/1 var(--font-body);
		color: var(--ink-1);
		transition: color 160ms ease;
	}
	.essentials a:hover {
		color: var(--accent);
	}

	/* half-width lander: the install block would crowd the CTAs */
	.hero.open .install {
		display: none;
	}

	@media (max-width: 720px) {
		.hero.open {
			align-items: start;
			padding-top: 8dvh;
		}
		.hero.open .tag,
		.hero.open .ctas,
		.hero.open .essentials {
			display: none;
		}
		.hero.open .mark {
			font-size: 2.4rem;
		}
		.install {
			margin-top: 24px;
		}
	}
</style>
