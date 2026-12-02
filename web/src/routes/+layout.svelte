<script lang="ts">
	import { page } from '$app/state';
	import '#lib/styles/tokens.css';
	import '#lib/styles/prose.css';
	import Preloader from '#lib/components/Preloader.svelte';
	import PairingBanner from '#lib/components/PairingBanner.svelte';
	import NavNotch from '#lib/components/NavNotch.svelte';
	import Hero from '#lib/components/Hero.svelte';
	import { pageMorph } from '#lib/motion/pageMorph.ts';

	let { children } = $props();

	// Any route but home opens a tile: the lander retiles to the left half and the route
	// content morphs into a second rounded window on the right. Docs pages share one key so
	// moving between them doesn't replay the whole window transition.
	const path = $derived(page.url.pathname);
	const open = $derived(path !== '/');
	// a same-page hash link scrolls but does not always move focus: do it, so the next Tab starts in the page
	function skipToContent(e: MouseEvent) {
		e.preventDefault();
		document.getElementById('content')?.focus();
	}
	const key = $derived(path.startsWith('/docs/') ? '/docs/' : path);
</script>

<svelte:head>
	<title>Liro: post-quantum confidential rooms</title>
	<meta
		name="description"
		content="Liro seals documents to a set of people with post-quantum cryptography and lets anyone verify, without any key, who signed what and for whom. No server in the middle: the room is a contract on QoreChain."
	/>
</svelte:head>

<Preloader />
<PairingBanner />

{#if open}
	<a class="skip" href="#content" onclick={skipToContent}>Skip to the page content</a>
{/if}

<main class="frame">
	<div class="tiles" class:open>
		<section class="lander">
			<NavNotch />
			<Hero {open} />
		</section>
		<section class="tile-wrap" inert={!open} aria-hidden={!open}>
			{#key key}
				<div class="route" in:pageMorph out:pageMorph>
					{@render children()}
				</div>
			{/key}
		</section>
	</div>
</main>

<style>
	.skip {
		position: fixed;
		top: 8px;
		left: 8px;
		z-index: 100;
		padding: 10px 16px;
		border-radius: 999px;
		background: var(--accent);
		color: var(--surface-0);
		font: 600 0.85rem/1 var(--font-body);
		transform: translateY(-200%);
	}
	.skip:focus-visible {
		transform: none;
		outline: 2px solid var(--ink-0);
		outline-offset: 2px;
	}
	.frame {
		position: fixed;
		inset: 12px;
		z-index: 1;
		background: var(--paper);
		border-radius: 24px;
		overflow: clip;
	}
	.tiles {
		height: 100%;
		display: grid;
		grid-template-columns: 1fr 0fr;
		column-gap: 0px;
		transition:
			grid-template-columns 1500ms cubic-bezier(0.16, 1, 0.3, 1),
			column-gap 1500ms cubic-bezier(0.16, 1, 0.3, 1);
	}
	.tiles.open {
		/* the content window gets a little more room than the lander: docs are dense */
		grid-template-columns: 0.9fr 1.1fr;
		column-gap: 12px;
	}
	.lander,
	.tile-wrap {
		position: relative;
		min-width: 0;
		height: 100%;
		border-radius: 24px;
		overflow: hidden;
	}
	.lander {
		container: lander / inline-size;
	}
	.route {
		position: absolute;
		inset: 0;
	}

	@media (max-width: 720px) {
		.frame {
			inset: 8px;
			border-radius: 18px;
		}
		/* the split becomes a bottom sheet over the lander */
		.tiles {
			display: block;
			position: relative;
			transition: none;
		}
		.lander {
			position: absolute;
			inset: 0;
			border-radius: 18px;
		}
		.tile-wrap {
			position: absolute;
			left: 0;
			right: 0;
			bottom: 0;
			height: 76dvh;
			border-radius: 22px 22px 18px 18px;
			transform: translateY(101%);
			transition: transform 640ms cubic-bezier(0.16, 1, 0.3, 1);
			z-index: 30;
		}
		.tiles.open .tile-wrap {
			transform: translateY(0);
		}
	}
</style>
