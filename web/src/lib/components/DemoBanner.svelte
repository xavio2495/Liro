<!--
  DemoBanner: shown on every Send and download screen that works on test doubles, so nobody mistakes a demo for a
  real upload. While a send to people is set up through the signer it says the opposite, plainly: it is real.
-->
<script lang="ts">
	import { peopleCopy } from '#lib/copy/strings.ts';
	import { USING_MOCK } from '#lib/services.ts';

	let {
		real = false,
		demo = USING_MOCK,
		reading = false
	}: {
		/** a send through the signer is set up: say that this one is real */
		real?: boolean;
		/** the screen is working on the demo's stand-ins */
		demo?: boolean;
		/** the screen shows a document rather than sending one */
		reading?: boolean;
	} = $props();
</script>

{#if real}
	<div class="demo real" role="note">
		<strong>Real send.</strong>
		{peopleCopy.realNote}
	</div>
{:else if demo}
	<div class="demo" role="note">
		<strong>Demo mode.</strong>
		{#if reading}
			This is a stand-in document: nothing was uploaded or recorded on QoreChain, and any checks
			below ran against a model inside this tab.
		{:else}
			Nothing you choose here is uploaded or recorded on QoreChain. The files are encrypted for
			real, in this tab; the storage and the chain are stand-ins that forget everything when you
			reload.
		{/if}
	</div>
{/if}

<style>
	.demo {
		margin: 0 0 18px;
		padding: 10px 14px;
		border: 1px dashed var(--accent);
		border-radius: var(--radius-sm);
		font-size: 0.86rem;
		color: var(--ink-0);
		background: var(--accent-tint);
	}
	.real {
		border-style: solid;
	}
</style>
