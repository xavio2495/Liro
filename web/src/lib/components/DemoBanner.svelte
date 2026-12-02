<!--
  DemoBanner: shown on every Send and download screen while the services are test doubles, so nobody mistakes a demo
  for a real upload. While a send to people is set up through the signer it says the opposite, plainly: it is real.
-->
<script lang="ts">
	import { peopleCopy } from '#lib/copy/strings.ts';
	import { USING_MOCK } from '#lib/services.ts';

	let { real = false }: { real?: boolean } = $props();
</script>

{#if real}
	<div class="demo real" role="note">
		<strong>Real send.</strong>
		{peopleCopy.realNote}
	</div>
{:else if USING_MOCK}
	<div class="demo" role="note">
		<strong>Demo mode.</strong> Nothing you choose here is uploaded. This screen shows how sending will
		work.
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
