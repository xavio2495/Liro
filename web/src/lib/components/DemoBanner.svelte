<!--
  DemoBanner: shown on every Send and download screen while the services are test doubles, so nobody mistakes a demo
  for a real upload.
-->
<script lang="ts">
	import { USING_MOCK } from '#lib/services.ts';
</script>

{#if USING_MOCK}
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
</style>
