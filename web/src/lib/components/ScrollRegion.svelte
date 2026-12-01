<!--
  ScrollRegion: a wide table that scrolls sideways inside its own box instead of widening the page. The box is a
  labelled region and can take focus, so a keyboard user can scroll it with the arrow keys.
-->
<script lang="ts">
	let { label, children }: { label: string; children: import('svelte').Snippet } = $props();
</script>

<!-- a scrollable box must be reachable by keyboard (WCAG 2.1.1), so the tabindex is deliberate -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div class="scroll" role="region" aria-label={label} tabindex="0">
	{@render children()}
</div>

<style>
	.scroll {
		overflow-x: auto;
		margin: 0 0 1.4em;
	}
	.scroll:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}
	/* the prose rule turns narrow tables into scrolling blocks; here the box scrolls and the table stays a table */
	.scroll.scroll :global(table) {
		display: table;
		min-width: 40rem;
		margin: 0;
	}
</style>
