<script lang="ts">
	import TilePanel from '#lib/components/TilePanel.svelte';

	let { children } = $props();
</script>

<TilePanel label="Page">
	<article class="prose" id="content" tabindex="-1">
		{@render children()}
	</article>
</TilePanel>
