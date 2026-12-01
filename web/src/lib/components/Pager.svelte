<!--
  Pager: previous/next and a page counter for a long list. The list itself is sliced by the caller.
-->
<script lang="ts">
	let {
		page = $bindable(0),
		total,
		size,
		label = 'Pages'
	}: { page?: number; total: number; size: number; label?: string } = $props();

	const pages = $derived(Math.max(1, Math.ceil(total / size)));
	// a filter can shrink the list under the current page
	$effect(() => {
		if (page > pages - 1) page = pages - 1;
	});
</script>

{#if total > size}
	<nav class="pager" aria-label={label}>
		<button
			type="button"
			class="btn"
			onclick={() => (page = Math.max(0, page - 1))}
			disabled={page === 0}
		>
			Previous
		</button>
		<span aria-live="polite">Page {page + 1} of {pages} · {total} in all</span>
		<button
			type="button"
			class="btn"
			onclick={() => (page = Math.min(pages - 1, page + 1))}
			disabled={page >= pages - 1}
		>
			Next
		</button>
	</nav>
{/if}

<style>
	.pager {
		display: flex;
		flex-wrap: wrap;
		gap: 10px;
		align-items: center;
		margin: 14px 0 6px;
		font-size: 0.84rem;
		color: var(--ink-1);
	}
</style>
