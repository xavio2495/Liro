<script lang="ts">
	import { LIMITS } from '#lib/data/limits.ts';
</script>

<svelte:head>
	<title>Limits · Liro</title>
</svelte:head>

<h1>What Liro does not do</h1>

<p class="lede">
	Liro makes the member list and the document unforgeable and attributable. It does not do the
	following, and the page says so on purpose.
</p>

<ol class="limits">
	{#each LIMITS as l (l.title)}
		<li>
			<strong>{l.title}</strong>
			{#if l.when}<em class="when">Applies when: {l.when}</em>{/if}
			<span>{l.body}</span>
			{#if l.details}
				<details>
					<summary>Details</summary>
					<span>{l.details}</span>
				</details>
			{/if}
		</li>
	{/each}
</ol>

<style>
	.limits {
		padding-left: 1.4em;
	}
	.limits li {
		margin-bottom: 1.1em;
	}
	.limits strong {
		display: block;
	}
	.when {
		display: block;
		color: var(--ink-1);
		font-size: 0.86rem;
	}
	.limits span {
		color: var(--ink-1);
	}
</style>
