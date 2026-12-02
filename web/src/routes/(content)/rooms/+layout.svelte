<script lang="ts">
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { CONFIG, isDefaultContract } from '#lib/room/config.ts';
	import { cancelLoad, loadRoom, room, setTarget } from '#lib/room/store.svelte.ts';

	let { children } = $props();

	// the one room this build trusts; another room needs the code hash the reader trusts for it
	let otherContract = $state('');
	let otherPin = $state('');

	onMount(() => {
		if (room.phase === 'idle') void loadRoom();
		return () => cancelLoad();
	});

	const views = [
		{ href: '/rooms/', label: 'Documents & grants' },
		{ href: '/rooms/audit/', label: 'Audit log' }
	];
	const busy = $derived(room.phase === 'checking' || room.phase === 'loading');
	const isDefault = $derived(isDefaultContract(room.contract));

	function useOther(e: SubmitEvent) {
		e.preventDefault();
		setTarget(otherContract, otherPin);
		void loadRoom({ refresh: true });
	}
	function useDefault() {
		setTarget(CONFIG.contract, CONFIG.codeHash);
		void loadRoom();
	}
</script>

<svelte:head>
	<title>Rooms · Liro</title>
</svelte:head>

<h1>Rooms</h1>
<p class="lede">
	What the room contract has recorded, read from the chain in your browser. The page holds no key
	and sends nothing.
</p>

<nav class="views" aria-label="Room views">
	{#each views as v (v.href)}
		<a href={v.href} aria-current={page.url.pathname === v.href ? 'page' : undefined}>{v.label}</a>
	{/each}
</nav>

<div class="status" role="status" aria-live="polite">
	{#if busy}
		<p class="note">{room.progress || 'loading…'}</p>
	{:else if room.phase === 'ready'}
		<p class="note">
			Head block {room.head} · {room.eventCount} events{room.fromCache > 0
				? ` (${room.fromCache} from this browser’s cache)`
				: ''} · {room.view?.documents.length ?? 0} document(s).
			<button type="button" class="link" onclick={() => loadRoom({ refresh: true })}>
				Reload from the chain
			</button>
		</p>
	{/if}
</div>

{#if room.phase === 'error'}
	<div class="callout warn" role="alert">
		<p><strong>Could not load the room.</strong> {room.error}</p>
		<p><button type="button" class="btn" onclick={() => loadRoom()}>Try again</button></p>
	</div>
{:else if room.phase === 'untrusted'}
	<div class="callout warn" role="alert">
		<p>
			<strong>Not the pinned room contract: nothing was read from it.</strong>
			{#if room.foundHash}
				The code at <span class="mono">{room.contract}</span> hashes to
				<span class="mono">{room.foundHash}</span>, not the
				<span class="mono">{room.pin}</span> this page trusts.
			{:else}
				There is no contract code at <span class="mono">{room.contract}</span>.
			{/if}
			A contract with different code can show any events it likes, so this page shows none of its data.
		</p>
		{#if !isDefault}
			<p>
				<button type="button" class="btn" onclick={useDefault}>Back to the default room</button>
			</p>
		{/if}
	</div>
{:else if room.phase === 'ready' || busy}
	{#if !isDefault}
		<div class="callout warn" role="alert">
			<p>
				<strong>This is not the default Liro room.</strong> It has the code hash you gave, but anyone
				can deploy a contract with its own owner and its own records. Trust it only as far as you trust
				its owner.
			</p>
			<p>
				<button type="button" class="btn" onclick={useDefault}>Back to the default room</button>
			</p>
		</div>
	{/if}
{/if}

{#if room.phase === 'ready'}
	{@render children()}
{/if}

<details class="other">
	<summary>Look at another room contract</summary>
	<form onsubmit={useOther}>
		<p class="note">
			A contract is shown only if its runtime code hashes to the value you give. Get that hash from
			someone you trust, not from the contract's own page.
		</p>
		<label>
			Contract address
			<input type="text" bind:value={otherContract} placeholder="0x…" spellcheck="false" required />
		</label>
		<label>
			Expected code hash (keccak256 of its runtime code)
			<input type="text" bind:value={otherPin} placeholder="0x…" spellcheck="false" required />
		</label>
		<p><button class="btn" type="submit" disabled={busy}>Load this room</button></p>
	</form>
</details>

<style>
	.views {
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
		margin: 0 0 18px;
	}
	.views a {
		padding: 7px 14px;
		border-radius: 999px;
		border: 1px solid var(--control-edge) !important;
		font: 600 0.82rem/1 var(--font-body);
		color: var(--ink-1);
	}
	.views a[aria-current='page'] {
		background: var(--accent);
		border-color: var(--accent) !important;
		color: var(--surface-0);
	}
	.note {
		font-size: 0.86rem;
		color: var(--ink-1);
		margin: 0 0 14px;
	}
	.link {
		min-height: 24px;
		background: none;
		border: none;
		padding: 0;
		color: var(--accent);
		text-decoration: underline;
		cursor: pointer;
		font: inherit;
	}
	.other summary {
		min-height: 24px;
		padding: 4px 0;
		cursor: pointer;
	}
	.other {
		margin-top: 2em;
		font-size: 0.88rem;
	}
	.other label {
		display: flex;
		flex-direction: column;
		gap: 4px;
		margin: 0 0 12px;
		color: var(--ink-1);
	}
	.other input {
		width: 100%;
		font-family: var(--font-mono);
	}
</style>
