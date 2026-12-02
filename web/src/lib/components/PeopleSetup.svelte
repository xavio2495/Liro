<!--
  PeopleSetup: what a send to specific people needs besides the files: the connection to the local signer, the room, and the
  card of each person. Nothing here holds a key. The signer asks the person to confirm every step in its own terminal.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { peopleCopy as t } from '#lib/copy/strings.ts';
	import type { PeopleSetup } from '#lib/send/peopleSetup.ts';
	import { DEFAULT_SIGNER_PORT, type SignerState } from '#lib/send/signerSession.ts';

	let { setup }: { setup: PeopleSetup } = $props();

	let sig = $state<SignerState>({ phase: 'idle', address: null, network: null, error: null });
	let version = $state(0);
	let words = $state('');
	let port = $state(String(DEFAULT_SIGNER_PORT));
	let roomText = $state('');
	let roomError = $state<string | null>(null);
	let cardErrors = $state<string[]>([]);

	onMount(() => {
		sig = setup.session.state;
		roomText = setup.roomText;
		const a = setup.session.subscribe((s) => (sig = s));
		const b = setup.subscribe(() => version++);
		return () => {
			a();
			b();
		};
	});

	const cards = $derived.by(() => {
		void version;
		return setup.cards;
	});
	const missing = $derived.by(() => {
		void version;
		return setup.blockers();
	});

	function connect(e: Event) {
		e.preventDefault();
		void setup.session.connect(Number(port));
	}
	function pair(e: Event) {
		e.preventDefault();
		void setup.session.submitCode(words).then(() => {
			if (setup.session.state.phase === 'paired') words = '';
		});
	}
	function room(e: Event & { currentTarget: HTMLInputElement }) {
		roomText = e.currentTarget.value;
		roomError = setup.setRoom(roomText);
	}
	async function cardFiles(e: Event & { currentTarget: HTMLInputElement }) {
		const input = e.currentTarget;
		const errors: string[] = [];
		for (const f of Array.from(input.files ?? [])) {
			// a card is a few kilobytes; anything much larger is not one
			if (f.size > 64 * 1024) {
				errors.push(`${f.name}: this is not a Liro recipient card.`);
				continue;
			}
			const err = setup.addCard(new Uint8Array(await f.arrayBuffer()));
			if (err) errors.push(`${f.name}: ${err}`);
		}
		cardErrors = errors;
		input.value = '';
	}
</script>

<section class="people-setup" aria-labelledby="ps-h">
	<h3 id="ps-h">{t.heading}</h3>
	<p class="note">{t.intro}</p>

	<div class="block">
		<h4>{t.signer}</h4>
		<div aria-live="polite">
			{#if sig.phase === 'paired'}
				<p class="ok">
					{t.connected(sig.address ?? '')}
					<button type="button" class="btn" onclick={() => void setup.session.disconnect()}>
						{t.disconnect}
					</button>
				</p>
			{:else if sig.phase === 'starting'}
				<p>{t.connecting}</p>
			{:else if sig.phase === 'finishing'}
				<p>{t.finishing}</p>
			{/if}
			{#if sig.error}<p class="err" role="alert">{sig.error}</p>{/if}
		</div>

		{#if sig.phase === 'idle' || sig.phase === 'failed'}
			<form onsubmit={connect}>
				<button type="submit" class="btn primary">{t.connect}</button>
				<details class="adv">
					<summary>{t.portLabel}</summary>
					<label>
						{t.portLabel}
						<input type="number" min="1" max="65535" inputmode="numeric" bind:value={port} />
					</label>
				</details>
			</form>
		{:else if sig.phase === 'needCode'}
			<form onsubmit={pair}>
				<label for="ps-words">{t.enterWords}</label>
				<input
					id="ps-words"
					type="text"
					autocomplete="off"
					autocapitalize="none"
					spellcheck="false"
					bind:value={words}
					aria-describedby="ps-words-hint"
				/>
				<p id="ps-words-hint" class="note">{t.wordsHint}</p>
				<button type="submit" class="btn primary" disabled={!words.trim()}>{t.pair}</button>
			</form>
		{/if}
	</div>

	<div class="block">
		<h4><label for="ps-room">{t.room}</label></h4>
		<input
			id="ps-room"
			type="text"
			spellcheck="false"
			autocomplete="off"
			value={roomText}
			oninput={room}
			aria-describedby="ps-room-hint"
			aria-invalid={roomError ? 'true' : undefined}
		/>
		<p id="ps-room-hint" class="note">{t.roomHint}</p>
		{#if roomError}<p class="err" role="alert">{roomError}</p>{/if}
	</div>

	<div class="block">
		<h4><label for="ps-cards">{t.cards}</label></h4>
		<p class="note">{t.cardsHint}</p>
		<input id="ps-cards" type="file" multiple accept=".card" onchange={cardFiles} />
		{#if cardErrors.length}
			<ul class="err" role="alert">
				{#each cardErrors as e (e)}<li>{e}</li>{/each}
			</ul>
		{/if}
		{#if cards.length}
			<ul class="cards">
				{#each cards as c (c.account)}
					<li>
						<span><strong>{c.displayName || 'Unnamed'}</strong> <code>{c.account}</code></span>
						<button
							type="button"
							class="btn"
							aria-label={t.removeCard(c.displayName || c.account)}
							onclick={() => setup.removeCard(c.account)}
						>
							×
						</button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>

	{#if missing.length}
		<div class="block">
			<h4>{t.missing}</h4>
			<ul>
				{#each missing as m (m)}<li>{m}</li>{/each}
			</ul>
		</div>
	{:else}
		<p class="note">{t.realNote}</p>
	{/if}
</section>

<style>
	.people-setup {
		margin: 16px 0;
		padding: 14px 16px;
		border: 1px solid var(--control-edge);
		border-radius: var(--radius-md);
	}
	h3 {
		margin: 0 0 6px;
	}
	h4 {
		margin: 0 0 6px;
		font-size: 0.95rem;
	}
	.block {
		margin-top: 14px;
	}
	.note {
		color: var(--ink-1);
		font-size: 0.86rem;
		margin: 4px 0 8px;
	}
	.err {
		color: var(--ink-0);
		border-left: 3px solid var(--accent);
		padding-left: 8px;
		margin: 6px 0;
	}
	.ok {
		margin: 0 0 6px;
	}
	input[type='text'],
	input[type='number'] {
		width: 100%;
		max-width: 34rem;
		padding: 8px 10px;
		border: 1px solid var(--control-edge);
		border-radius: var(--radius-sm);
		background: transparent;
		color: inherit;
		font: inherit;
	}
	.adv {
		margin-top: 8px;
	}
	.cards {
		list-style: none;
		padding: 0;
		margin: 8px 0 0;
	}
	.cards li {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 8px;
		padding: 4px 0;
		overflow-wrap: anywhere;
	}
	code {
		font-size: 0.8rem;
	}
</style>
