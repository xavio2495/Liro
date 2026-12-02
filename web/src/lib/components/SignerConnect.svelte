<!--
  SignerConnect: connecting to the local signer in two steps (the eight words, then the person accepts at its terminal). It holds
  nothing secret: the session lives in the page's memory and the keys stay in the signer.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { peopleCopy as t } from '#lib/copy/strings.ts';
	import {
		DEFAULT_SIGNER_PORT,
		type SignerSession,
		type SignerState
	} from '#lib/send/signerSession.ts';

	let { session }: { session: SignerSession } = $props();

	let sig = $state<SignerState>({ phase: 'idle', address: null, network: null, error: null });
	let words = $state('');
	let port = $state(String(DEFAULT_SIGNER_PORT));
	let digits = $state('');

	onMount(() => {
		sig = session.state;
		return session.subscribe((s) => (sig = s));
	});

	function connect(e: Event) {
		e.preventDefault();
		void session.connect(Number(port));
	}
	function checkDigits(e: Event) {
		e.preventDefault();
		session.submitDigits(digits);
		digits = '';
	}
	function pair(e: Event) {
		e.preventDefault();
		void session.submitCode(words).then(() => {
			if (session.state.phase === 'paired') words = '';
		});
	}
</script>

<div class="signer">
	<div aria-live="polite">
		{#if sig.phase === 'paired'}
			<p class="ok">
				{t.connected(sig.address ?? '')}
				<button type="button" class="btn" onclick={() => void session.disconnect()}>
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

	{#if sig.phase === 'confirming'}
		<form onsubmit={checkDigits}>
			<p>{t.linkConfirming}</p>
			<label for="sc-digits">{t.digitsLabel}</label>
			<input
				id="sc-digits"
				type="text"
				inputmode="numeric"
				pattern="[0-9]{4}"
				maxlength="4"
				autocomplete="off"
				spellcheck="false"
				bind:value={digits}
			/>
			<button type="submit" class="btn primary" disabled={digits.trim().length !== 4}>
				{t.digitsCheck}
			</button>
		</form>
	{:else if sig.phase === 'idle' || sig.phase === 'failed'}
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
			<label for="sc-words">{t.enterWords}</label>
			<input
				id="sc-words"
				type="text"
				autocomplete="off"
				autocapitalize="none"
				spellcheck="false"
				bind:value={words}
				aria-describedby="sc-words-hint"
			/>
			<p id="sc-words-hint" class="note">{t.wordsHint}</p>
			<button type="submit" class="btn primary" disabled={!words.trim()}>{t.pair}</button>
		</form>
	{/if}
</div>

<style>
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
</style>
