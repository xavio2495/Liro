<script lang="ts">
	import { onMount } from 'svelte';
	import { abuseCopy as t } from '#lib/copy/strings.ts';
	import { ABUSE_KINDS, type AbuseKind, docIdFromQuery, reportAbuse } from '#lib/relay/abuse.ts';
	import { relayBase } from '#lib/services.ts';

	let docId = $state<string | null>(null);
	let ready = $state(false);
	let kind = $state<AbuseKind | null>(null);
	let phase = $state<'idle' | 'sending' | 'sent' | 'failed'>('idle');
	let status: HTMLParagraphElement | undefined = $state();
	const base = relayBase();

	// the link names its document in the query; read in the browser, since the page is built once for every document
	onMount(() => {
		docId = docIdFromQuery(location.search);
		ready = true;
	});

	async function send(e: SubmitEvent) {
		e.preventDefault();
		if (!docId || !kind || !base) return;
		phase = 'sending';
		phase = (await reportAbuse(base, docId, kind)) === 'sent' ? 'sent' : 'failed';
		status?.focus();
	}
</script>

<svelte:head>
	<title>{t.title} · Liro</title>
	<meta name="robots" content="noindex" />
</svelte:head>

<h1>{t.title}</h1>

{#if !ready}
	<p class="lede">{t.lede}</p>
{:else if !docId}
	<p class="lede">{t.noDoc}</p>
{:else if !base}
	<p class="lede">{t.unavailable}</p>
{:else}
	<p class="lede">{t.lede}</p>
	{#if phase === 'sent'}
		<p tabindex="-1" role="status" bind:this={status} class="thanks">{t.thanks}</p>
	{:else}
		<form onsubmit={send}>
			<fieldset>
				<legend>{t.legend}</legend>
				{#each ABUSE_KINDS as k (k)}
					<label class="choice">
						<input type="radio" name="kind" value={k} bind:group={kind} />
						{t.options[k]}
					</label>
				{/each}
			</fieldset>
			<p>
				<button
					type="submit"
					class="btn primary"
					disabled={kind === null || phase === 'sending'}
					aria-describedby={kind === null ? 'pick-hint' : undefined}
				>
					{phase === 'sending' ? t.sending : t.send}
				</button>
				{#if kind === null}<span id="pick-hint" class="note">{t.pick}</span>{/if}
			</p>
			{#if phase === 'failed'}
				<p tabindex="-1" role="alert" bind:this={status} class="err">{t.failed}</p>
			{/if}
		</form>
	{/if}
	<p class="note">{t.cannot}</p>
	<p class="note">{t.honest}</p>
{/if}

<style>
	fieldset {
		border: 0;
		padding: 0;
		margin: 0 0 12px;
	}
	legend {
		font-weight: 600;
		margin-bottom: 8px;
	}
	.choice {
		display: block;
		padding: 6px 0;
	}
	.note {
		color: var(--ink-1);
		font-size: 0.88rem;
	}
	.err {
		border-left: 3px solid var(--accent);
		padding-left: 8px;
	}
	.thanks {
		font-weight: 600;
	}
</style>
