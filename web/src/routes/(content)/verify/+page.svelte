<script lang="ts">
	import ScrollRegion from '#lib/components/ScrollRegion.svelte';
	import { isDefaultContract, CONFIG } from '#lib/room/config.ts';
	import { verifyInWorker } from '#lib/room/verify-client.ts';
	import {
		type Dropped,
		parseMaxAgeDays,
		readDropped,
		plainVerdict
	} from '#lib/room/verify-run.ts';
	import type { VerifyReport } from '@liro/envelope';

	let over = $state(false);
	let dropped = $state<Dropped | null>(null);
	let report = $state<VerifyReport | null>(null);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let maxAgeDays = $state('30');
	let picker: HTMLInputElement | undefined = $state();

	const isDefault = isDefaultContract(CONFIG.contract);
	const verdict = $derived(report ? plainVerdict(report) : null);

	async function run(files: FileList | File[]) {
		error = null;
		report = null;
		const age = parseMaxAgeDays(maxAgeDays);
		if (!age.ok) {
			error = age.error;
			return;
		}
		const d = await readDropped(Array.from(files));
		dropped = d;
		if (d.errors.length > 0) {
			error = d.errors.join('; ');
			return;
		}
		if (!d.envelope) {
			error =
				'Drop the .envelope file (optionally with its .body and the members’ card .json files).';
			return;
		}
		busy = true;
		try {
			report = await verifyInWorker(d, age.ms);
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		} finally {
			busy = false;
		}
	}

	function onDrop(e: DragEvent) {
		e.preventDefault();
		over = false;
		if (e.dataTransfer?.files) void run(e.dataTransfer.files);
	}
</script>

<svelte:head>
	<title>Advanced: check a file · Liro</title>
</svelte:head>

<h1>Advanced: check a file</h1>
<p class="lede">
	Most people never need this page: a link you are sent checks the document for you. If you were
	given the files themselves, add them here and this page checks them against QoreChain, in your
	browser. Nothing is opened, no key is asked for, and your files do not leave this page.
</p>

{#if !isDefault}
	<div class="callout warn" role="alert">
		<p>
			<strong>This build is not pointed at the default Liro room</strong> ({CONFIG.contract}).
			Anyone can deploy a contract that vouches for any file; the contract check below says whether
			this one has the pinned code.
		</p>
	</div>
{/if}

<div class="toolbar">
	<label>
		Card age limit (days, at most 365)
		<input
			type="text"
			inputmode="decimal"
			bind:value={maxAgeDays}
			size="5"
			aria-describedby="age-help"
		/>
	</label>
</div>
<p id="age-help" class="note">
	Recipient cards carry only an issue date, so a maximum age is enforced; 30 days by default.
</p>

<div
	class="drop"
	class:over
	role="group"
	aria-label="Drop files to verify"
	ondragover={(e) => {
		e.preventDefault();
		over = true;
	}}
	ondragleave={() => (over = false)}
	ondrop={onDrop}
>
	<p>Drop files here, or</p>
	<button type="button" class="btn primary" onclick={() => picker?.click()}>Choose files</button>
	<input
		bind:this={picker}
		type="file"
		multiple
		class="sr-only"
		tabindex="-1"
		aria-label="Choose files to verify"
		onchange={(e) => e.currentTarget.files && void run(e.currentTarget.files)}
	/>
</div>

<div role="status" aria-live="polite">
	{#if busy}
		<p class="note">Verifying…</p>
	{/if}
	{#if dropped}
		<p class="note">
			envelope: {dropped.envelope?.name ?? '—'} · body: {dropped.body?.name ?? '—'} · cards: {dropped
				.cards.length}
			{#if dropped.ignored.length > 0}· ignored: {dropped.ignored.join(', ')}{/if}
		</p>
	{/if}
</div>
{#if error}
	<div class="callout warn" role="alert"><p>{error}</p></div>
{/if}

{#if report && verdict}
	<section aria-labelledby="verdict">
		<h2 id="verdict">
			<span class="badge {verdict.cls}">{verdict.headline.toUpperCase()}</span>
		</h2>
		{#each verdict.lines as line (line)}
			<p>{line}</p>
		{/each}
		<details class="proof">
			<summary>Show proof</summary>
			<p class="note">
				Checked against contract <code>{CONFIG.contract}</code>{isDefault
					? ' (the default Liro room).'
					: '.'}
			</p>
			<ScrollRegion label="The public checks">
				<table>
					<caption>The public checks, in order</caption>
					<thead>
						<tr>
							<th scope="col">Result</th>
							<th scope="col">Check</th>
							<th scope="col">Detail</th>
						</tr>
					</thead>
					<tbody>
						{#each report.checks as c (c.id)}
							<tr>
								<td><span class="badge {c.status}">{c.status.toUpperCase()}</span></td>
								<td>{c.title}</td>
								<td class="mono">{c.detail}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</ScrollRegion>
			<p class="note">
				Not shown here, because it needs a member’s key: that your own copy unlocks and the document
				opens. Use
				<code>liro-signer open</code>.
			</p>
		</details>
	</section>
{/if}

<style>
	.proof {
		margin-top: 14px;
	}
	.proof summary {
		cursor: pointer;
		font-weight: 600;
		color: var(--accent);
	}
	.drop {
		border: 2px dashed var(--hairline);
		border-radius: var(--radius-md);
		padding: 26px 18px;
		text-align: center;
		color: var(--ink-1);
		margin: 0 0 16px;
		transition: border-color 160ms ease;
	}
	.drop.over {
		border-color: var(--accent);
		color: var(--ink-0);
	}
	.drop p {
		margin: 0 0 12px;
	}
	.note {
		font-size: 0.84rem;
		color: var(--ink-1);
	}
	label {
		display: flex;
		flex-direction: column;
		gap: 4px;
		font-size: 0.84rem;
		color: var(--ink-1);
	}
</style>
