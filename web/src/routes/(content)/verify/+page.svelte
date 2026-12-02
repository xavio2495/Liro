<script lang="ts">
	import { onMount } from 'svelte';
	import HeaderCheck from '#lib/components/HeaderCheck.svelte';
	import ScrollRegion from '#lib/components/ScrollRegion.svelte';
	import { isDefaultContract, CONFIG } from '#lib/room/config.ts';
	import { verifyInWorker } from '#lib/room/verify-client.ts';
	import { getVerifyContextFor } from '#lib/services.ts';
	import { proofCopy } from '#lib/copy/strings.ts';
	import {
		plainVerdictV2,
		readV2Drop,
		runV2,
		sniff,
		type V2Drop,
		type V2Result
	} from '#lib/verify/v2page.ts';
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
	let v2res = $state<V2Result | null>(null);
	let v2name = $state('');
	let v2demo = $state(false);
	// the file the header check runs over: only for one checked against the live chain
	let v2drop = $state.raw<V2Drop | null>(null);

	const isDefault = isDefaultContract(CONFIG.contract);
	const verdict = $derived(report ? plainVerdict(report) : null);
	const verdict2 = $derived(v2res ? plainVerdictV2(v2res) : null);

	async function run(files: FileList | File[]) {
		error = null;
		report = null;
		v2res = null;
		v2drop = null;
		const list = Array.from(files);
		// a .liro container or a version-2 envelope goes to the new checks; anything else is an older (version 1) file
		const kinds = await Promise.all(list.map((f) => sniff(f)));
		const first = kinds.findIndex((k) => k !== 'other');
		if (first >= 0) {
			busy = true;
			try {
				const file = list[first] as File;
				v2name = file.name;
				const drop = await readV2Drop(file, kinds[first] as 'pack' | 'envelope');
				const where = await getVerifyContextFor(drop.envelope);
				v2demo = where.demo;
				v2drop = where.demo ? null : drop;
				v2res = await runV2(drop, where.ctx);
				dropped = null;
			} catch (e) {
				error = e instanceof Error ? e.message : String(e);
			} finally {
				busy = false;
			}
			return;
		}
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

	// a .liro file opened from the desktop (the installed app's file handler) arrives through the launch queue
	onMount(() => {
		const q = (
			window as unknown as {
				launchQueue?: {
					setConsumer(f: (p: { files: Array<{ getFile(): Promise<File> }> }) => void): void;
				};
			}
		).launchQueue;
		q?.setConsumer(async (p) => {
			if (p.files.length > 0) void run(await Promise.all(p.files.map((h) => h.getFile())));
		});
	});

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
	<p>Drop a <code>.liro</code> file (or an older <code>.envelope</code>) here, or</p>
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

<details class="legacy">
	<summary>Older documents (version 1)</summary>
	<p class="note">
		Files from before version 2 (an <code>.envelope</code> with its optional <code>.body</code> and
		card <code>.json</code> files) are checked the older way. Drop them above as usual; this only sets
		how old a recipient card may be.
	</p>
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
</details>

<div role="status" aria-live="polite">
	{#if busy}
		<p class="note">Verifying…</p>
	{/if}
	{#if v2name && v2res}
		<p class="note">checked: {v2name}</p>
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

{#if v2res && verdict2}
	<section aria-labelledby="verdict2">
		<h2 id="verdict2">
			<span class="badge {verdict2.cls}">{verdict2.headline.toUpperCase()}</span>
		</h2>
		{#if v2demo}
			<p role="note"><strong>{proofCopy.demoWorld}</strong></p>
		{/if}
		{#each verdict2.lines as line (line)}
			<p>{line}</p>
		{/each}
		{#if v2drop}
			{#key v2drop}<HeaderCheck drop={v2drop} />{/key}
		{/if}
		<details class="proof">
			<summary>Show proof</summary>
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
						{#each v2res.report.checks as c (c.id)}
							<tr>
								<td><span class="badge {c.status}">{c.status.toUpperCase()}</span></td>
								<td>{c.title}</td>
								<td class="mono">{c.detail}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</ScrollRegion>
			{#if v2res.report.notes.length > 0}
				<ul class="note">
					{#each v2res.report.notes as n (n)}<li>{n}</li>{/each}
				</ul>
			{/if}
			<p class="note">
				Not shown here, because it needs a key: that a copy unlocks and the document opens.
			</p>
		</details>
	</section>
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
	.legacy {
		margin: 0 0 16px;
	}
	.legacy summary {
		cursor: pointer;
		min-height: 44px;
		display: flex;
		align-items: center;
		font-weight: 600;
		color: var(--accent);
	}
	.proof summary {
		cursor: pointer;
		font-weight: 600;
		color: var(--accent);
	}
	.drop {
		border: 2px dashed var(--control-edge);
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
