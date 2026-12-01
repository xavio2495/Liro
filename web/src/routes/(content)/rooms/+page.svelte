<script lang="ts">
	import ScrollRegion from '#lib/components/ScrollRegion.svelte';
	import Pager from '#lib/components/Pager.svelte';
	import { accessKey } from '#lib/room/chain.ts';
	import { type GrantView, shortHex } from '#lib/room/model.ts';
	import { checkAccess, room } from '#lib/room/store.svelte.ts';

	const PAGE = 20;
	let query = $state('');
	let page = $state(0);

	const docs = $derived(room.view?.documents ?? []);
	const q = $derived(query.trim().toLowerCase());
	const shown = $derived(
		q === ''
			? docs
			: docs.filter(
					(d) =>
						d.docId.toLowerCase().includes(q) ||
						d.current.uploader.toLowerCase().includes(q) ||
						d.grants.some(
							(g) => g.recipientQor.includes(q) || g.recipient.toLowerCase().includes(q)
						)
				)
	);
	const visible = $derived(shown.slice(page * PAGE, (page + 1) * PAGE));

	function label(g: GrantView, live: boolean | undefined) {
		// the contract's hasAccess is the truth when it was asked; the log-derived status explains it
		if (live === undefined) return { text: g.status.toUpperCase(), cls: g.status, asked: false };
		if (live) return { text: 'LIVE', cls: 'live', asked: true };
		return g.status === 'live'
			? { text: 'NO ACCESS', cls: 'fail', asked: true }
			: { text: g.status.toUpperCase(), cls: g.status, asked: true };
	}
	const pairsOf = (docId: `0x${string}`, grants: GrantView[]) =>
		grants.map((g) => [docId, g.recipient] as const);
</script>

{#if docs.length === 0}
	<p>No document has been registered on this contract since the start block.</p>
{:else}
	<div class="toolbar">
		<label>
			<span class="sr-only">Search documents</span>
			<input
				type="search"
				placeholder="Search by document id or address"
				bind:value={query}
				oninput={() => (page = 0)}
			/>
		</label>
		<button
			type="button"
			class="btn"
			disabled={room.accessBusy}
			onclick={() => checkAccess(shown.flatMap((d) => pairsOf(d.docId, d.grants)))}
		>
			{room.accessBusy ? 'Asking the contract…' : 'Check every grant with the contract'}
		</button>
	</div>

	{#each visible as d (d.docId)}
		<section class="card" aria-labelledby={`doc-${d.docId}`}>
			<h2 id={`doc-${d.docId}`} class="mono">{shortHex(d.docId, 12, 8)}</h2>
			<dl class="kv">
				<dt>Current epoch</dt>
				<dd>{String(d.current.epoch)}</dd>
				<dt>Uploader</dt>
				<dd class="mono">{d.current.uploader}</dd>
				<dt>Manifest hash</dt>
				<dd class="mono">{d.current.manifestHash}</dd>
				<dt>Body hash</dt>
				<dd class="mono">{d.current.bodyHash}</dd>
				<dt>Member-set digest</dt>
				<dd class="mono">{d.current.memberSetDigest}</dd>
				<dt>Body location</dt>
				<dd class="mono">{d.current.uri}</dd>
			</dl>

			<ScrollRegion label={`Members per epoch, document ${shortHex(d.docId, 8, 4)}`}>
				<table>
					<caption>Members per epoch</caption>
					<thead>
						<tr>
							<th scope="col">Epoch</th>
							<th scope="col">Granted at this epoch</th>
							<th scope="col">Member-set digest</th>
						</tr>
					</thead>
					<tbody>
						{#each d.epochs as e (String(e.epoch))}
							<tr>
								<td>{String(e.epoch)}</td>
								<td class="mono">
									{e.recipients.length
										? e.recipients.map((r) => shortHex(r, 10, 6)).join(', ')
										: '—'}
								</td>
								<td class="mono">{e.memberSetDigest ? shortHex(e.memberSetDigest, 10, 6) : '—'}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</ScrollRegion>

			<ScrollRegion label={`Grants, document ${shortHex(d.docId, 8, 4)}`}>
				<table>
					<caption>Grants (status from the log; “Check” asks the contract’s hasAccess)</caption>
					<thead>
						<tr>
							<th scope="col">Recipient</th>
							<th scope="col">Epoch</th>
							<th scope="col">Status</th>
							<th scope="col">Why</th>
						</tr>
					</thead>
					<tbody>
						{#if d.grants.length === 0}
							<tr><td colspan="4">no grants yet</td></tr>
						{/if}
						{#each d.grants as g (g.recipient)}
							{@const live = room.access.get(accessKey(d.docId, g.recipient))}
							{@const l = label(g, live)}
							<tr>
								<td class="mono">{g.recipientQor}</td>
								<td>{String(g.epoch)}</td>
								<td><span class="badge {l.cls}">{l.text}</span></td>
								<td>
									{g.note}{l.asked && live !== (g.status === 'live')
										? ' — the log and the contract disagree; trust the contract'
										: ''}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</ScrollRegion>
			{#if d.grants.length > 0}
				<p>
					<button
						type="button"
						class="btn"
						disabled={room.accessBusy}
						onclick={() => checkAccess(pairsOf(d.docId, d.grants))}
					>
						Check these grants
					</button>
				</p>
			{/if}
			<p class="note">
				A grant says who may be served the ciphertext. It does not stop anyone downloading a blob,
				and it cannot take back a key already unwrapped.
			</p>
		</section>
	{/each}

	<Pager bind:page total={shown.length} size={PAGE} label="Documents" />
	{#if shown.length === 0}
		<p>No document matches “{query}”.</p>
	{/if}
{/if}

<style>
	.card {
		background: var(--surface-1);
		border: 1px solid var(--hairline);
		border-radius: var(--radius-md);
		padding: 16px 20px;
		margin: 0 0 20px;
	}
	.card h2 {
		margin-top: 0;
	}
	.kv {
		display: grid;
		grid-template-columns: minmax(0, 11em) minmax(0, 1fr);
		gap: 4px 12px;
		margin: 8px 0 16px;
	}
	.kv dt {
		color: var(--ink-1);
	}
	.kv dd {
		margin: 0;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.note {
		font-size: 0.82rem;
		color: var(--ink-1);
	}
	@media (max-width: 560px) {
		.kv {
			grid-template-columns: minmax(0, 1fr);
		}
	}
</style>
