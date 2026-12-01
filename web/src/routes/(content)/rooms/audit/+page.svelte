<script lang="ts">
	import ScrollRegion from '#lib/components/ScrollRegion.svelte';
	import Pager from '#lib/components/Pager.svelte';
	import { shortHex } from '#lib/room/model.ts';
	import { room } from '#lib/room/store.svelte.ts';

	const PAGE = 50;
	let query = $state('');
	let kind = $state('');
	let page = $state(0);

	const rows = $derived(room.view?.audit ?? []);
	const q = $derived(query.trim().toLowerCase());
	const shown = $derived(
		rows.filter(
			(r) =>
				(kind === '' || r.kind === kind) &&
				(q === '' || r.docId.toLowerCase().includes(q) || r.actor.toLowerCase().includes(q))
		)
	);
	const visible = $derived(shown.slice(page * PAGE, (page + 1) * PAGE));
	const when = (t: bigint | undefined) =>
		t === undefined ? '—' : new Date(Number(t) * 1000).toISOString().replace('.000Z', 'Z');
</script>

<svelte:head>
	<title>Audit log · Liro</title>
</svelte:head>

{#if rows.length === 0}
	<p>No events yet.</p>
{:else}
	<div class="toolbar">
		<label>
			<span class="sr-only">Search the log</span>
			<input
				type="search"
				placeholder="Search by document id or address"
				bind:value={query}
				oninput={() => (page = 0)}
			/>
		</label>
		<label>
			<span class="sr-only">Event type</span>
			<select bind:value={kind} onchange={() => (page = 0)}>
				<option value="">All events</option>
				<option value="DocumentRegistered">DocumentRegistered</option>
				<option value="GrantIssued">GrantIssued</option>
				<option value="Accessed">Accessed (reported)</option>
				<option value="Revoked">Revoked</option>
			</select>
		</label>
	</div>

	<ScrollRegion label="Audit log table">
		<table>
			<caption>
				Every event the contract emitted, newest first. “Accessed” is reported by the member: it
				shows they chose to log a fetch, not that one happened.
			</caption>
			<thead>
				<tr>
					<th scope="col">When (UTC)</th>
					<th scope="col" class="num">Block</th>
					<th scope="col">Event</th>
					<th scope="col">Document</th>
					<th scope="col">Account</th>
					<th scope="col">Detail</th>
					<th scope="col">Tx</th>
				</tr>
			</thead>
			<tbody>
				{#each visible as r (`${r.txHash}-${r.logIndex}`)}
					<tr>
						<td>{when(r.timestamp)}</td>
						<td class="num">{String(r.blockNumber)}</td>
						<td>{r.kind}</td>
						<td class="mono">{shortHex(r.docId, 8, 4)}</td>
						<td class="mono">{shortHex(r.actor, 10, 6)}</td>
						<td>{r.detail}</td>
						<td class="mono">{shortHex(r.txHash, 8, 4)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</ScrollRegion>
	<Pager bind:page total={shown.length} size={PAGE} label="Audit log" />
	{#if shown.length === 0}
		<p>No event matches.</p>
	{/if}
{/if}
