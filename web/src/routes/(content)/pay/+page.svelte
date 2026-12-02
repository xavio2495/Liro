<script lang="ts">
	import { onMount } from 'svelte';
	import { payCopy as t } from '#lib/copy/strings.ts';
	import { shortAddress } from '#lib/format.ts';
	import { EscrowChainError, type LiveEscrow, liveEscrow } from '#lib/pay/escrowChain.ts';
	import { asAccount, asId } from '#lib/pay/escrowViews.ts';
	import {
		COPY,
		loadOffer,
		loadPurchases,
		loadSales,
		nativeCredit,
		type OfferView,
		type OrderView
	} from '#lib/pay/model.ts';

	let escrow = $state<LiveEscrow | null>(null);
	let ready = $state(false);
	let refused = $state(false);
	let offerInput = $state('');
	let accountInput = $state('');
	let offerPhase = $state<'idle' | 'loading' | 'done' | 'bad' | 'failed' | 'wrong' | 'missing'>(
		'idle'
	);
	let accountPhase = $state<'idle' | 'loading' | 'done' | 'bad' | 'failed' | 'wrong'>('idle');
	let offer = $state<OfferView | null>(null);
	let purchases = $state<OrderView[]>([]);
	let sales = $state<OrderView[]>([]);
	let credit = $state<string | null>(null);

	// deadlines are judged against the chain's latest block time, read when the lookup starts
	const deps = async () => {
		const e = escrow as LiveEscrow;
		const now = await e.chainTime();
		return { views: e.views, logs: e.logs, now: () => now };
	};

	async function lookOffer() {
		const id = asId(offerInput.trim());
		if (!id) return void (offerPhase = 'bad');
		offerPhase = 'loading';
		try {
			await (escrow as LiveEscrow).verifyIdentity();
			offer = await loadOffer(await deps(), id, asAccount(accountInput.trim()) ?? undefined);
			offerPhase = offer ? 'done' : 'missing';
		} catch (e) {
			offerPhase = e instanceof EscrowChainError ? 'wrong' : 'failed';
		}
	}

	async function lookAccount() {
		const a = asAccount(accountInput.trim());
		if (!a) return void (accountPhase = 'bad');
		accountPhase = 'loading';
		try {
			await (escrow as LiveEscrow).verifyIdentity();
			const d = await deps();
			[purchases, sales, credit] = await Promise.all([
				loadPurchases(d, a),
				loadSales(d, a),
				nativeCredit(d, a)
			]);
			accountPhase = 'done';
		} catch (e) {
			accountPhase = e instanceof EscrowChainError ? 'wrong' : 'failed';
		}
	}

	// a link may carry the offer or the account in the query; read in the browser, since the page is built once for everyone
	onMount(() => {
		try {
			escrow = liveEscrow();
		} catch {
			// a network profile this build refuses (such as mainnet without its acknowledgement): say so, never a blank page
			refused = true;
		}
		ready = true;
		const q = new URLSearchParams(location.search);
		if (escrow && q.get('offer')) {
			offerInput = q.get('offer') ?? '';
			void lookOffer();
		}
	});
</script>

<svelte:head>
	<title>{t.title} · Liro</title>
	<meta name="robots" content="noindex" />
</svelte:head>

<h1>{t.title}</h1>

{#if !ready}
	<p class="lede">{t.lede}</p>
{:else if refused}
	<p class="lede" role="alert">{t.refused}</p>
{:else if !escrow}
	<p class="lede" role="status">{COPY.unavailable}</p>
	<p class="note">{COPY.unavailableDetail}</p>
{:else}
	<p class="lede">{t.lede}</p>

	<section aria-labelledby="offer-h">
		<h2 id="offer-h">{t.offerHeading}</h2>
		<form
			onsubmit={(e) => {
				e.preventDefault();
				void lookOffer();
			}}
		>
			<label>
				{t.offerLabel}
				<input type="text" bind:value={offerInput} spellcheck="false" autocomplete="off" />
			</label>
			<button type="submit" class="btn primary" disabled={offerPhase === 'loading'}>
				{t.offerGo}
			</button>
		</form>
		{#if offerPhase === 'loading'}<p role="status">{t.loading}</p>{/if}
		{#if offerPhase === 'bad'}<p role="alert" class="err">{t.badOffer}</p>{/if}
		{#if offerPhase === 'failed'}<p role="alert" class="err">{t.failed}</p>{/if}
		{#if offerPhase === 'wrong'}<p role="alert" class="err">{t.notReviewed}</p>{/if}
		{#if offerPhase === 'missing'}<p role="status">{COPY.noOffer}</p>{/if}
		{#if offerPhase === 'done' && offer}
			<dl>
				<dt>{t.seller}</dt>
				<dd>{shortAddress(offer.payee)}</dd>
				<dt>{t.price}</dt>
				<dd>{offer.price}</dd>
				<dt>{t.arbiter}</dt>
				<dd>{offer.arbiter ? shortAddress(offer.arbiter) : t.none}</dd>
			</dl>
			<p class="note">{t.ordersPaid(offer.orders)}</p>
			{#if !offer.open}<p class="err">{COPY.closedOffer}</p>{/if}
			{#each offer.notices as n (n.id)}
				<p role="alert" class="err">{n.text}</p>
			{/each}
			<h3>{t.checkoutHeading}</h3>
			<ul>
				{#each offer.checkout as line (line)}<li>{line}</li>{/each}
			</ul>
		{/if}
	</section>

	<section aria-labelledby="orders-h">
		<h2 id="orders-h">{t.accountHeading}</h2>
		<form
			onsubmit={(e) => {
				e.preventDefault();
				void lookAccount();
			}}
		>
			<label>
				{t.accountLabel}
				<input type="text" bind:value={accountInput} spellcheck="false" autocomplete="off" />
			</label>
			<button type="submit" class="btn primary" disabled={accountPhase === 'loading'}>
				{t.accountGo}
			</button>
		</form>
		{#if accountPhase === 'loading'}<p role="status">{t.loading}</p>{/if}
		{#if accountPhase === 'bad'}<p role="alert" class="err">{t.badAccount}</p>{/if}
		{#if accountPhase === 'failed'}<p role="alert" class="err">{t.failed}</p>{/if}
		{#if accountPhase === 'wrong'}<p role="alert" class="err">{t.notReviewed}</p>{/if}
		{#if accountPhase === 'done'}
			{#if credit}<p class="strong">{credit}</p>{/if}
			{#each [{ title: t.purchases, rows: purchases }, { title: t.sales, rows: sales }] as group (group.title)}
				<h3>{group.title}</h3>
				{#if group.title === t.sales}<p class="note">{t.sellerPayee}</p>{/if}
				{#if group.rows.length === 0}
					<p class="note">{COPY.noOrders}</p>
				{:else}
					<ul class="orders">
						{#each group.rows as o (o.orderId)}
							<li>
								<strong>{o.status.label}</strong> · {o.amount}
								<br />{o.status.detail}
								{#if o.status.next}<br /><em>{o.status.next}</em>{/if}
							</li>
						{/each}
					</ul>
				{/if}
			{/each}
		{/if}
	</section>

	<p class="note">{t.trust}</p>
	<p class="note">{t.disclaimer}</p>
{/if}

<style>
	label {
		display: block;
		margin-bottom: 8px;
	}
	input {
		display: block;
		width: 100%;
		max-width: 44rem;
		margin-top: 4px;
		font-family: var(--mono, monospace);
	}
	section {
		margin: 24px 0;
	}
	dl {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: 4px 16px;
	}
	dt {
		color: var(--ink-1);
	}
	.orders {
		padding-left: 1.2em;
	}
	.orders li {
		margin-bottom: 12px;
	}
	.note {
		color: var(--ink-1);
		font-size: 0.88rem;
	}
	.err {
		border-left: 3px solid var(--accent);
		padding-left: 8px;
	}
	.strong {
		font-weight: 600;
	}
</style>
