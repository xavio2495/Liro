<script lang="ts">
	import { onMount } from 'svelte';
	import type { createApprovals, Pending } from './lib/approvals.ts';
	import type { Vault } from './lib/vault.ts';

	type Status = Awaited<ReturnType<Vault['status']>>;
	let {
		vault,
		approvals,
		appOrigin,
		bindFingerprint
	}: {
		vault: Vault;
		approvals: ReturnType<typeof createApprovals>;
		appOrigin: string | undefined;
		bindFingerprint: (f: (v: string) => void) => void;
	} = $props();

	let status = $state<Status>({ state: 'none' });
	let pending = $state<Pending | null>(null);
	let fingerprint = $state<string | null>(null);
	const when = (s: bigint) => new Date(Number(s) * 1000).toUTCString();

	async function refresh() {
		status = await vault.status();
	}
	onMount(() => {
		bindFingerprint((v) => (fingerprint = v));
		const stop = approvals.subscribe((p) => {
			pending = p;
			void refresh();
		});
		void refresh();
		const t = setInterval(() => void refresh(), 5000);
		return () => {
			stop();
			clearInterval(t);
		};
	});

	async function reset() {
		if (
			!(await approvals.ask({
				title: 'delete this vault',
				lines: ['this deletes the keys held here; your signer is not affected']
			}))
		)
			return;
		await vault.reset();
		fingerprint = null;
		await refresh();
	}
</script>

<main>
	<h1>Liro vault</h1>
	<p class="where">
		You are on <strong>{location.origin}</strong>. Check the address bar: this window must be the
		vault’s own address.
	</p>

	{#if !appOrigin}
		<p role="alert" class="err">
			This vault was built without an app to serve, so it will not open anything.
		</p>
	{/if}

	{#if pending}
		<section aria-labelledby="ask" class="ask">
			<h2 id="ask">{pending.approval.title}</h2>
			<pre>{pending.approval.lines.join('\n')}</pre>
			<p>
				<button type="button" class="primary" onclick={() => approvals.decide(true)}>
					Approve
				</button>
				<button type="button" onclick={() => approvals.decide(false)}>Decline</button>
			</p>
		</section>
	{:else}
		{#if fingerprint}
			<section aria-labelledby="fp">
				<h2 id="fp">Compare this code</h2>
				<p class="code">{fingerprint}</p>
				<p>Your signer’s terminal shows the same code. Confirm there only if they match.</p>
			</section>
		{/if}
		<section aria-labelledby="st">
			<h2 id="st">This vault</h2>
			{#if status.state === 'none'}
				<p>Not set up. Set it up from the page that opened this window.</p>
			{:else if status.state === 'passkey-only'}
				<p>A passkey exists, but setup has not finished.</p>
			{:else if status.state === 'expired'}
				<p>The keys held here expired and were deleted. Set it up again.</p>
			{:else}
				<dl>
					<dt>Account</dt>
					<dd>{status.account}</dd>
					<dt>Keys deleted at</dt>
					<dd>{when(status.expiresAt)}</dd>
					<dt>Code</dt>
					<dd>{status.fingerprint}</dd>
				</dl>
			{/if}
			{#if status.state !== 'none'}
				<p><button type="button" onclick={reset}>Delete this vault</button></p>
			{/if}
		</section>
	{/if}

	<p class="note">
		This window never asks for a mnemonic, a passphrase or a secret key. A page can ask it to open
		one document or sign one receipt, and it asks you first.
	</p>
</main>
