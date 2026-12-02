<!--
  PairingBanner: a pairing link from the signer's own terminal (`<origin>/#liro-pair=<secret>&port=<n>`) lands on any page. The
  secret is taken out of the address bar at once and kept in memory only; the signer's terminal shows four digits, and the
  session is used only after the person types them here (LINK-1).
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { parsePairFragment } from '#lib/bridge/transcript.ts';
	import { peopleCopy as t } from '#lib/copy/strings.ts';
	import type { SignerSession } from '#lib/send/signerSession.ts';
	import { getPeopleSetup } from '#lib/services.ts';
	import SignerConnect from './SignerConnect.svelte';

	let session = $state<SignerSession | null>(null);
	let active = $state(false);
	let badLink = $state(false);

	onMount(() => {
		const s = getPeopleSetup().session;
		session = s;
		const hash = location.hash;
		if (hash.includes('liro-pair')) {
			// the secret leaves the address bar before anything else happens
			history.replaceState(history.state, '', location.pathname + location.search);
			try {
				const { secret, port } = parsePairFragment(hash);
				s.setPendingLink(secret, port);
				void s.connectWithLink();
			} catch {
				badLink = true;
			}
			active = true;
		}
		return s.subscribe((x) => {
			if (x.phase === 'starting' || x.phase === 'confirming') active = true;
			if (x.phase === 'paired') active = false;
		});
	});
</script>

{#if active && session}
	<aside class="pairing" role="region" aria-label={t.linkPairing}>
		<h2>{t.linkPairing}</h2>
		{#if badLink}<p class="err" role="alert">{t.linkBad}</p>{/if}
		<SignerConnect {session} />
		<p><button type="button" class="btn" onclick={() => (active = false)}>Close</button></p>
	</aside>
{/if}

<style>
	.pairing {
		position: fixed;
		inset: 12px 12px auto auto;
		z-index: 200;
		max-width: min(30rem, calc(100vw - 24px));
		padding: 14px 16px;
		background: var(--paper);
		color: var(--ink-0);
		border: 1px solid var(--control-edge);
		border-radius: var(--radius-md);
		box-shadow: 0 8px 28px rgb(0 0 0 / 0.3);
	}
	h2 {
		margin: 0 0 8px;
		font-size: 1rem;
	}
	.err {
		border-left: 3px solid var(--accent);
		padding-left: 8px;
	}
</style>
