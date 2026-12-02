<script lang="ts">
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import DemoBanner from '#lib/components/DemoBanner.svelte';
	import SignerConnect from '#lib/components/SignerConnect.svelte';
	import VaultActions from '#lib/components/VaultActions.svelte';
	import { vaultOrigin } from '#lib/vault/config.ts';
	import ScrollRegion from '#lib/components/ScrollRegion.svelte';
	import { downloadCopy, peopleCopy, proofCopy } from '#lib/copy/strings.ts';
	import { DownloadFlow, verdictOf } from '#lib/download/model.ts';
	import { fmtDate, fmtDateTime, fmtSize, shortAddress } from '#lib/format.ts';
	import type { SignerSession, SignerState } from '#lib/send/signerSession.ts';
	import { getDocSource, getPeopleSetup, isDemoDoc } from '#lib/services.ts';

	const docId = page.params.docId ?? '';
	const standIn = isDemoDoc(docId);
	// the secret in the link never leaves the browser: it is read here and not sent anywhere
	const fragment = typeof location === 'undefined' ? '' : location.hash;
	const flow = new DownloadFlow(getDocSource(), docId, fragment);
	let s = $state(flow.state);
	let password = $state('');
	let proofOpen = $state(false);
	let heading: HTMLHeadingElement | undefined = $state();
	// previews are the sender's small images; each is shown as a plain <img> from a blob: address, never inlined
	let previewUrls = $state<Record<number, string>>({});
	$effect(() => {
		const urls: Record<number, string> = {};
		for (const [i, b] of s.previews) urls[i] = URL.createObjectURL(b);
		previewUrls = urls;
		return () => {
			for (const u of Object.values(urls)) URL.revokeObjectURL(u);
		};
	});

	// a document shared with named people opens through the person's own signer
	let signer = $state<SignerSession | null>(null);
	let signerPhase = $state<SignerState['phase']>('idle');
	let opening = $state(false);
	const vaultAt = vaultOrigin();

	onMount(() => {
		const session = getPeopleSetup().session;
		signer = session;
		signerPhase = session.state.phase;
		const offSigner = session.subscribe((x) => (signerPhase = x.phase));
		const off = flow.subscribe(() => (s = flow.state));
		void flow.open();
		return () => {
			off();
			offSigner();
			flow.dispose();
		};
	});

	// after a result appears, move focus to the heading so a screen reader starts reading the answer
	$effect(() => {
		if (s.phase !== 'checking') heading?.focus();
	});

	const view = $derived(s.view);
	const ok = $derived(view?.kind === 'ok' ? view : null);
	const title = $derived(
		s.phase === 'checking'
			? downloadCopy.checking
			: ok
				? ok.sender?.name
					? downloadCopy.fromSender(ok.sender.name)
					: downloadCopy.fileFromAnonymous
				: s.phase === 'expired'
					? downloadCopy.expiredTitle
					: s.phase === 'incomplete'
						? downloadCopy.incompleteTitle
						: s.phase === 'mismatch'
							? downloadCopy.mismatchTitle
							: downloadCopy.unreachableTitle
	);
	const proof = $derived(view && 'proof' in view ? view.proof : []);

	function save() {
		for (const f of s.files) {
			const url = URL.createObjectURL(f.blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = f.name;
			document.body.appendChild(a);
			a.click();
			a.remove();
			setTimeout(() => URL.revokeObjectURL(url), 10_000);
		}
	}
	async function openWithSigner() {
		opening = true;
		await flow.unlockWithSigner();
		opening = false;
	}
	function unlock(e: SubmitEvent) {
		e.preventDefault();
		void flow.submitPassword(password);
	}
</script>

<svelte:head>
	<title>A file · Liro</title>
	<meta name="robots" content="noindex" />
	<meta name="referrer" content="no-referrer" />
</svelte:head>

<DemoBanner demo={standIn} reading />
<h1 tabindex="-1" bind:this={heading} class:danger={s.phase === 'mismatch'}>{title}</h1>
<div role="status" aria-live="polite" class="sr-only">
	{#if s.phase === 'downloading'}{downloadCopy.downloading(
			s.pct
		)}{:else if s.phase === 'finishing'}{downloadCopy.finishing}{/if}
</div>

{#if s.phase === 'checking'}
	<div class="skeleton" aria-busy="true"><span></span><span></span><span></span></div>
{:else if ok}
	<section class="badge-card" aria-labelledby="verdict-h">
		<h2 id="verdict-h">
			{#if verdictOf(ok) === 'authentic'}<span class="badge pass">
					{downloadCopy.authentic.toUpperCase()}
				</span>{:else}<span class="badge skip">{downloadCopy.partialBadge.toUpperCase()}</span>{/if}
		</h2>
		<p class="who">
			{#if ok.sender?.address}
				{ok.sender.name
					? downloadCopy.sentBy(ok.sender.name, shortAddress(ok.sender.address))
					: downloadCopy.sentByAddress(shortAddress(ok.sender.address))}
			{:else}
				{downloadCopy.senderUnknown}
			{/if}
		</p>
		<p>
			{(standIn ? downloadCopy.recordedDemo : downloadCopy.recordedOn)(fmtDateTime(ok.recordedAt))}
		</p>
		<p>{downloadCopy.notChanged}</p>
		{#if ok.sharedWith !== null}<p>{downloadCopy.sharedWith(ok.sharedWith)}</p>{/if}
		{#if ok.changedBy}<p>{downloadCopy.changedBy(ok.changedBy)}</p>{/if}
		{#if ok.senderChangedFrom !== undefined}
			<div class="callout warn" role="alert">
				<p><strong>{downloadCopy.senderChangedTitle}</strong></p>
				<p>
					{downloadCopy.senderChangedBody} ({downloadCopy
						.olderVersion(ok.senderChangedFrom)
						.replace(/^.*Showing/, 'Showing')})
				</p>
			</div>
		{/if}
		{#if ok.rightsNote}
			<p class="callout warn" role="note">
				{ok.rightsNote === 'unchecked' ? downloadCopy.rightsUnchecked : downloadCopy.rightsRemoved}
			</p>
		{/if}
		{#if ok.olderVersion !== undefined}
			<p class="callout warn" role="alert">{downloadCopy.olderVersion(ok.olderVersion)}</p>
		{/if}
	</section>
{/if}

{#if view && s.phase !== 'checking' && s.phase !== 'expired' && s.phase !== 'incomplete'}
	<details class="proof" bind:open={proofOpen}>
		<summary>{proofOpen ? downloadCopy.hideProof : downloadCopy.showProof}</summary>
		<ScrollRegion label={proofCopy.table}>
			<table>
				<caption>{proofCopy.table}</caption>
				<thead>
					<tr><th scope="col">Result</th><th scope="col">Check</th><th scope="col">Detail</th></tr>
				</thead>
				<tbody>
					{#each proof as r (r.title)}
						<tr>
							<td><span class="badge {r.status}">{r.status.toUpperCase()}</span></td>
							<td>{r.title}</td>
							<td class="mono">{r.detail}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</ScrollRegion>
		{#if ok?.sender?.address}
			<p class="note">
				{proofCopy.signer}: <span class="mono">{ok.sender.address}</span> (a name the sender chose for
				themselves, not checked on its own)
			</p>
		{/if}
		<p class="note"><a href="/docs/keyless-verify/">{downloadCopy.whyTrust}</a></p>
	</details>
{/if}

{#if s.phase === 'locked' && ok?.requiresSigner}
	<section class="pw" aria-labelledby="member-h">
		<h2 id="member-h">{peopleCopy.memberTitle}</h2>
		<p class="note">{peopleCopy.memberNote}</p>
		{#if signer}<SignerConnect session={signer} />{/if}
		{#if opening}<p role="status">{peopleCopy.waitingOpen}</p>{/if}
		{#if s.error}<p class="err" role="alert">{s.error}</p>{/if}
		<p>
			<button
				type="button"
				class="btn primary"
				disabled={signerPhase !== 'paired' || opening}
				onclick={openWithSigner}
			>
				{peopleCopy.openWithSigner}
			</button>
		</p>
		{#if vaultAt}
			<VaultActions
				origin={vaultAt}
				{signer}
				paired={signerPhase === 'paired'}
				busy={opening}
				onopen={openWithSigner}
			/>
		{/if}
	</section>
{:else if s.phase === 'locked'}
	<form class="pw" onsubmit={unlock}>
		<h2>{downloadCopy.passwordTitle}</h2>
		<label>
			{downloadCopy.passwordField}
			<input
				type="text"
				bind:value={password}
				autocomplete="off"
				autocapitalize="none"
				spellcheck="false"
				aria-describedby={s.passwordError ? 'pw-err' : undefined}
			/>
		</label>
		{#if s.passwordError}<p id="pw-err" class="err" role="alert">{s.passwordError}</p>{/if}
		<p><button type="submit" class="btn primary">{downloadCopy.passwordContinue}</button></p>
	</form>
{:else if s.phase === 'ready' || s.phase === 'downloading' || s.phase === 'finishing' || s.phase === 'saved' || s.phase === 'failed'}
	{#if s.contents}
		{#if s.contents.message}<blockquote><p>{s.contents.message}</p></blockquote>{/if}
		{#if Object.keys(previewUrls).length > 0}<p class="note">{downloadCopy.previewNote}</p>{/if}
		{#if s.contents.namesAlike}
			<p class="callout warn" role="alert">{downloadCopy.namesAlike}</p>
		{/if}
		{#if s.contents.namesWritten}<p class="note">{downloadCopy.namesWritten}</p>{/if}
		<ul class="files" aria-label="Files">
			<!-- by place: two written-out names could still read the same -->
			{#each s.contents.files as f, i (i)}
				<li>
					<span class="name">
						{#if previewUrls[i]}<img
								class="thumb"
								src={previewUrls[i]}
								alt=""
								width="48"
								height="48"
							/>{/if}{f.name}
					</span><span class="size">{fmtSize(f.size)}</span>
					{#if s.phase === 'ready' && flow.canFetchOne}
						<button
							type="button"
							class="btn small"
							aria-label="{downloadCopy.saveOne} {f.name}"
							onclick={() => flow.downloadOne(i)}
						>
							{downloadCopy.saveOne}
						</button>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
	{#if s.phase === 'failed'}
		<div class="callout warn" role="alert"><p>{s.error}</p></div>
	{/if}
	{#if s.phase === 'downloading' || s.phase === 'finishing'}
		<div
			class="bar"
			role="progressbar"
			aria-valuemin="0"
			aria-valuemax="100"
			aria-valuenow={s.pct}
			aria-label="Download progress"
		>
			<span style:width="{s.pct}%"></span>
		</div>
		<p class="note">
			{s.phase === 'finishing' ? downloadCopy.finishing : downloadCopy.downloading(s.pct)}
		</p>
		<p><button type="button" class="btn" onclick={() => flow.cancel()}>Cancel</button></p>
	{:else if s.phase === 'saved'}
		<p>
			<button type="button" class="btn primary" onclick={save}>
				Save {s.files.length === 1 ? (s.files[0]?.name ?? '') : 'files'}
			</button>
		</p>
		{#if s.savedOne}
			<p class="note">{downloadCopy.savedOneNote}</p>
			<p>
				<button type="button" class="btn" onclick={() => flow.backToList()}>
					{downloadCopy.chooseAnother}
				</button>
			</p>
		{:else}
			<p class="note">Your checks passed and the file is ready to save.</p>
		{/if}
	{:else}
		<p>
			<button type="button" class="btn primary" onclick={() => flow.download()}>
				{(s.contents?.files.length ?? 0) > 1 ? downloadCopy.downloadAll : downloadCopy.download}
			</button>
		</p>
	{/if}
	{#if ok?.availableUntil}
		<p class="note">
			{downloadCopy.availableUntil(fmtDate(ok.availableUntil))}. {downloadCopy.expiryNote}
		</p>
	{/if}
{:else if s.phase === 'unreachable' || s.phase === 'mismatch'}
	<p>
		<button type="button" class="btn" onclick={() => flow.open()}>{downloadCopy.tryAgain}</button>
	</p>
{/if}

<style>
	h1:focus {
		outline: none;
	}
	h1.danger {
		color: var(--status-error);
	}
	.badge-card {
		margin: 0 0 14px;
	}
	.badge-card h2 {
		margin: 0 0 10px;
	}
	.badge-card p {
		margin: 0 0 4px;
	}
	.who {
		font-weight: 600;
	}
	.note {
		font-size: 0.84rem;
		color: var(--ink-1);
	}
	.note a {
		display: inline-block;
		min-height: 24px;
		padding: 3px 0;
	}
	.files {
		list-style: none;
		padding: 0;
		margin: 0 0 16px;
	}
	.thumb {
		width: 48px;
		height: 48px;
		object-fit: cover;
		border-radius: 6px;
		margin-right: 10px;
		vertical-align: middle;
		background: var(--surface-0);
	}
	.files .btn.small {
		min-height: 44px;
		min-width: 44px;
		justify-content: center;
	}
	.files li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto auto;
		align-items: center;
		gap: 12px;
		padding: 8px 0;
		border-bottom: 1px solid var(--hairline);
	}
	.name {
		overflow-wrap: anywhere;
	}
	.size {
		color: var(--ink-1);
		font-size: 0.84rem;
	}
	.proof {
		margin: 0 0 18px;
	}
	.proof summary {
		min-height: 24px;
		cursor: pointer;
		font-weight: 600;
		color: var(--accent);
	}
	.pw label {
		display: flex;
		flex-direction: column;
		gap: 4px;
		max-width: 28rem;
		font-size: 0.86rem;
		color: var(--ink-1);
	}
	.pw input {
		font-family: var(--font-mono);
	}
	.err {
		color: var(--status-error);
	}
	.bar {
		height: 10px;
		border-radius: 999px;
		background: var(--surface-1);
		border: 1px solid var(--hairline);
		overflow: hidden;
		margin: 0 0 8px;
	}
	.bar span {
		display: block;
		height: 100%;
		background: var(--accent);
		transition: width 200ms ease;
	}
	.skeleton span {
		display: block;
		height: 14px;
		border-radius: 6px;
		background: var(--surface-1);
		margin: 0 0 10px;
		width: 70%;
	}
	.skeleton span:nth-child(2) {
		width: 50%;
	}
	.skeleton span:nth-child(3) {
		width: 60%;
	}
</style>
