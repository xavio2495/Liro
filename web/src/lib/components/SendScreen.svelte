<!--
  SendScreen: the Send page, and the same screen as the labelled demo (`demo`), where the real sealing code works over
  stand-ins for the storage, the chain and the mail, and nothing leaves the tab.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import DemoBanner from '#lib/components/DemoBanner.svelte';
	import PeopleSetupPanel from '#lib/components/PeopleSetup.svelte';
	import NotifySection from '#lib/components/NotifySection.svelte';
	import ShareDialog from '#lib/components/ShareDialog.svelte';
	import { ShareModel } from '#lib/share/model.ts';
	import { NotifyModel } from '#lib/share/notify.ts';
	import { peopleCopy, sendCopy } from '#lib/copy/strings.ts';
	import { fmtDate, fmtDateTime, fmtSize, shortAddress } from '#lib/format.ts';
	import type { PeopleSetup } from '#lib/send/peopleSetup.ts';
	import {
		CAN_TRY_DEMO,
		getDemoEngine,
		getDemoGateway,
		getDemoRelay,
		getEngine,
		getGateway,
		getPeopleSetup,
		getRelay,
		setSendingForReal,
		USING_MOCK
	} from '#lib/services.ts';
	import { canSend, disabledReason, memoryCursor, SendFlow } from '#lib/send/flow.ts';
	import { filePieces } from '#lib/send/filePieces.ts';
	import { followSetup, sameAsSealed } from '#lib/send/followSetup.ts';
	import { browserPlatform, makePreview } from '#lib/thumbs/make.ts';
	import { browserResumeStore } from '#lib/send/resumeStore.ts';

	let { demo = false }: { demo?: boolean } = $props();
	// a page is one or the other for as long as it lives
	// svelte-ignore state_referenced_locally
	const inDemo = demo;
	const gateway = inDemo ? getDemoGateway() : getGateway();
	const flow = new SendFlow({
		gateway,
		engine: inDemo ? getDemoEngine() : getEngine(),
		cursor: memoryCursor()
	});
	let s = $state(flow.state);
	let over = $state(false);
	let picker: HTMLInputElement | undefined = $state();
	// the signer session, the room and the cards exist only in the browser: made when the page mounts
	let setup = $state<PeopleSetup | null>(null);
	let setupVersion = $state(0);
	let follow: ReturnType<typeof followSetup> | null = null;
	let copied = $state<'link' | 'password' | null>(null);
	let origin = $state('');
	let left = $state<number | null>(null);
	let share = $state<ShareModel | null>(null);
	// a fresh notify model per finished send; only a password link can be mailed
	const notify = $derived(
		s.result?.passphrase
			? new NotifyModel({
					relay: inDemo ? getDemoRelay() : getRelay(),
					origin,
					docId: s.result.path.replace(/^\/d\//, '').replace(/#.*$/, ''),
					bodyBlobId: s.result.bodyBlobId,
					watchToken: s.result.watchToken,
					passwordLink: true
				})
			: null
	);
	let statusHeading: HTMLHeadingElement | undefined = $state();

	onMount(() => {
		origin = location.origin;
		if (inDemo) {
			// no signer, and nothing kept in the browser: a demo send must never be taken for a real one later
			const off = flow.subscribe(() => {
				s = flow.state;
				left = flow.secondsLeft();
			});
			void flow.init();
			return off;
		}
		const people = getPeopleSetup();
		setup = people;
		// the cards chosen are the people of the send, and what changes them or the room after a failure starts it over
		follow = followSetup(people, flow, () => setupVersion++);
		const off = flow.subscribe(() => {
			s = flow.state;
			left = flow.secondsLeft();
		});
		void browserResumeStore()
			.catch(() => null)
			.then((store) => {
				flow.attachResume(store);
				return flow.init();
			});
		return () => {
			off();
			follow?.stop();
		};
	});

	// what is missing before a real send can start, and whether this send is real
	const peopleMissing = $derived.by(() => {
		void setupVersion;
		if (s.mode !== 'people' || !setup) return null;
		const blocker = setup.blockers()[0];
		if (blocker) return blocker;
		// a held send goes only to what the screen shows: until the cards and the room are exactly its own, Send stays off
		return s.sealedFor && !sameAsSealed(setup, s.sealedFor) ? sendCopy.asSealedBlocker : null;
	});
	const named = (people: Array<{ account: string; name: string | null }>) =>
		people
			.map((p) => (p.name ? `${p.name} (${shortAddress(p.account)})` : shortAddress(p.account)))
			.join(', ');
	function startOver() {
		flow.revise();
		follow?.matchPeople();
	}
	const waiting = $derived.by(() => {
		void setupVersion;
		return setup?.waiting ?? null;
	});
	const realSend = $derived.by(() => {
		void setupVersion;
		return s.mode === 'people' && !!setup && setup.ready;
	});
	const standIn = $derived(inDemo || (USING_MOCK && !realSend));
	$effect(() => {
		setSendingForReal(realSend);
	});
	// the terminal prompt the person is being asked to answer, only while sending
	$effect(() => {
		if (s.phase !== 'sending' && s.phase !== 'recording') setup?.setWaiting(null);
	});

	// when the screen changes to sending or ready, move focus to its heading so a screen reader starts reading there
	$effect(() => {
		if (s.phase === 'sending' || s.phase === 'done') statusHeading?.focus();
	});

	const maxGb = $derived(s.config ? fmtSize(s.config.maxBlobBytes) : '');
	const total = $derived(s.files.reduce((n, f) => n + f.size, 0));
	const pct = $derived(
		s.totalBytes ? Math.min(100, Math.round((s.uploadedBytes / s.totalBytes) * 100)) : 0
	);
	const link = $derived(s.result ? `${origin}${s.result.path}` : '');

	function take(list: FileList | null) {
		if (!list) return;
		flow.addFiles(
			Array.from(list).map((f) => ({
				name: f.name,
				size: f.size,
				type: f.type,
				modified: Math.floor(f.lastModified / 1000),
				// read a slice at a time when sealing, not when chosen: the file is never held whole
				stream: filePieces(f),
				// a small preview of an image or of a PDF's first page for the recipient, made here; other files have none
				preview: async () => {
					const platform = browserPlatform();
					return platform ? makePreview(f, f.type, platform) : null;
				}
			}))
		);
	}
	async function copy(what: 'link' | 'password', text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = what;
			setTimeout(() => (copied = null), 2500);
		} catch {
			/* clipboard blocked: the text is on screen to select */
		}
	}
	function openShare() {
		if (!s.result) return;
		share = new ShareModel({
			gateway,
			blobIds: s.result.blobIds,
			deleteToken: s.result.deleteToken,
			ttlChoices: s.config?.ttlDays ?? [7],
			initial: {
				link: { on: true, ttlDays: s.ttlDays, limit: s.downloadLimit },
				people: s.result.sentTo.map((id) => ({ id, expiresInDays: null }))
			}
		});
	}
</script>

<svelte:head>
	<title>Send · Liro</title>
</svelte:head>

<h1>{sendCopy.title}</h1>
<p class="lede">{sendCopy.lede}</p>
<DemoBanner real={realSend} demo={standIn} />
{#each s.earlier as e (e.docId)}
	<div class="callout warn" role="alert">
		<p><strong>{sendCopy.earlierMaybe}</strong></p>
		{#if e.chain === 'recorded'}<p>{sendCopy.earlierRecorded}</p>
		{:else if e.chain === 'absent'}<p>{sendCopy.earlierAbsent}</p>
		{:else if e.chain === 'unread'}<p>{sendCopy.earlierUnread}</p>{/if}
		{#if e.files === 'deleted'}<p>{sendCopy.earlierDeleted}</p>
		{:else if e.files === 'failed'}<p>{sendCopy.earlierDeleteFailed}</p>{/if}
		<p class="actions">
			<button
				type="button"
				class="btn"
				disabled={e.chain === 'checking'}
				onclick={() => flow.checkEarlier(e.docId)}
			>
				{e.chain === 'checking' ? sendCopy.earlierChecking : sendCopy.earlierCheck}
			</button>
			{#if e.files !== 'deleted'}
				<button
					type="button"
					class="btn"
					disabled={e.files === 'deleting'}
					onclick={() => flow.deleteEarlier(e.docId)}
				>
					{e.files === 'deleting' ? sendCopy.earlierDeleting : sendCopy.earlierDelete}
				</button>
			{/if}
		</p>
	</div>
{/each}
{#if inDemo && CAN_TRY_DEMO}
	<p class="note"><a href="/send/">{sendCopy.sendForReal}</a></p>
{:else if CAN_TRY_DEMO && s.phase !== 'sending' && s.phase !== 'recording' && s.phase !== 'done'}
	<p class="note"><a href="/send/demo/">{sendCopy.tryDemo}</a></p>
{/if}

{#if s.phase === 'done' && s.result}
	<section aria-labelledby="ready-h" class="done">
		<h2 id="ready-h" tabindex="-1" bind:this={statusHeading}>
			<span class="badge pass">{sendCopy.ready.toUpperCase()}</span>
		</h2>
		<div class="linkrow">
			<input
				type="text"
				readonly
				value={link}
				aria-label="Link"
				onfocus={(e) => e.currentTarget.select()}
			/>
			<button type="button" class="btn primary" onclick={() => copy('link', link)}>
				{copied === 'link' ? sendCopy.copied : sendCopy.copyLink}
			</button>
		</div>
		{#if s.result.passphrase}
			<div class="linkrow">
				<input
					type="text"
					readonly
					value={s.result.passphrase}
					aria-label="Password"
					onfocus={(e) => e.currentTarget.select()}
				/>
				<button
					type="button"
					class="btn"
					onclick={() => copy('password', s.result?.passphrase ?? '')}
				>
					{copied === 'password' ? sendCopy.copied : sendCopy.copyPassword}
				</button>
			</div>
			<p class="note">{sendCopy.passwordOnce}</p>
		{/if}
		<p>
			{(standIn ? sendCopy.recordedDemo : sendCopy.recordedOn)(fmtDateTime(s.result.recordedAt))}
		</p>
		{#if standIn}
			<!-- followed in the page, so the stand-ins that hold the file are still there -->
			<p>
				<a class="btn" href={s.result.path}>{sendCopy.openDemoLink}</a>
				<span class="note">{sendCopy.demoLinkNote}</span>
			</p>
		{/if}
		<p>{sendCopy.availableUntil(fmtDate(s.result.availableUntil))}</p>
		<p class="note">
			{sendCopy.soleSender}. <a href="/docs/quickstart/">{sendCopy.createId}</a>: {sendCopy.createIdNote}
		</p>
		{#if notify}<NotifySection model={notify} demo={inDemo || USING_MOCK} />{/if}
		<p class="actions">
			<button type="button" class="btn primary" onclick={openShare}>{sendCopy.shareMore}</button>
			<button type="button" class="btn" onclick={() => flow.reset()}>Send another</button>
		</p>
	</section>
	{#if share}
		<ShareDialog
			model={share}
			name={s.files[0]?.name ?? 'file'}
			url={link}
			onclose={() => (share = null)}
		/>
	{/if}
{:else if s.phase === 'sending' || s.phase === 'recording'}
	<section aria-labelledby="sending-h">
		<h2 id="sending-h" tabindex="-1" bind:this={statusHeading}>
			{sendCopy.sending(s.files.length, fmtSize(total))}
		</h2>
		{#if waiting}
			<p class="callout" role="status">
				{waiting === 'seal' ? peopleCopy.waitingSeal : peopleCopy.waitingAnchor}
			</p>
		{/if}
		{#if s.phase === 'sending'}
			<div
				class="bar"
				role="progressbar"
				aria-valuemin="0"
				aria-valuemax="100"
				aria-valuenow={pct}
				aria-label="Upload progress"
			>
				<span style:width="{pct}%"></span>
			</div>
			<p class="note" aria-live="polite">
				{sendCopy.progress(pct)}{left !== null ? ` · ${sendCopy.timeLeft(left)}` : ''}
			</p>
			<p class="note">{s.canResume ? sendCopy.keepOpen : sendCopy.keepOpenNoResume}</p>
			<p>
				<button type="button" class="btn" onclick={() => flow.cancel()}>{sendCopy.cancel}</button>
			</p>
		{:else}
			<p aria-live="polite">{sendCopy.recording}</p>
		{/if}
	</section>
{:else}
	{#if s.error}
		<div class="callout warn" role="alert"><p>{s.error.message}</p></div>
	{/if}
	{#if s.phase === 'error' && s.sealedFor}
		<section class="callout" aria-label={sendCopy.resumeTitle}>
			<p>{sendCopy.sealedFor(named(s.sealedFor.people))}</p>
			{#if s.sealedFor.room}<p class="room">{sendCopy.sealedRoom(s.sealedFor.room)}</p>{/if}
			<p class="actions">
				<button
					type="button"
					class="btn primary"
					disabled={!canSend(s) || peopleMissing !== null}
					onclick={() => flow.send()}
				>
					{sendCopy.resumeContinue}
				</button>
				<button type="button" class="btn" onclick={startOver}>{sendCopy.resumeDiscard}</button>
			</p>
		</section>
	{/if}
	{#if s.resumable}
		<section class="callout" aria-labelledby="resume-h">
			<h2 id="resume-h">{sendCopy.resumeTitle}</h2>
			<p>
				{sendCopy.resumeBody(s.resumable.files.length, fmtSize(s.resumable.bytes))}
			</p>
			{#if s.resumable.sealedFor}
				<p>{sendCopy.sealedFor(named(s.resumable.sealedFor.people))}</p>
				{#if s.resumable.sealedFor.room}
					<p class="room">{sendCopy.sealedRoom(s.resumable.sealedFor.room)}</p>
				{/if}
			{/if}
			<p class="actions">
				<button type="button" class="btn primary" onclick={() => flow.continueSaved()}>
					{sendCopy.resumeContinue}
				</button>
				<button type="button" class="btn" onclick={() => flow.discardSaved()}>
					{sendCopy.resumeDiscard}
				</button>
			</p>
		</section>
	{/if}

	<div
		class="drop"
		class:over
		role="group"
		aria-label={sendCopy.drop}
		ondragover={(e) => {
			e.preventDefault();
			over = true;
		}}
		ondragleave={() => (over = false)}
		ondrop={(e) => {
			e.preventDefault();
			over = false;
			take(e.dataTransfer?.files ?? null);
		}}
	>
		<p>{sendCopy.drop}</p>
		<button type="button" class="btn primary" onclick={() => picker?.click()}>
			{sendCopy.choose}
		</button>
		<input
			bind:this={picker}
			type="file"
			multiple
			class="sr-only"
			tabindex="-1"
			aria-label={sendCopy.choose}
			onchange={(e) => take(e.currentTarget.files)}
		/>
		{#if s.config}
			<p class="note">{sendCopy.limits(maxGb, s.config.defaultTtlDays)}</p>
		{/if}
	</div>
	{#if s.fileError}
		<p class="callout warn" role="alert">{s.fileError}</p>
	{/if}

	{#if s.files.length > 0}
		<ul class="files" aria-label="Files to send">
			{#each s.files as f, i (`${f.name}-${i}`)}
				<li>
					<span class="name">{f.name}</span>
					<span class="size">{fmtSize(f.size)}</span>
					<button
						type="button"
						class="btn"
						aria-label={sendCopy.remove(f.name)}
						onclick={() => flow.removeFile(i)}
					>
						×
					</button>
				</li>
			{/each}
		</ul>

		{#if inDemo}
			<p class="note">{sendCopy.demoLinkOnly}</p>
		{:else}
			<fieldset class="who">
				<legend>{sendCopy.who}</legend>
				<label>
					<input
						type="radio"
						name="who"
						checked={s.mode === 'link'}
						onchange={() => flow.setMode('link')}
					/>
					{sendCopy.anyoneWithLink}
				</label>
				<label>
					<input
						type="radio"
						name="who"
						checked={s.mode === 'people'}
						onchange={() => flow.setMode('people')}
					/>
					{sendCopy.specificPeople}
				</label>
			</fieldset>
		{/if}

		{#if s.mode === 'people' && setup}
			<PeopleSetupPanel {setup} />
		{/if}

		<details class="more">
			<summary>{sendCopy.moreOptions}</summary>
			<div class="opts">
				<label>
					{sendCopy.expires}
					<select value={s.ttlDays} onchange={(e) => flow.setTtl(Number(e.currentTarget.value))}>
						{#each s.config?.ttlDays ?? [7] as d (d)}
							<option value={d}>{sendCopy.expiresOption(d)}</option>
						{/each}
					</select>
				</label>
				<label class="check">
					<input
						type="checkbox"
						checked={s.passwordOn}
						onchange={(e) => flow.setPassword(e.currentTarget.checked)}
					/>
					{sendCopy.passwordGenerate}
				</label>
				<p class="note">{sendCopy.passwordNote}</p>
				<label>
					{sendCopy.downloadLimit}
					<select
						value={s.downloadLimit ?? ''}
						onchange={(e) =>
							flow.setLimit(e.currentTarget.value === '' ? null : Number(e.currentTarget.value))}
					>
						<option value="">{sendCopy.downloadLimitNone}</option>
						<option value="1">1</option>
						<option value="5">5</option>
						<option value="20">20</option>
					</select>
				</label>
				<p class="note">{sendCopy.downloadLimitNote}</p>
				<label>
					{sendCopy.message}
					<textarea
						rows="3"
						value={s.message}
						oninput={(e) => flow.setMessage(e.currentTarget.value)}></textarea>
				</label>
				<p class="note">{sendCopy.messageNote}</p>
			</div>
		</details>
	{/if}

	<p class="actions">
		<button
			type="button"
			class="btn primary"
			disabled={!canSend(s) || peopleMissing !== null}
			onclick={() => flow.send()}
		>
			{sendCopy.send}
		</button>
		{#if peopleMissing ?? disabledReason(s)}<span class="note" id="why-disabled">
				{peopleMissing ?? disabledReason(s)}
			</span>{/if}
	</p>
{/if}

<style>
	/* a room id is 64 characters, to be read and typed in full */
	.room {
		overflow-wrap: anywhere;
		font-family: var(--font-mono);
		font-size: 0.82rem;
	}
	h2:focus {
		outline: none;
	}
	.drop {
		border: 2px dashed var(--control-edge);
		border-radius: var(--radius-md);
		padding: 28px 18px;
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
	.files {
		list-style: none;
		padding: 0;
		margin: 0 0 16px;
	}
	.files li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto auto;
		gap: 12px;
		align-items: center;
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
	.who {
		border: none;
		padding: 0;
		margin: 0 0 14px;
		display: flex;
		flex-wrap: wrap;
		gap: 6px 22px;
	}
	.who legend {
		font: 600 0.84rem/1.4 var(--font-body);
		color: var(--ink-1);
		padding: 0 0 6px;
	}
	.who label,
	.check {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		min-height: 24px;
	}
	.more {
		margin: 0 0 18px;
	}
	.more summary {
		min-height: 24px;
		cursor: pointer;
		font-weight: 600;
		color: var(--accent);
	}
	.opts {
		display: grid;
		gap: 10px;
		margin-top: 12px;
	}
	.opts label:not(.check) {
		display: flex;
		flex-direction: column;
		gap: 4px;
		font-size: 0.86rem;
		color: var(--ink-1);
	}
	.opts textarea {
		padding: 9px 12px;
		border: 1px solid var(--control-edge);
		border-radius: var(--radius-sm);
		background: var(--surface-1);
		color: var(--ink-0);
		font: 400 0.86rem/1.4 var(--font-body);
		resize: vertical;
	}
	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: 12px;
		align-items: center;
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
	.linkrow {
		display: flex;
		gap: 8px;
		margin: 0 0 12px;
	}
	.linkrow input {
		flex: 1;
		font-family: var(--font-mono);
	}
	@media (max-width: 560px) {
		.linkrow {
			flex-direction: column;
		}
	}
</style>
