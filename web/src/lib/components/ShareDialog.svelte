<!--
  ShareDialog: who can open a document, and the link. A native <dialog> (focus stays inside, Escape closes it); on a
  phone it is a bottom sheet. Two zones, like the rest of the product: People (the sender's own list) and Link.
-->
<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { shareCopy, sendCopy } from '#lib/copy/strings.ts';
	import { ShareModel } from '#lib/share/model.ts';

	let {
		model,
		name,
		url,
		onclose
	}: { model: ShareModel; name: string; url: string; onclose: () => void } = $props();

	// the model is fixed for the life of the dialog (the page makes a new dialog for a new model)
	let s = $state(untrack(() => model.state));
	let draft = $state('');
	let dlg: HTMLDialogElement | undefined = $state();
	let copied = $state(false);

	onMount(() => {
		const off = model.subscribe(() => (s = model.state));
		dlg?.showModal();
		return off;
	});

	async function add(e: SubmitEvent) {
		e.preventDefault();
		await model.addPerson(draft);
		draft = '';
	}
	async function copy() {
		try {
			await navigator.clipboard.writeText(url);
			copied = true;
			setTimeout(() => (copied = false), 2500);
		} catch {
			/* blocked: the link is on screen */
		}
	}
</script>

<dialog bind:this={dlg} class="share" aria-labelledby="share-h" {onclose}>
	<h2 id="share-h">{shareCopy.title(name)}</h2>

	<section aria-labelledby="people-h">
		<h3 id="people-h">{shareCopy.people}</h3>
		<form class="add" onsubmit={add}>
			<label class="sr-only" for="share-person">{sendCopy.addPerson}</label>
			<input
				id="share-person"
				type="text"
				placeholder={sendCopy.addPerson}
				bind:value={draft}
				spellcheck="false"
			/>
			<button class="btn" type="submit">{shareCopy.add}</button>
		</form>
		{#if s.people.length > 0}
			<ul class="people">
				{#each s.people as p (p.id)}
					<li>
						<span class="who">
							{p.name ? `${p.name} · ` : ''}{p.id} <span class="muted">{shareCopy.canOpen}</span>
						</span>
						<label class="exp">
							<span class="sr-only">{shareCopy.expires} {p.id}</span>
							<select
								value={p.expiresInDays ?? ''}
								onchange={(e) =>
									model.setPersonExpiry(
										p.id,
										e.currentTarget.value === '' ? null : Number(e.currentTarget.value)
									)}
							>
								<option value="">{shareCopy.expires} {shareCopy.never}</option>
								<option value="7">{shareCopy.expires} 7 days</option>
								<option value="30">{shareCopy.expires} 30 days</option>
							</select>
						</label>
						<button
							type="button"
							class="btn"
							onclick={() => model.removePerson(p.id)}
							aria-label={`${shareCopy.remove} ${p.id}`}
						>
							{shareCopy.remove}
						</button>
					</li>
				{/each}
			</ul>
		{/if}
		<p class="muted">{shareCopy.onlyYouSee}</p>
	</section>

	<section aria-labelledby="link-h">
		<h3 id="link-h">{shareCopy.link}</h3>
		{#if s.link.on}
			<div class="row">
				<input
					type="text"
					readonly
					value={url}
					aria-label="Link"
					onfocus={(e) => e.currentTarget.select()}
				/>
				<button class="btn primary" type="button" onclick={copy}>
					{copied ? sendCopy.copied : shareCopy.copyLink}
				</button>
			</div>
			<div class="opts">
				<label>
					{sendCopy.expires}
					<select
						value={s.link.ttlDays}
						disabled={s.busy}
						onchange={(e) => model.setLinkTtl(Number(e.currentTarget.value))}
					>
						{#each [1, 3, 7, 15, 30] as d (d)}
							<option value={d}>{sendCopy.expiresOption(d)}</option>
						{/each}
					</select>
				</label>
				<label>
					{sendCopy.downloadLimit}
					<select
						value={s.link.limit ?? ''}
						disabled={s.busy}
						onchange={(e) =>
							model.setLinkLimit(
								e.currentTarget.value === '' ? null : Number(e.currentTarget.value)
							)}
					>
						<option value="">{sendCopy.downloadLimitNone}</option>
						<option value="1">1</option>
						<option value="5">5</option>
						<option value="20">20</option>
					</select>
				</label>
			</div>
			<p>
				<button class="btn" type="button" disabled={s.busy} onclick={() => model.stopLink()}>
					{shareCopy.stopLink}
				</button>
			</p>
		{:else}
			<p>{shareCopy.linkOff}. This link no longer works.</p>
		{/if}
	</section>

	{#if s.error}<p class="err" role="alert">{s.error}</p>{/if}
	<p class="muted">{shareCopy.removeNote}</p>
	<form method="dialog" class="done">
		<button class="btn primary" type="submit">{shareCopy.done}</button>
	</form>
</dialog>

<style>
	.share {
		width: min(34rem, calc(100vw - 24px));
		max-height: calc(100dvh - 24px);
		overflow: auto;
		padding: 20px 22px;
		border: 1px solid var(--hairline);
		border-radius: var(--radius-md);
		background: var(--surface-0);
		color: var(--ink-0);
	}
	.share::backdrop {
		background: rgb(0 0 0 / 0.45);
	}
	h2 {
		margin: 0 0 14px;
		font-size: 1.15rem;
		overflow-wrap: anywhere;
	}
	h3 {
		margin: 18px 0 8px;
		font-size: 0.95rem;
	}
	.add,
	.row {
		display: flex;
		gap: 8px;
		margin: 0 0 10px;
	}
	.add input,
	.row input {
		flex: 1;
		min-width: 0;
	}
	.row input {
		font-family: var(--font-mono);
	}
	.people {
		list-style: none;
		padding: 0;
		margin: 0 0 8px;
	}
	.people li {
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto auto;
		gap: 8px;
		align-items: center;
		padding: 6px 0;
		border-bottom: 1px solid var(--hairline);
	}
	.who {
		overflow-wrap: anywhere;
		font-size: 0.86rem;
	}
	.muted {
		color: var(--ink-1);
		font-size: 0.84rem;
	}
	.opts {
		display: flex;
		flex-wrap: wrap;
		gap: 10px 18px;
		margin: 0 0 10px;
	}
	.opts label {
		display: flex;
		flex-direction: column;
		gap: 4px;
		font-size: 0.84rem;
		color: var(--ink-1);
	}
	.err {
		color: var(--status-error);
	}
	.done {
		margin-top: 14px;
		text-align: right;
	}
	@media (max-width: 720px) {
		.share {
			margin: auto 0 0;
			width: 100vw;
			max-width: 100vw;
			border-radius: var(--radius-md) var(--radius-md) 0 0;
		}
		.people li {
			grid-template-columns: minmax(0, 1fr);
		}
	}
</style>
