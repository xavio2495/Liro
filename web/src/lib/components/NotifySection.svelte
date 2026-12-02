<script lang="ts">
	import { onMount } from 'svelte';
	import { sendCopy } from '#lib/copy/strings.ts';
	import { USING_MOCK } from '#lib/services.ts';
	import type { NotifyModel } from '#lib/share/notify.ts';

	let { model, demo = USING_MOCK }: { model: NotifyModel; demo?: boolean } = $props();
	// the parent makes a new model (and so a new section) for each finished send
	// svelte-ignore state_referenced_locally
	let s = $state(model.state);
	let email = $state('');
	let code = $state('');
	let recipients = $state('');
	let watch = $state(true);

	onMount(() => model.subscribe(() => (s = model.state)));

	// when the step changes, move focus to what is asked next, so a keyboard or screen-reader user is not left behind
	let root: HTMLElement | undefined = $state();
	let first = true;
	$effect(() => {
		const step = s.step;
		if (first) {
			first = false;
			return;
		}
		const target =
			step === 'code'
				? '#n-code'
				: step === 'recipients'
					? '#n-to'
					: step === 'sent'
						? '[role=status]'
						: null;
		if (target) (root?.querySelector(target) as HTMLElement | null)?.focus();
	});
</script>

<details class="notify" bind:this={root}>
	<summary>{sendCopy.notifyByEmail}</summary>
	<p class="note">{sendCopy.notifyNote}</p>
	{#if demo}<p class="note">{sendCopy.notifyDemo}</p>{/if}

	{#if s.step === 'email'}
		<form
			onsubmit={(e) => {
				e.preventDefault();
				void model.sendCode(email);
			}}
		>
			<label for="n-email">{sendCopy.notifyEmailLabel}</label>
			<input
				id="n-email"
				aria-describedby={s.error ? 'n-err' : undefined}
				type="email"
				autocomplete="email"
				bind:value={email}
				required
			/>
			<p class="note">{sendCopy.notifyEmailNote}</p>
			<button type="submit" class="btn" disabled={s.busy}>{sendCopy.notifySendCode}</button>
		</form>
	{:else if s.step === 'code'}
		<form
			onsubmit={(e) => {
				e.preventDefault();
				void model.confirm(code);
			}}
		>
			<label for="n-code">{sendCopy.notifyCodeLabel}</label>
			<input
				id="n-code"
				aria-describedby={s.error ? 'n-err' : undefined}
				inputmode="numeric"
				autocomplete="one-time-code"
				pattern="[0-9]{6}"
				maxlength="6"
				bind:value={code}
				required
			/>
			<button type="submit" class="btn" disabled={s.busy}>{sendCopy.notifyVerify}</button>
		</form>
	{:else if s.step === 'recipients'}
		<form
			onsubmit={(e) => {
				e.preventDefault();
				void model.notify(recipients, watch);
			}}
		>
			<label for="n-to">{sendCopy.notifyRecipientsLabel}</label>
			<textarea id="n-to" rows="3" bind:value={recipients} required></textarea>
			<p class="note">{sendCopy.notifyPrivacy}</p>
			<label class="check">
				<input type="checkbox" bind:checked={watch} />
				{sendCopy.notifyWatch}
			</label>
			<button type="submit" class="btn primary" disabled={s.busy}>{sendCopy.notifySend}</button>
		</form>
	{:else}
		<p role="status" tabindex="-1">{sendCopy.notifyDone(s.accepted)}</p>
		{#if s.watching}<p class="note">{sendCopy.notifyWatching}</p>{/if}
	{/if}
	{#if s.error}<p id="n-err" class="err" role="alert">{s.error}</p>{/if}
</details>

<style>
	.notify {
		margin: 1.2em 0;
	}
	summary {
		cursor: pointer;
		min-height: 44px;
		display: flex;
		align-items: center;
		font-weight: 600;
	}
	label {
		display: block;
		margin: 0.8em 0 0.3em;
	}
	input[type='email'],
	input:not([type]),
	textarea {
		width: 100%;
		min-height: 44px;
		padding: 8px 10px;
		border: 1px solid var(--control-edge);
		border-radius: 8px;
		background: var(--surface-0);
		color: var(--ink-0);
		font: inherit;
	}
	.check {
		display: flex;
		align-items: center;
		gap: 8px;
	}
	.check input {
		width: 20px;
		height: 20px;
	}
	.err {
		color: var(--danger, #b3261e);
	}
</style>
