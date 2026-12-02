<script lang="ts">
	import { vaultCopy as t } from '#lib/copy/strings.ts';
	import type { SignerSession } from '#lib/send/signerSession.ts';
	import { enrolVault } from '#lib/vault/enrol.ts';
	import { forgetIfClosed, openVaultWindow } from '#lib/vault/open.ts';

	let {
		origin,
		signer,
		paired,
		busy,
		onopen
	}: {
		origin: string;
		signer: SignerSession | null;
		paired: boolean;
		busy: boolean;
		/** opens the document, once the vault window is connected */
		onopen: () => Promise<void>;
	} = $props();

	let working = $state(false);
	let code = $state<string | null>(null);
	let note = $state<string | null>(null);
	let problem = $state<string | null>(null);

	async function run(f: () => Promise<void>) {
		working = true;
		problem = null;
		note = null;
		try {
			await f();
		} catch (e) {
			forgetIfClosed(e);
			const said = (e as { userMessage?: unknown; message?: unknown }).userMessage;
			problem = typeof said === 'string' && said ? said : t.failed;
		} finally {
			working = false;
			code = null;
		}
	}
	// the window is opened first, inside the click, or the browser blocks it
	const open = () =>
		run(async () => {
			await openVaultWindow(origin);
			await onopen();
		});
	const setUp = () =>
		run(async () => {
			const c = await openVaultWindow(origin);
			const bridge = signer?.bridge;
			if (!bridge) throw new Error('no signer');
			await enrolVault(c, bridge, { onCode: (f) => (code = f) });
			note = t.done;
		});
</script>

<p class="note">{t.note}</p>
<p>
	<button type="button" class="btn primary" disabled={working || busy} onclick={open}>
		{t.open}
	</button>
	<button type="button" class="btn" disabled={working || busy || !paired} onclick={setUp}>
		{t.setUp}
	</button>
</p>
{#if !paired}<p class="note">{t.setUpNeedsSigner}</p>{/if}
{#if working}<p role="status">{code ? t.code(code) : t.waiting}</p>{/if}
{#if note}<p role="status">{note}</p>{/if}
{#if problem}<p role="alert" class="err">{problem}</p>{/if}

<style>
	.note {
		color: var(--ink-1);
		font-size: 0.88rem;
	}
	.err {
		border-left: 3px solid var(--accent);
		padding-left: 8px;
	}
</style>
