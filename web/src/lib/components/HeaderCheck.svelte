<!--
  "Check against block headers": runs the same version-2 checks with every chain fact proven from signed block headers, and
  shows what those headers back and what they do not. A failure says that nothing was checked against headers; it is never
  replaced by the node's unproven answer.
-->
<script lang="ts">
	import { headerCopy as t } from '#lib/copy/strings.ts';
	import { checkHeaders } from '#lib/light/client.ts';
	import type { LightOutcome } from '#lib/light/run.ts';
	import { plainVerdictV2, type V2Drop } from '#lib/verify/v2page.ts';

	let { drop }: { drop: V2Drop } = $props();
	let phase = $state<'idle' | 'running' | 'done' | 'failed'>('idle');
	let outcome = $state<LightOutcome | null>(null);
	let problem = $state('');

	const verdict = $derived(outcome ? plainVerdictV2(outcome.result) : null);

	async function run() {
		phase = 'running';
		try {
			outcome = await checkHeaders($state.snapshot(drop) as V2Drop);
			phase = 'done';
		} catch (e) {
			problem = e instanceof Error ? e.message : t.failed;
			phase = 'failed';
		}
	}
</script>

<div class="headers">
	<p class="note">{t.lede}</p>
	<button type="button" class="btn" disabled={phase === 'running'} onclick={run}>{t.button}</button>
	<div aria-live="polite">
		{#if phase === 'running'}<p>{t.running}</p>{/if}
		{#if phase === 'failed'}<p class="err" role="alert">{problem}</p>{/if}
		{#if phase === 'done' && outcome && verdict}
			<p>
				<span class="badge {verdict.cls}">{verdict.headline.toUpperCase()}</span>
				<strong>{t.against}</strong>
			</p>
			<p>{outcome.trust.summary}</p>
			{#if outcome.trust.warnings.length > 0}
				<ul>
					{#each outcome.trust.warnings as w (w)}<li class="err">{w}</li>{/each}
				</ul>
			{/if}
			<p class="note">{t.notCovered}</p>
			<ul class="note">
				{#each outcome.trust.caveats as c (c)}<li>{c}</li>{/each}
			</ul>
		{/if}
	</div>
</div>

<style>
	.note {
		color: var(--ink-1);
		font-size: 0.88rem;
	}
	.err {
		border-left: 3px solid var(--accent);
		padding-left: 8px;
	}
	.headers {
		margin: 12px 0;
	}
</style>
