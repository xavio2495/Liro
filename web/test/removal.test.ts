import { describe, expect, it } from 'vitest';
import { BridgeClient, BridgeError, NotYourBridge } from '../src/lib/bridge/client.ts';
import { anchorManifests, revokeLeaves, type RevokeResult } from '../src/lib/bridge/removal.ts';
import { viemRoomsViews } from '../src/lib/chain/viem.ts';
import {
	COPY,
	type Rekeyed,
	RemovalModel,
	type RemovalDeps,
	type RemovalDoc
} from '../src/lib/share/removal.ts';
import { bridgeDouble, CODE, type Route } from './support/bridgeDouble.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const TX = `0x${'ab'.repeat(32)}`;
const ADDRESS = 'qor1xyz';

async function paired(routes: Record<string, Route>) {
	const d = bridgeDouble({ address: ADDRESS, routes });
	const c = new BridgeClient({ base: 'http://127.0.0.1:7777', origin: d.origin, fetch: d.f });
	await c.pair(CODE);
	return c;
}

describe('step 1 through the signer: revoke', () => {
	const room = rnd(32);
	const doc = rnd(32);
	const leaves = [rnd(32), rnd(32)];

	it('sends hex ids and leaves and reads the answer', async () => {
		let seen: Record<string, unknown> = {};
		const c = await paired({
			'/v2/revoke': (b) => {
				seen = b;
				return {
					result: {
						status: 'removed (recorded on QoreChain)',
						txHash: TX,
						block: '123',
						attempts: 1,
						recorded: [true, true],
						meaning: 'm'
					}
				};
			}
		});
		const r = await revokeLeaves(c, { room, doc, leaves });
		expect(seen).toEqual({ room: hex(room), doc: hex(doc), leaves: leaves.map(hex) });
		expect(r).toMatchObject({
			status: 'removed (recorded on QoreChain)',
			txHash: TX,
			block: 123n,
			attempts: 1,
			recorded: [true, true]
		});
	});

	it('refuses to ask for nothing, for too many, a zero leaf, a repeated leaf, a wrong size', async () => {
		const c = await paired({});
		const code = async (i: Parameters<typeof revokeLeaves>[1]) => {
			try {
				await revokeLeaves(c, i);
				return 'sent';
			} catch (e) {
				return e instanceof BridgeError ? e.code : String(e);
			}
		};
		expect(await code({ room, doc, leaves: [] })).toBe('BAD_PARAMS');
		expect(await code({ room, doc, leaves: Array.from({ length: 257 }, () => rnd(32)) })).toBe(
			'BAD_PARAMS'
		);
		expect(await code({ room, doc, leaves: [new Uint8Array(32)] })).toBe('BAD_PARAMS');
		expect(
			await code({ room, doc, leaves: [leaves[0] as Uint8Array, leaves[0] as Uint8Array] })
		).toBe('BAD_PARAMS');
		expect(await code({ room: rnd(31), doc, leaves })).toBe('BAD_PARAMS');
		expect(await code({ room, doc, leaves: [rnd(31)] })).toBe('BAD_PARAMS');
	});

	it('does not believe a signer that says "removed" without reading every leaf back, or answers out of shape', async () => {
		const answer = (over: Record<string, unknown>) => ({
			result: {
				status: 'removed (recorded on QoreChain)',
				txHash: TX,
				attempts: 1,
				recorded: [true, true],
				meaning: '',
				...over
			}
		});
		const ask = async (a: ReturnType<typeof answer>) => {
			const c = await paired({ '/v2/revoke': () => a });
			try {
				await revokeLeaves(c, { room, doc, leaves });
				return 'accepted';
			} catch (e) {
				return e instanceof NotYourBridge ? 'refused' : String(e);
			}
		};
		expect(await ask(answer({}))).toBe('accepted');
		expect(await ask(answer({ recorded: [true, false] }))).toBe('refused');
		expect(await ask(answer({ recorded: [true] }))).toBe('refused');
		expect(await ask(answer({ recorded: [true, 'yes'] }))).toBe('refused');
		expect(await ask(answer({ status: 'done' }))).toBe('refused');
		expect(await ask(answer({ txHash: '0x12' }))).toBe('refused');
		expect(await ask(answer({ attempts: 0 }))).toBe('refused');
		expect(await ask(answer({ status: 'pending', recorded: [false, false] }))).toBe('accepted');
	});

	it('a refusal from the signer (not a grantor, declined in the terminal) reaches the caller as it is', async () => {
		const c = await paired({
			'/v2/revoke': () => ({
				status: 403,
				error: { code: 'DECLINED', message: 'declined in the terminal' }
			})
		});
		await expect(revokeLeaves(c, { room, doc, leaves })).rejects.toMatchObject({
			code: 'DECLINED',
			status: 403
		});
	});
});

describe('step 2 through the signer: anchor', () => {
	const h1 = rnd(32);
	const h2 = rnd(32);

	it('one document sends manifestHash, several send manifestHashes (one anchorBatch)', async () => {
		const seen: Array<Record<string, unknown>> = [];
		const c = await paired({
			'/v2/anchor': (b) => {
				seen.push(b);
				return {
					result: {
						txHash: TX,
						block: 9,
						attempts: 2,
						anchoredMatches: 'pending',
						note: 'nothing was resent'
					}
				};
			}
		});
		const one = await anchorManifests(c, [h1]);
		const two = await anchorManifests(c, [h1, h2]);
		expect(Object.keys(seen[0] as object)).toEqual(['manifestHash']);
		expect(Object.keys(seen[1] as object)).toEqual(['manifestHashes']);
		expect((seen[1] as { manifestHashes: string[] }).manifestHashes.length).toBe(2);
		expect(one).toMatchObject({
			anchoredMatches: 'pending',
			attempts: 2,
			block: 9n,
			note: 'nothing was resent'
		});
		expect(two.txHash).toBe(TX);
	});

	it('refuses none, more than 64, a repeat, a wrong size; and an answer that is out of shape', async () => {
		const c = await paired({
			'/v2/anchor': () => ({ result: { txHash: TX, anchoredMatches: 'maybe' } })
		});
		for (const bad of [[], Array.from({ length: 65 }, () => rnd(32)), [h1, h1], [rnd(31)]])
			await expect(anchorManifests(c, bad)).rejects.toMatchObject({ code: 'BAD_PARAMS' });
		await expect(anchorManifests(c, [h1])).rejects.toBeInstanceOf(NotYourBridge);
		const c2 = await paired({
			'/v2/anchor': () => ({ result: { txHash: TX, anchoredMatches: true, perDocument: [1] } })
		});
		await expect(anchorManifests(c2, [h1, h2])).rejects.toBeInstanceOf(NotYourBridge);
	});
});

// ---- the model -----------------------------------------------------------------------------------------------------------
const doc = (label: string): RemovalDoc => ({ docId: rnd(32), leaves: [rnd(32)], label });

function world(
	docs: RemovalDoc[],
	o: { revokeStatus?: RevokeResult['status']; revokedFirst?: boolean[] } = {}
) {
	const log: string[] = [];
	const revoked = new Map<string, boolean>(
		docs.map((d, i) => [hex(d.docId), o.revokedFirst?.[i] ?? false])
	);
	const chainDocs = new Map<string, { epoch: bigint; manifestHash: Uint8Array } | null>();
	const rekeyed = new Map<string, Rekeyed>();
	const label = (d: RemovalDoc) => d.label;
	const state = {
		anchorCalls: 0,
		anchorFail: 0,
		deleteFail: false,
		anchoredMatches: true as boolean | 'pending',
		landChain: true,
		differentHash: false,
		refusal: false,
		refusal2: false,
		revokePolls: 0
	};
	const deps: RemovalDeps = {
		pollMs: 1,
		backoffMs: 1,
		maxPolls: 3,
		maxAnchorAttempts: 3,
		sleep: async () => {},
		async revoke(d) {
			log.push(`revoke ${label(d)}`);
			if (state.refusal) throw new BridgeError('DECLINED', 'declined in the terminal', 403);
			if (
				(o.revokeStatus ?? 'removed (recorded on QoreChain)') === 'removed (recorded on QoreChain)'
			)
				revoked.set(hex(d.docId), true);
			return {
				status: o.revokeStatus ?? 'removed (recorded on QoreChain)',
				attempts: 1,
				recorded: d.leaves.map(() => true),
				meaning: ''
			};
		},
		async isRevoked(d) {
			// a "pending" revoke lands on the second look
			if (
				(o.revokeStatus ?? '') !== 'removed (recorded on QoreChain)' &&
				!revoked.get(hex(d.docId)) &&
				log.includes(`revoke ${label(d)}`)
			) {
				state.revokePolls++;
				if (state.revokePolls >= 2) revoked.set(hex(d.docId), true);
			}
			return revoked.get(hex(d.docId)) === true;
		},
		async rekey(d) {
			log.push(`rekey ${label(d)}`);
			const r: Rekeyed = {
				manifestHash: rnd(32),
				epoch: 1n,
				registerWithGateway: async () => void log.push(`register ${label(d)}`),
				deleteOldBlob: async () => {
					if (state.deleteFail) throw new Error('storage down');
					log.push(`delete ${label(d)}`);
				}
			};
			rekeyed.set(hex(d.docId), r);
			return r;
		},
		async anchor(hashes) {
			state.anchorCalls++;
			log.push(`anchor ${hashes.length}`);
			if (state.refusal2) throw new BridgeError('DECLINED', 'no', 403);
			if (state.anchorFail > 0) {
				state.anchorFail--;
				throw new BridgeError('UNREACHABLE', 'not reachable', 0);
			}
			if (state.landChain)
				for (const d of docs) {
					const r = rekeyed.get(hex(d.docId)) as Rekeyed;
					chainDocs.set(hex(d.docId), {
						epoch: r.epoch,
						manifestHash: state.differentHash ? rnd(32) : r.manifestHash
					});
				}
			return { attempts: 1, anchoredMatches: state.anchoredMatches };
		},
		async readAnchored(d) {
			return chainDocs.get(hex(d.docId)) ?? { epoch: 0n, manifestHash: rnd(32) };
		}
	} as RemovalDeps;
	return { deps, log, state, chainDocs };
}

describe('removing someone: the order, the words and the retries', () => {
	it('revokes each document, re-keys and registers each, anchors them in ONE batch, then deletes the old blobs', async () => {
		const docs = [doc('a.pdf'), doc('b.pdf')];
		const w = world(docs);
		const m = new RemovalModel(docs, w.deps);
		const phases: string[] = [];
		m.subscribe((s) => phases.push(`${s.phase}:${s.headline ?? ''}`));
		await m.run();
		expect(w.log).toEqual([
			'revoke a.pdf',
			'revoke b.pdf',
			'rekey a.pdf',
			'register a.pdf',
			'rekey b.pdf',
			'register b.pdf',
			'anchor 2',
			'delete a.pdf',
			'delete b.pdf'
		]);
		expect(m.state).toMatchObject({
			phase: 'done',
			headline: COPY.done,
			detail: COPY.doneDetail,
			error: null,
			warnings: []
		});
		expect(m.state.docs.every((d) => d.phase === 'recorded')).toBe(true);
		// the person saw "removed", then "new version pending", then done, in that order
		const idx = (s: string) => phases.findIndex((p) => p.includes(s));
		expect(idx(COPY.removed)).toBeGreaterThan(-1);
		expect(idx(COPY.removed)).toBeLessThan(idx(COPY.pending));
		expect(idx(COPY.pending)).toBeLessThan(idx(COPY.done));
	});

	it('a revoke that is only "sent" waits until the chain shows it, and does not re-key before', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs, { revokeStatus: 'sent' });
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state.phase).toBe('done');
		expect(w.state.revokePolls).toBeGreaterThanOrEqual(2);
		expect(w.log.indexOf('revoke a.pdf')).toBeLessThan(w.log.indexOf('rekey a.pdf'));
	});

	it('a revoke that never shows on the chain stops there with a plain sentence, and nothing is re-keyed', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs, { revokeStatus: 'pending' });
		w.deps.isRevoked = async () => false;
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state).toMatchObject({ phase: 'failed', error: COPY.notRecorded });
		expect(w.log.some((l) => l.startsWith('rekey'))).toBe(false);
	});

	it('a document already revoked on the chain is not revoked again (nobody is asked twice), and the others are', async () => {
		const docs = [doc('a.pdf'), doc('b.pdf')];
		const w = world(docs, { revokedFirst: [true, false] });
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(w.log.filter((l) => l.startsWith('revoke'))).toEqual(['revoke b.pdf']);
		expect(m.state.phase).toBe('done');
	});

	it('the person saying no in the terminal is final: no retry, an honest message, the document stays as it was', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		w.state.refusal = true;
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state).toMatchObject({ phase: 'failed', error: 'declined in the terminal' });
		expect(m.state.docs[0]?.phase).toBe('waiting');
		expect(w.log.filter((l) => l.startsWith('revoke')).length).toBe(1);
	});

	it('an unreachable node at the anchor is retried by itself, and a retry of the whole thing does not repeat what is recorded', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		w.state.anchorFail = 2;
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state.phase).toBe('done');
		expect(w.state.anchorCalls).toBe(3);
		// another run changes nothing: the chain already records the new version
		const before = w.log.length;
		await m.retry();
		expect(w.state.anchorCalls).toBe(3);
		expect(w.log.slice(before).filter((l) => l.startsWith('anchor'))).toEqual([]);
	});

	it('the person declining the anchor is not retried, and the removal stays recorded while the new version stays pending', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		w.state.refusal2 = true;
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state).toMatchObject({ phase: 'failed', error: 'no', headline: COPY.pending });
		expect(w.state.anchorCalls).toBe(1);
		expect(m.state.docs[0]?.phase).toBe('rekeyed');
	});

	it('gives up after the attempts it is allowed, and a manual retry carries on from the anchor', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		w.state.anchorFail = 3;
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state).toMatchObject({ phase: 'failed', error: 'not reachable' });
		expect(m.state.headline).toBe(COPY.pending); // still "pending", never "done"
		const revokes = w.log.filter((l) => l.startsWith('revoke')).length;
		await m.retry();
		expect(m.state.phase).toBe('done');
		expect(w.log.filter((l) => l.startsWith('revoke')).length).toBe(revokes); // not asked again
		expect(w.log.filter((l) => l.startsWith('rekey')).length).toBe(1); // not re-keyed again
	});

	it('"a different version was recorded" is final, whether the signer says so or only the chain does', async () => {
		const a = [doc('a.pdf')];
		const w1 = world(a);
		w1.state.anchoredMatches = false;
		const m1 = new RemovalModel(a, w1.deps);
		await m1.run();
		expect(m1.state).toMatchObject({ phase: 'failed', error: COPY.different });
		const b = [doc('b.pdf')];
		const w2 = world(b);
		w2.state.differentHash = true; // the signer says true; the chain holds another hash
		const m2 = new RemovalModel(b, w2.deps);
		await m2.run();
		expect(m2.state).toMatchObject({ phase: 'failed', error: COPY.different });
	});

	it('does not say "done" because the signer said so: it waits for the chain, and says it could not confirm', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		w.state.landChain = false; // the signer says true, the chain never shows it
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state).toMatchObject({
			phase: 'failed',
			error: COPY.notConfirmed,
			headline: COPY.pending
		});
		expect(w.log.some((l) => l.startsWith('delete'))).toBe(false); // the old blob is not deleted before the new version is recorded
	});

	it('a signer that says "pending" is waited for on the chain', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		w.state.anchoredMatches = 'pending';
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state.phase).toBe('done');
	});

	it('an old blob that cannot be deleted is a warning, not a failure (the gateway refuses it already)', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		w.state.deleteFail = true;
		const m = new RemovalModel(docs, w.deps);
		await m.run();
		expect(m.state.phase).toBe('done');
		expect(m.state.warnings).toEqual(['The old copy of a.pdf was not deleted yet.']);
	});

	it('does not start a second run while one is going', async () => {
		const docs = [doc('a.pdf')];
		const w = world(docs);
		const m = new RemovalModel(docs, w.deps);
		await Promise.all([m.run(), m.run(), m.run()]);
		expect(w.log.filter((l) => l.startsWith('revoke')).length).toBe(1);
	});
});

describe('reading revocations from the contract', () => {
	it('isRevoked answers one time per leaf; zero is "not revoked"', async () => {
		const calls: unknown[] = [];
		const views = viemRoomsViews(
			{
				readContract: (async (a: { functionName: string; args: unknown[] }) => {
					calls.push(a);
					return [0n, 1_800_000_000n];
				}) as never
			},
			`0x${'11'.repeat(20)}`
		);
		const r = await (views.revokedAt as NonNullable<typeof views.revokedAt>)(rnd(32), rnd(32), [
			rnd(32),
			rnd(32)
		]);
		expect(r).toEqual([0n, 1_800_000_000n]);
		expect((calls[0] as { functionName: string }).functionName).toBe('isRevoked');
		const short = viemRoomsViews(
			{ readContract: (async () => [1n]) as never },
			`0x${'11'.repeat(20)}`
		);
		await expect(
			(short.revokedAt as NonNullable<typeof short.revokedAt>)(rnd(32), rnd(32), [rnd(32), rnd(32)])
		).rejects.toThrow(/wrong number/);
	});
});
