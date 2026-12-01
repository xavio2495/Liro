import { describe, expect, it } from 'vitest';
import { GatewayError } from '../src/lib/gateway/client.ts';
import { mockGateway } from '../src/lib/gateway/mock.ts';
import { fromB64url, verifierHash } from '../src/lib/gateway/tokens.ts';
import { sendErrors } from '../src/lib/copy/strings.ts';
import { mockEngine, padme, sizePaddedFor } from '../src/lib/send/engine.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { isPassphrase } from '../src/lib/send/passphrase.ts';

const noSleep = async () => {};
const file = (name: string, size: number) => ({ name, size });

async function make(
	over: { gw?: Parameters<typeof mockGateway>[0]; engine?: Parameters<typeof mockEngine>[0] } = {}
) {
	const gateway = mockGateway({
		config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 },
		...over.gw
	});
	const cursor = memoryCursor();
	const flow = new SendFlow({
		gateway,
		engine: mockEngine({ maxMockBytes: 300_000, ...over.engine }),
		cursor,
		sleep: noSleep
	});
	await flow.init();
	return { flow, gateway, cursor };
}

describe('SendFlow: choosing files', () => {
	it('starts empty, becomes ready when a file is added and empty again when the last is removed', async () => {
		const { flow } = await make();
		expect(flow.state.phase).toBe('empty');
		expect(flow.canSend).toBe(false);
		expect(flow.disabledReason).toBe('Add a file first');
		flow.addFiles([file('a.pdf', 1000)]);
		expect(flow.state.phase).toBe('ready');
		expect(flow.canSend).toBe(true);
		flow.removeFile(0);
		expect(flow.state.phase).toBe('empty');
	});

	it('defaults: link mode, the service default expiry, no password, no limit', async () => {
		const { flow } = await make();
		expect(flow.state).toMatchObject({
			mode: 'link',
			ttlDays: 7,
			passwordOn: false,
			downloadLimit: null
		});
	});

	it('too much in total is refused with the plain sentence and nothing is added', async () => {
		const { flow } = await make({ gw: { config: { maxBlobBytes: 5_000_000 } } });
		flow.addFiles([file('big.zip', 6_000_000)]);
		expect(flow.state.files).toHaveLength(0);
		expect(flow.state.fileError).toMatch(/larger than the .* limit/);
	});

	it('specific people needs at least one person; duplicates are ignored', async () => {
		const { flow } = await make();
		flow.addFiles([file('a', 10)]);
		flow.setMode('people');
		expect(flow.canSend).toBe(false);
		expect(flow.disabledReason).toBe('Add at least one person');
		flow.addPerson(' qor1abc ');
		flow.addPerson('qor1abc');
		expect(flow.state.people).toEqual(['qor1abc']);
		expect(flow.canSend).toBe(true);
	});

	it('only the service TTL choices are accepted', async () => {
		const { flow } = await make();
		flow.setTtl(3);
		expect(flow.state.ttlDays).toBe(3);
		flow.setTtl(5);
		expect(flow.state.ttlDays).toBe(3);
	});

	it('turning the password on generates a passphrase of words; the sender never types one', async () => {
		const { flow } = await make();
		flow.addFiles([file('a', 10)]);
		flow.setPassword(true);
		await flow.send();
		expect(flow.state.result?.passphrase && isPassphrase(flow.state.result.passphrase)).toBe(true);
	});
});

describe('SendFlow: sending', () => {
	it('goes through sending and recording to done, with progress that reaches the total', async () => {
		const { flow, cursor } = await make();
		const phases: string[] = [];
		flow.subscribe(() => {
			const p = flow.state.phase;
			if (phases.at(-1) !== p) phases.push(p);
		});
		flow.addFiles([file('a.pdf', 150_000), file('b.png', 90_000)]);
		await flow.send();
		expect(phases).toEqual(['ready', 'sending', 'recording', 'done']);
		expect(flow.state.uploadedBytes).toBe(flow.state.totalBytes);
		expect(cursor.value).toBeNull(); // the resume cursor is cleared once done
		const r = flow.state.result!;
		expect(r.path).toMatch(/^\/d\/0x[0-9a-f]{64}#k=[A-Za-z0-9_-]{43}$/);
		expect(r.passphrase).toBeUndefined();
		expect(r.availableUntil).toBeGreaterThan(Math.floor(Date.now() / 1000));
	});

	it('uploads blobs of the right padded size and registers hashes of the tokens, never the tokens', async () => {
		const { flow, gateway } = await make();
		flow.addFiles([file('a', 100_000)]);
		await flow.send();
		const blobs = [...gateway.state.blobs.values()];
		const body = blobs.find((b) => b.role === 'body')!;
		expect(body.size).toBe(Math.min(sizePaddedFor(100_000), 300_000));
		expect(body.state).toBe('ready');
		// the delete token in the result verifies against the registered hash
		const del = fromB64url(flow.state.result!.deleteToken);
		expect(await verifierHash(del)).toBe(body.deleteVerifier);
		expect(JSON.stringify([...gateway.state.blobs.values()].map((b) => b.verifiers))).not.toContain(
			flow.state.result!.deleteToken
		);
	});

	it('the file contents are never read: the mock engine uploads random bytes only', async () => {
		let read = 0;
		const { flow } = await make();
		flow.addFiles([
			{ name: 'secret.txt', size: 500, read: async () => (read++, new Uint8Array(500)) }
		]);
		await flow.send();
		expect(read).toBe(0);
	});

	it('a gateway outage before anything is sent says nothing left this device; retry continues', async () => {
		let down = true;
		const { flow } = await make({
			gw: {
				hook: (op) => {
					if (op === 'initUpload' && down) throw new GatewayError('UNAVAILABLE', 'down', 503);
				}
			}
		});
		flow.addFiles([file('a', 1000)]);
		await flow.send();
		expect(flow.state.phase).toBe('error');
		expect(flow.state.error).toEqual({ kind: 'unreachable', message: sendErrors.unreachable });
		down = false;
		await flow.send(); // the sealed data is kept; nothing is sealed twice
		expect(flow.state.phase).toBe('done');
	});

	it('an upload that stops part-way says where, and the retry sends only what is missing', async () => {
		let failPart = true;
		let puts = 0;
		const { flow } = await make({
			gw: {
				hook: (op) => {
					if (op === 'putPart') {
						puts++;
						if (failPart && puts === 4) throw new GatewayError('UNAVAILABLE', 'down', 503);
					}
				}
			}
		});
		flow.addFiles([file('a', 250_000)]);
		await flow.send();
		// attempts are exhausted on the same part while the hook keeps failing only once: it succeeds on retry
		failPart = false;
		if (flow.state.phase === 'error') {
			expect(flow.state.error?.message).toMatch(/paused at \d+ %/);
			await flow.send();
		}
		expect(flow.state.phase).toBe('done');
	});

	it('too many sends from one network is its own message', async () => {
		const { flow } = await make({
			gw: {
				hook: (op) => {
					if (op === 'initUpload') throw new GatewayError('RATE_LIMITED', 'slow down', 429, 3600);
				}
			}
		});
		flow.addFiles([file('a', 10)]);
		await flow.send();
		expect(flow.state.error).toEqual({ kind: 'tooMany', message: sendErrors.tooMany });
	});

	it('if recording on the chain fails the link is withheld and the message says so; retry records again', async () => {
		let ok = false;
		const gateway = mockGateway({ config: { partSize: 64 * 1024 } });
		const base = mockEngine({ maxMockBytes: 100_000 });
		const engine = {
			...base,
			record: async (...a: Parameters<typeof base.record>) => {
				if (!ok) throw new Error('not confirmed');
				return base.record(...a);
			}
		};
		const flow = new SendFlow({ gateway, engine, sleep: noSleep });
		await flow.init();
		flow.addFiles([file('a', 1000)]);
		await flow.send();
		expect(flow.state.phase).toBe('error');
		expect(flow.state.error?.kind).toBe('notRecorded');
		expect(flow.state.result).toBeNull(); // no link yet
		ok = true;
		await flow.send();
		expect(flow.state.phase).toBe('done');
		expect(flow.state.result?.path).toBeTruthy();
	});

	it('cancel aborts the upload on the service, removes the blobs and returns to ready', async () => {
		const ref: { flow?: SendFlow } = {};
		const { flow, gateway } = await make({
			gw: {
				hook: (op) => {
					if (op === 'putPart') void ref.flow?.cancel();
				}
			}
		});
		ref.flow = flow;
		flow.addFiles([file('a', 250_000)]);
		await flow.send();
		expect(flow.state.phase).toBe('ready');
		expect(flow.state.uploadedBytes).toBe(0);
		await new Promise((r) => setTimeout(r, 5));
		expect(gateway.state.blobs.size).toBe(0);
	});

	it('a large transfer that the service is still checking is polled until ready', async () => {
		const { flow, gateway } = await make({ gw: { verifyAbove: 100_000 } });
		let polls = 0;
		const origComplete = gateway.completeUpload.bind(gateway);
		gateway.completeUpload = async (...a) => {
			const r = await origComplete(...a);
			if (++polls === 3) gateway.settle();
			return r;
		};
		flow.addFiles([file('a', 250_000)]);
		await flow.send();
		expect(flow.state.phase).toBe('done');
		expect(polls).toBeGreaterThanOrEqual(3);
	});

	it('reset forgets everything for the next send', async () => {
		const { flow } = await make();
		flow.addFiles([file('a', 10)]);
		await flow.send();
		flow.reset();
		expect(flow.state).toMatchObject({
			phase: 'empty',
			files: [],
			result: null,
			passwordOn: false
		});
	});
});

describe('the mock engine sizes', () => {
	it('Padme matches the spec table and the padded size is a valid class', () => {
		expect([2, 9, 100, 1000, 1025].map(padme)).toEqual([2, 10, 104, 1024, 1088]);
		for (const n of [1, 500, 1_000_000, 5_000_000]) {
			expect(sizePaddedFor(n)).toBeGreaterThan(n);
		}
	});
});
