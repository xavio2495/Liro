import { v2 } from '@liro/envelope';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runDerive } from '../src/lib/crypto/argon-run.ts';
import { deriveLinkSecretOffThread } from '../src/lib/crypto/argon.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

describe('link secret derivation off the main thread', () => {
	afterEach(() => vi.unstubAllGlobals());

	it('a key-only link needs no worker and returns a copy of the key', async () => {
		const k = rnd(32);
		const s = await deriveLinkSecretOffThread({ mode: v2.LINK_MODE.key, linkKey: k });
		expect(Array.from(s)).toEqual(Array.from(k));
		expect(s).not.toBe(k);
	});

	it('refuses parameters outside the bounds with the envelope code, before any hash is computed', async () => {
		const bad = {
			mode: v2.LINK_MODE.password,
			password: new TextEncoder().encode('x'),
			params: { mKiB: 1_000_000, t: 3, p: 1, salt: rnd(16) }
		};
		expect(runDerive(bad)).toMatchObject({ ok: false, code: 'LINK_PARAMS_REJECTED' });
		await expect(deriveLinkSecretOffThread(bad)).rejects.toMatchObject({
			code: 'LINK_PARAMS_REJECTED'
		});
	});

	it('uses a worker when there is one: the input goes in, the secret comes out, the worker is ended', async () => {
		const secret = rnd(32);
		const seen: unknown[] = [];
		let terminated = false;
		class FakeWorker {
			onmessage: ((e: { data: unknown }) => void) | null = null;
			onerror: ((e: { message: string }) => void) | null = null;
			postMessage(m: unknown) {
				seen.push(m);
				queueMicrotask(() => this.onmessage?.({ data: { ok: true, secret } }));
			}
			terminate() {
				terminated = true;
			}
		}
		vi.stubGlobal('Worker', FakeWorker);
		const input = {
			mode: v2.LINK_MODE.password,
			password: new TextEncoder().encode('pw'),
			params: { mKiB: 64 * 1024, t: 3, p: 1, salt: rnd(16) }
		};
		const out = await deriveLinkSecretOffThread(input);
		expect(out).toBe(secret);
		expect(seen).toEqual([input]);
		expect(terminated).toBe(true);
	});

	it('a worker that fails, or answers with an error, is an error here, and is still ended', async () => {
		let terminated = 0;
		const make = (
			reply: (w: {
				onmessage: ((e: { data: unknown }) => void) | null;
				onerror: ((e: { message: string }) => void) | null;
			}) => void
		) =>
			class {
				onmessage: ((e: { data: unknown }) => void) | null = null;
				onerror: ((e: { message: string }) => void) | null = null;
				postMessage() {
					queueMicrotask(() => reply(this));
				}
				terminate() {
					terminated++;
				}
			};
		const input = {
			mode: v2.LINK_MODE.password,
			password: new Uint8Array(1),
			params: { mKiB: 64 * 1024, t: 3, p: 1, salt: rnd(16) }
		};
		vi.stubGlobal(
			'Worker',
			make((w) => w.onerror?.({ message: 'boom' }))
		);
		await expect(deriveLinkSecretOffThread(input)).rejects.toThrow('boom');
		vi.stubGlobal(
			'Worker',
			make((w) => w.onmessage?.({ data: { ok: false, code: 'BAD_PASSWORD', message: 'no' } }))
		);
		await expect(deriveLinkSecretOffThread(input)).rejects.toMatchObject({ code: 'BAD_PASSWORD' });
		expect(terminated).toBe(2);
	});
});
