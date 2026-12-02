import { randomBytes } from 'node:crypto';
import { v2 } from '@liro/envelope';
import { describe, expect, it } from 'vitest';
import { openDoor } from '../../web-vault/src/lib/channel.ts';
import { VaultService } from '../../web-vault/src/lib/service.ts';
import { memoryStore } from '../../web-vault/src/lib/store.ts';
import { Vault } from '../../web-vault/src/lib/vault.ts';
import { fakeAuth } from '../../web-vault/test/support/auth.ts';
import { document } from '../../web-vault/test/support/doc.ts';
import { signerAnswers } from '../../web-vault/test/support/signerSide.ts';
import { connectVault, VaultClientError, vaultOriginOk } from '../src/lib/vault/client.ts';
import { vaultUnwrap } from '../src/lib/vault/documents.ts';
import { enrolVault } from '../src/lib/vault/enrol.ts';
import { b64u, unb64u } from '../src/lib/bridge/crypto.ts';

const APP = 'https://app.example';
const VAULT = 'https://vault.example';
const NOW = 1_800_000_000;
const rnd = (n: number) => new Uint8Array(randomBytes(n));

/**
 * The page's window and the vault's window, joined: messages travel between the two real halves (the page's client and the
 * vault's own door and service), with the origins a browser would stamp on them.
 */
async function world(
	over: { approve?: () => boolean; vaultOrigin?: string; silent?: boolean } = {}
) {
	const appWindow = new EventTarget();
	const vaultWindow = new EventTarget();
	const popup = {
		closed: false,
		postMessage(message: unknown, targetOrigin: string) {
			if (targetOrigin !== VAULT) return;
			queueMicrotask(() =>
				vaultWindow.dispatchEvent(
					Object.assign(new Event('message'), { origin: APP, source: opener, data: message })
				)
			);
		},
		close() {
			this.closed = true;
		}
	};
	const opener = {
		postMessage(message: unknown, targetOrigin: string, transfer: Transferable[]) {
			if (targetOrigin !== APP) return;
			queueMicrotask(() =>
				appWindow.dispatchEvent(
					Object.assign(new Event('message'), {
						origin: over.vaultOrigin ?? VAULT,
						source: popup,
						data: message,
						ports: transfer
					})
				)
			);
		}
	};
	const auth = fakeAuth();
	const vault = new Vault({ auth: auth.auth, store: memoryStore(), origin: VAULT, now: () => NOW });
	let doc: Awaited<ReturnType<typeof document>> | undefined;
	const asked: string[] = [];
	const service = new VaultService({
		vault,
		chain: async () => (doc as NonNullable<typeof doc>).chainCtx,
		approve: async (a) => {
			asked.push(a.title);
			return over.approve ? over.approve() : true;
		},
		now: () => NOW
	});
	const stop = over.silent
		? () => {}
		: openDoor({ appOrigin: APP, opener, service, target: vaultWindow });
	const connect = () =>
		connectVault(VAULT, {
			openWindow: () => popup,
			target: appWindow,
			helloMs: 300,
			retryMs: 20,
			answerMs: 5_000
		});
	/** the signer's vault/enrol route, as its answer looks on the wire */
	let seed: Uint8Array | undefined;
	const bridge = {
		calls: [] as { path: string; body: Record<string, unknown> }[],
		async call<T>(path: string, body: unknown): Promise<T> {
			const b = body as Record<string, string>;
			this.calls.push({ path, body: b });
			const s = signerAnswers(
				{
					vaultOrigin: b.vaultOrigin as string,
					kemPublicKey: unb64u(b.kemPublicKey, 1568),
					devicePublicKey: unb64u(b.devicePublicKey, 2592),
					nonce: unb64u(b.nonce, 32),
					fingerprint: ''
				},
				{ now: NOW }
			);
			seed = s.seed;
			const a = s.answer;
			return {
				wrappedSeed: b64u(a.wrappedSeed),
				deviceCard: b64u(a.deviceCard),
				cardHash: v2.toHex(a.cardHash),
				deviceList: b64u(a.deviceList),
				listSeq: a.listSeq.toString(),
				sealKeyHash: v2.toHex(a.sealKeyHash),
				expiresAt: a.expiresAt.toString()
			} as T;
		}
	};
	return {
		popup,
		connect,
		bridge,
		asked,
		stop,
		auth,
		seed: () => seed as Uint8Array,
		setDoc: (d: Awaited<ReturnType<typeof document>>) => (doc = d)
	};
}

describe('the page and the vault, joined', () => {
	it('connects, sets the vault up through the signer, and opens a document with the vault', async () => {
		const w = await world();
		const c = await w.connect();
		let code = '';
		const done = await enrolVault(c, w.bridge, { onCode: (f) => (code = f) });
		expect(code).toMatch(/^[0-9a-f]{8} [0-9a-f]{8}$/);
		expect(done.fingerprint).toBe(code);
		expect(w.bridge.calls.map((x) => x.path)).toEqual(['/v2/vault/enrol']);
		expect(w.bridge.calls[0]?.body.vaultOrigin).toBe(VAULT);
		expect(Object.keys(w.bridge.calls[0]?.body ?? {}).sort()).toEqual([
			'devicePublicKey',
			'kemPublicKey',
			'nonce',
			'vaultOrigin'
		]);

		const d = await document(w.seed());
		w.setDoc(d);
		const un = await vaultUnwrap(c, { docId: d.docId, envelope: d.envelope });
		expect(un.keys.memberFetchToken).toHaveLength(32);
		expect(un.memberLeaf).toHaveLength(32);
		expect(un.verified.passed).toBeGreaterThan(5);
		expect(un.verified.isCurrent).toBe(true);
		expect(w.asked).toEqual(['set up this vault', 'open a document']);
		c.close();
		w.stop();
	});

	it('a person who declines in the vault window gets the vault’s own refusal', async () => {
		const w = await world({ approve: () => false });
		const c = await w.connect();
		await expect(enrolVault(c, w.bridge)).rejects.toMatchObject({ code: 'DECLINED' });
		expect(w.bridge.calls).toHaveLength(0); // the signer is never asked
		c.close();
		w.stop();
	});

	it('an answer from any other origin is ignored, and a window that never answers is an error', async () => {
		const wrong = await world({ vaultOrigin: 'https://evil.example' });
		await expect(wrong.connect()).rejects.toMatchObject({ code: 'NO_ANSWER' });
		expect(wrong.popup.closed).toBe(true);
		wrong.stop();
		const silent = await world({ silent: true });
		await expect(silent.connect()).rejects.toMatchObject({ code: 'NO_ANSWER' });
	});

	it('refuses a vault address it cannot trust, and a blocked pop-up', async () => {
		expect(vaultOriginOk('https://vault.example')).toBe(true);
		expect(vaultOriginOk('http://localhost:4174')).toBe(true);
		for (const bad of [
			'http://vault.example',
			'https://vault.example/',
			'https://a.example/path',
			'javascript:alert(1)',
			''
		])
			expect(vaultOriginOk(bad), bad).toBe(false);
		const target = new EventTarget();
		await expect(
			connectVault('http://vault.example', { openWindow: () => null, target })
		).rejects.toMatchObject({
			code: 'BAD_ORIGIN'
		});
		await expect(connectVault(VAULT, { openWindow: () => null, target })).rejects.toBeInstanceOf(
			VaultClientError
		);
	});

	it('refuses a vault answer that does not match the envelope it asked about', async () => {
		const d = await document(rnd(32));
		const fake = {
			request: async () => ({ bodyCtx: rnd(32), bodyCommit: rnd(32), keys: {} })
		};
		await expect(
			vaultUnwrap(fake as never, { docId: d.docId, envelope: d.envelope })
		).rejects.toMatchObject({
			code: 'BAD_ANSWER'
		});
	});

	it('a signer answer of the wrong shape sets nothing up', async () => {
		const w = await world();
		const c = await w.connect();
		await expect(
			enrolVault(c, { call: async () => ({ wrappedSeed: 'AAAA' }) as never })
		).rejects.toMatchObject({ code: 'BAD_ANSWER' });
		c.close();
		w.stop();
	});
});
