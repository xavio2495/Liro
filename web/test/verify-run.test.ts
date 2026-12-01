import { DEFAULT_DEPLOYMENT, qorToEvmAddress } from '@liro/envelope';
import { describe, expect, it } from 'vitest';
import { CONFIG } from '../src/lib/room/config.ts';
import {
	contractIdentity,
	parseMaxAgeDays,
	readDropped,
	plainVerdict,
	verdictText,
	verifyDropped
} from '../src/lib/room/verify-run.ts';
import {
	keyReader,
	NOW,
	persona,
	pinnedContract,
	readerOf,
	recordFor,
	sealed
} from './fixtures.ts';

const owner = persona(0);
const alice = persona(1);
const file = (name: string, content: string | Uint8Array) => new File([content as BlobPart], name);

describe('parseMaxAgeDays', () => {
	it('accepts a positive number up to the shared cap', () => {
		expect(parseMaxAgeDays('30')).toMatchObject({ ok: true, days: 30, ms: 30 * 86_400_000 });
		expect(parseMaxAgeDays(' 0.5 ')).toMatchObject({ ok: true, ms: 43_200_000 });
		expect(parseMaxAgeDays('365')).toMatchObject({ ok: true });
	});
	it.each(['', '0', '-1', '366', '1e3', 'abc', 'Infinity', '10 days'])('refuses %j', (t) => {
		expect(parseMaxAgeDays(t).ok).toBe(false);
	});
});

describe('contractIdentity', () => {
	it('the default room carries the owner pin', () => {
		const i = contractIdentity(DEFAULT_DEPLOYMENT.contract, CONFIG.codeHash);
		expect(i.isDefault).toBe(true);
		expect(i.pinnedOwner?.address).toBe(DEFAULT_DEPLOYMENT.owner);
		expect(i.pinnedCodeHash).toBe(CONFIG.codeHash);
	});
	it('another address has no owner pin and is not the default', () => {
		const i = contractIdentity(`0x${'11'.repeat(20)}`, CONFIG.codeHash);
		expect(i.isDefault).toBe(false);
		expect(i.pinnedOwner).toBeUndefined();
	});
	it('keeps a failed code read as an error, not as a hash', () => {
		const i = contractIdentity(DEFAULT_DEPLOYMENT.contract, null, '503');
		expect(i.codeHash).toBeNull();
		expect(i.codeHashError).toBe('503');
	});
});

describe('readDropped', () => {
	it('sorts an envelope, a body and cards, and reports what it ignored', async () => {
		const s = await sealed(owner, [alice]);
		const d = await readDropped([
			file('doc.envelope', s.bytes),
			file('doc.body', s.bodyCiphertext),
			file('alice.json', JSON.stringify(alice.card)),
			file('notes.json', '{"hello":1}'),
			file('broken.json', 'not json')
		]);
		expect(d.errors).toEqual([]);
		expect(d.envelope?.name).toBe('doc.envelope');
		expect(d.body?.name).toBe('doc.body');
		expect(d.cards).toHaveLength(1);
		expect(d.ignored.join(' ')).toMatch(/notes\.json.*not a recipient card/);
		expect(d.ignored.join(' ')).toMatch(/broken\.json.*not JSON/);
	});
	it('refuses a second envelope instead of choosing one', async () => {
		const d = await readDropped([file('a.envelope', 'x'), file('b.envelope', 'y')]);
		expect(d.errors.length).toBeGreaterThan(0);
		expect(d.envelope).toBeUndefined();
	});
});

describe('verifyDropped and verdictText', () => {
	const people = [owner, alice];
	it('a genuine envelope is AUTHENTIC and lists what was not checked', async () => {
		const s = await sealed(owner, [alice]);
		const d = await readDropped([file('doc.envelope', s.bytes)]);
		const r = await verifyDropped(d, 30 * 86_400_000, {
			reader: readerOf(recordFor(s, qorToEvmAddress(owner.address))),
			keys: keyReader(people),
			contract: pinnedContract,
			nowMs: NOW
		});
		const v = verdictText(r);
		expect(v.label).toBe('AUTHENTIC');
		expect(v.note).toMatch(/body not checked/);
	});
	it('a contract with other code is NOT VERIFIED', async () => {
		const s = await sealed(owner, [alice]);
		const d = await readDropped([file('doc.envelope', s.bytes)]);
		const r = await verifyDropped(d, 30 * 86_400_000, {
			reader: readerOf(recordFor(s, qorToEvmAddress(owner.address))),
			keys: keyReader(people),
			contract: { ...pinnedContract, codeHash: `0x${'ab'.repeat(32)}` },
			nowMs: NOW
		});
		expect(verdictText(r)).toMatchObject({ label: 'NOT VERIFIED', cls: 'fail' });
	});
	it('an unreachable registry is PARTIALLY VERIFIED, never authentic', async () => {
		const s = await sealed(owner, [alice]);
		const d = await readDropped([file('doc.envelope', s.bytes)]);
		const r = await verifyDropped(d, 30 * 86_400_000, {
			reader: readerOf(recordFor(s, qorToEvmAddress(owner.address))),
			keys: keyReader(people, { broken: true }),
			contract: pinnedContract,
			nowMs: NOW
		});
		expect(['PARTIALLY VERIFIED', 'NOT VERIFIED']).toContain(verdictText(r).label);
		expect(verdictText(r).label).not.toBe('AUTHENTIC');
	});
	it('refuses to run without an envelope', async () => {
		await expect(
			verifyDropped({ cards: [], ignored: [], errors: [] }, 1, {
				reader: readerOf(null),
				keys: keyReader([]),
				contract: pinnedContract
			})
		).rejects.toThrow(/no envelope/);
	});
});

describe('runVerification (what the Web Worker runs)', () => {
	it('an unreachable gateway is a failed or partial verdict, never a throw and never authentic', async () => {
		const s = await sealed(owner, [alice]);
		const d = await readDropped([file('doc.envelope', s.bytes)]);
		const { runVerification } = await import('../src/lib/room/verify-run.ts');
		const r = await runVerification(d, 30 * 86_400_000, {
			evmRpc: 'http://127.0.0.1:1',
			rest: 'http://127.0.0.1:1',
			contract: CONFIG.contract
		});
		expect(r.ok).toBe(false);
		expect(verdictText(r).label).not.toBe('AUTHENTIC');
	}, 60_000);
});

describe('plainVerdict', () => {
	const run = async (
		over: Parameters<typeof verifyDropped>[2] extends infer D ? Partial<D> : never = {}
	) => {
		const s = await sealed(owner, [alice]);
		const d = await readDropped([file('doc.envelope', s.bytes)]);
		return verifyDropped(d, 30 * 86_400_000, {
			reader: readerOf(recordFor(s, qorToEvmAddress(owner.address))),
			keys: keyReader([owner, alice]),
			contract: pinnedContract,
			nowMs: NOW,
			...over
		});
	};
	it('an authentic document names the signer and the version, and says the file was not compared', async () => {
		const v = plainVerdict(await run());
		expect(v).toMatchObject({ cls: 'pass', headline: 'Authentic' });
		expect(v.lines[0]).toContain(owner.address);
		expect(v.lines[0]).toMatch(/version 0/);
		expect(v.lines.join(' ')).toMatch(/did not add the encrypted file/);
	});
	it('plain text never uses the words the default view must avoid', async () => {
		const text = plainVerdict(await run()).lines.join(' ');
		for (const w of ['envelope', 'epoch', 'hash', 'ML-DSA', 'manifest', 'KEM']) {
			expect(text.toLowerCase()).not.toContain(w.toLowerCase());
		}
	});
	it('a failure says do not trust it and names what failed', async () => {
		const v = plainVerdict(
			await run({ contract: { ...pinnedContract, codeHash: `0x${'ab'.repeat(32)}` } })
		);
		expect(v).toMatchObject({ cls: 'fail', headline: 'Not verified' });
		expect(v.lines[0]).toMatch(/Do not trust/);
		expect(v.lines[1]).toMatch(/What failed/);
	});
	it('a check that could not finish is never presented as authentic', async () => {
		const v = plainVerdict(await run({ keys: keyReader([owner, alice], { broken: true }) }));
		expect(v.headline).not.toBe('Authentic');
	});
});
