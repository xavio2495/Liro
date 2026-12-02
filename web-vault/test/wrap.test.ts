import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { blobKey, enrolKemSeed, unwrapBlob, wrapBlob } from '../src/lib/wrap.ts';

const rnd = (n: number) => new Uint8Array(randomBytes(n));
const eq = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

describe('the storage wrap', () => {
	it('opens with the same passkey output, and with nothing else', async () => {
		const prf = rnd(32);
		const salt = rnd(32);
		const cred = rnd(16);
		const plain = rnd(100);
		const w = await wrapBlob(await blobKey(prf, salt), cred, plain);
		expect(w.iv).toHaveLength(12);
		const back = await unwrapBlob(await blobKey(Uint8Array.from(prf), salt), cred, w);
		expect(back && eq(back, plain)).toBe(true);
		// another passkey output, another salt, another credential slot, a changed byte: all refused
		expect(await unwrapBlob(await blobKey(rnd(32), salt), cred, w)).toBeNull();
		expect(await unwrapBlob(await blobKey(prf, rnd(32)), cred, w)).toBeNull();
		expect(await unwrapBlob(await blobKey(prf, salt), rnd(16), w)).toBeNull();
		const bad = { iv: w.iv, ciphertext: Uint8Array.from(w.ciphertext) };
		bad.ciphertext[0] = (bad.ciphertext[0] ?? 0) ^ 1;
		expect(await unwrapBlob(await blobKey(prf, salt), cred, bad)).toBeNull();
		expect(
			await unwrapBlob(await blobKey(prf, salt), cred, { iv: rnd(12), ciphertext: w.ciphertext })
		).toBeNull();
	});

	it('the key cannot be exported, and a wrap uses a fresh iv each time', async () => {
		const key = await blobKey(rnd(32), rnd(32));
		expect(key.extractable).toBe(false);
		await expect(crypto.subtle.exportKey('raw', key)).rejects.toBeDefined();
		const a = await wrapBlob(key, rnd(16), rnd(10));
		const b = await wrapBlob(key, rnd(16), rnd(10));
		expect(eq(a.iv, b.iv)).toBe(false);
	});

	it('the enrolment seed is separate from the wrap key and deterministic', async () => {
		const prf = rnd(32);
		const salt = rnd(32);
		const s1 = await enrolKemSeed(prf, salt);
		const s2 = await enrolKemSeed(prf, salt);
		expect(s1).toHaveLength(32);
		expect(eq(s1, s2)).toBe(true);
		expect(eq(s1, await enrolKemSeed(rnd(32), salt))).toBe(false);
		expect(eq(s1, await enrolKemSeed(prf, rnd(32)))).toBe(false);
	});

	it('refuses inputs of the wrong size instead of using them', async () => {
		await expect(blobKey(rnd(31), rnd(32))).rejects.toThrow(RangeError);
		await expect(blobKey(rnd(32), rnd(16))).rejects.toThrow(RangeError);
		await expect(enrolKemSeed(rnd(33), rnd(32))).rejects.toThrow(RangeError);
	});
});
