import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { shortFingerprint } from '../../packages/signer/src/device.ts';
import { unwrapSeedForVault, wrapSeedForVault } from '../../packages/signer/src/vault-wrap.ts';
import {
	enrolKeys,
	fingerprint,
	unwrapSeed,
	vaultAad,
	WRAPPED_SEED_BYTES,
	type VaultBinding
} from '../src/lib/enrol.ts';

const rnd = (n: number) => new Uint8Array(randomBytes(n));
const eq = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

function setup() {
	const keys = enrolKeys(rnd(32));
	const binding: VaultBinding = {
		nonce: rnd(32),
		account: 'qor1z87d39cs9eqqh5mkrgw9y0g2a4tcudjx69f5fk',
		vaultOrigin: 'https://vault.example',
		kemPublicKey: keys.publicKey,
		sealKeyHash: rnd(32)
	};
	const seed = rnd(32);
	return { keys, binding, seed, wrapped: wrapSeedForVault(seed, binding) };
}

describe('the enrolment key', () => {
	it('is a full ML-KEM-1024 pair, deterministic from its seed, and the seed is wiped', () => {
		const seed = rnd(32);
		const copy = Uint8Array.from(seed);
		const a = enrolKeys(seed);
		expect(seed.every((x) => x === 0)).toBe(true);
		const b = enrolKeys(Uint8Array.from(copy));
		expect(a.publicKey).toHaveLength(1568);
		expect(a.secretKey).toHaveLength(3168);
		expect(eq(a.publicKey, b.publicKey)).toBe(true);
		expect(eq(enrolKeys(rnd(32)).publicKey, a.publicKey)).toBe(false);
	});
});

describe('the vault opens what the signer wrapped (conformance with packages/signer vault-wrap)', () => {
	it('the AAD is byte-identical to the signer’s', async () => {
		const { binding } = setup();
		const signer = await import('../../packages/signer/src/vault-wrap.ts');
		expect(eq(vaultAad(binding), signer.vaultAad(binding))).toBe(true);
	});

	it('round trip: the seed comes back exactly', async () => {
		const { keys, binding, seed, wrapped } = setup();
		expect(wrapped).toHaveLength(WRAPPED_SEED_BYTES);
		expect(eq(await unwrapSeed(keys.secretKey, wrapped, binding), seed)).toBe(true);
		// and the signer's own reference agrees
		expect(eq(unwrapSeedForVault(keys.secretKey, wrapped, binding), seed)).toBe(true);
	});

	it('refuses a wrapped seed whose binding differs in ANY field, or whose bytes were changed', async () => {
		const { keys, binding, wrapped } = setup();
		const other = setup();
		const wrong: [string, Partial<VaultBinding>][] = [
			['nonce', { nonce: rnd(32) }],
			['account', { account: 'qor1other' }],
			['origin', { vaultOrigin: 'https://evil.example' }],
			['kem key', { kemPublicKey: other.keys.publicKey }],
			['generation', { sealKeyHash: rnd(32) }]
		];
		for (const [name, over] of wrong) {
			await expect(
				unwrapSeed(keys.secretKey, wrapped, { ...binding, ...over }),
				name
			).rejects.toMatchObject({
				code: 'UNWRAP_FAILED'
			});
		}
		// a different vault's key cannot open it
		await expect(unwrapSeed(other.keys.secretKey, wrapped, binding)).rejects.toMatchObject({
			code: 'UNWRAP_FAILED'
		});
		// every region: the encapsulation, the iv, the ciphertext, the tag
		for (const i of [0, 1567, 1568, 1579, 1580, 1611, 1612, WRAPPED_SEED_BYTES - 1]) {
			const bad = Uint8Array.from(wrapped);
			bad[i] = (bad[i] ?? 0) ^ 1;
			await expect(unwrapSeed(keys.secretKey, bad, binding), `byte ${i}`).rejects.toMatchObject({
				code: 'UNWRAP_FAILED'
			});
		}
	});

	it('refuses a wrong length with its own error', async () => {
		const { keys, binding, wrapped } = setup();
		await expect(unwrapSeed(keys.secretKey, wrapped.slice(1), binding)).rejects.toMatchObject({
			code: 'BAD_LENGTH'
		});
		await expect(unwrapSeed(keys.secretKey, new Uint8Array(0), binding)).rejects.toMatchObject({
			code: 'BAD_LENGTH'
		});
	});
});

describe('the fingerprint both windows show', () => {
	it('is the signer’s short fingerprint of kem key ‖ device key', () => {
		const kem = rnd(1568);
		const dev = rnd(2592);
		const all = new Uint8Array(kem.length + dev.length);
		all.set(kem);
		all.set(dev, kem.length);
		expect(fingerprint(kem, dev)).toBe(shortFingerprint(all));
		expect(fingerprint(kem, dev)).toMatch(/^[0-9a-f]{8} [0-9a-f]{8}$/);
		expect(fingerprint(kem, rnd(2592))).not.toBe(fingerprint(kem, dev));
	});
});
