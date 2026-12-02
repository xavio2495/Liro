import { describe, expect, it } from 'vitest';
import { LIMITS } from '../src/lib/data/limits.ts';

const all = LIMITS.map((l) => `${l.title} ${l.body}`).join('\n');

describe('the limits (the Limits page and the README are generated from this list)', () => {
	it('has a title and a body for each, and no title twice', () => {
		for (const l of LIMITS) {
			expect(l.title.length, l.title).toBeGreaterThan(5);
			expect(l.body.length, l.title).toBeGreaterThan(40);
		}
		expect(new Set(LIMITS.map((l) => l.title)).size).toBe(LIMITS.length);
	});

	it('keeps the technical words out of the default text: they live under details', () => {
		for (const l of LIMITS)
			expect(`${l.title} ${l.body}`, l.title).not.toMatch(
				/AES|GCM|KMAC|HPKE|ML-KEM|ML-DSA|X25519|secp256k1|AEAD|KEM\b|Merkle|keccak/i
			);
		// and the detail that was moved there is still there
		expect(LIMITS.find((l) => /encryption/i.test(l.title))?.details).toMatch(/AES-256-GCM/);
	});

	it('says what product-head asked it to say', () => {
		expect(all).toMatch(/Whoever serves the Liro web page could ship a modified page/);
		expect(all).toMatch(/using the web app means trusting the page you load/);
		expect(all).toMatch(/can withhold a file but not change it unnoticed/);
		expect(all).toMatch(/A host can take a link down|Whoever runs the storage can remove a link/);
		expect(all).toMatch(/Removing someone takes effect when it is recorded on QoreChain/);
		expect(all).toMatch(/old access token can fetch the old version through Liro/);
		expect(all).toMatch(/Anything they already downloaded stays readable/);
		expect(all).toMatch(/cannot tell when a person’s access ends/);
		expect(all).toMatch(/A link is a secret/);
		// what each way of showing that something was opened reveals
		expect(all).toMatch(/signed receipts[^.]*never a name/);
		expect(all).toMatch(/public: shows your address/);
	});

	it('no longer says what was true only of version 1', () => {
		expect(all).not.toMatch(/Recipient cards have no expiry/i);
		expect(all).not.toMatch(/only an issue date/i);
		expect(all).not.toMatch(/GCM with a fully committing/i);
		expect(all).not.toMatch(/relies on QoreSeal's KEM construction rather than/i);
		expect(all).toMatch(/expires after 7 days by default/);
	});

	it('leaves chat out until it exists, and shows the mirror only under its condition', () => {
		expect(all).not.toMatch(/\bchat\b/i);
		const mirror = LIMITS.find((l) => /mirror/i.test(l.title));
		expect(mirror?.when).toMatch(/mirror turned on/i);
		const vault = LIMITS.find((l) => /passkey vault/i.test(l.title));
		expect(vault?.when).toMatch(/passkey vault instead of the signer/i);
		// every other item applies everywhere
		for (const l of LIMITS.filter((x) => x !== mirror && x !== vault))
			expect(l.when).toBeUndefined();
		expect(vault?.body).toMatch(/same encryption key your signer uses/);
		expect(vault?.body).toMatch(/read every document sealed to that key/);
	});

	it('says what the block-header check covers and what it does not', () => {
		const item = LIMITS.find((l) => /one operator/.test(l.title));
		expect(item?.body).toMatch(/On the Verify page you can also check/);
		expect(item?.body).toMatch(/something you ask for/);
		expect(item?.body).toMatch(/not its event history/);
		expect(item?.body).toMatch(/not quantum-safe/);
		expect(item?.body).toMatch(/other pages still believe the node/);
		expect(item?.body).toMatch(/cannot yet ask a second one/);
		expect(item?.details).toMatch(/No independent witness/);
		expect(all).not.toMatch(/no light client yet/);
	});
});
