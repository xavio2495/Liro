import { describe, expect, it } from 'vitest';
import {
	downloadCopy,
	FORBIDDEN_OUTSIDE_PROOF,
	sendCopy,
	sendErrors,
	shareCopy
} from '../src/lib/copy/strings.ts';

// Call every string function with sample arguments, so the rules are checked on the sentences a person actually sees.
const SAMPLE: Record<string, unknown[]> = {
	limits: ['50 GB', 7],
	remove: ['report.pdf'],
	expiresOption: [7],
	sending: [2, '120 MB'],
	resumeBody: [2, '120 MB'],
	notifyDone: [2],
	progress: [58],
	timeLeft: [40],
	recordedOn: ['3 Dec 2026, 14:02'],
	recordedDemo: ['3 Dec 2026, 14:02'],
	sealedFor: ['Alice (qor1abcd…wxyz)'],
	sealedRoom: ['abababab'],
	availableUntil: ['10 Dec 2026'],
	tooLarge: ['50 GB'],
	paused: [58],
	fromSender: ['Alice'],
	sentBy: ['Alice', 'qor1abcd…wxyz'],
	sentByAddress: ['qor1abcd…wxyz'],
	changedBy: ['Alice'],
	downloading: [40],
	sharedWith: [8],
	olderVersion: [2],
	title: ['report.pdf'],
	badName: ['report.pdf'],
	sameName: ['report.pdf']
};

function all(group: Record<string, unknown>): Array<[string, string]> {
	return Object.entries(group).map(([k, v]) => [
		k,
		typeof v === 'function' ? (v as (...a: unknown[]) => string)(...(SAMPLE[k] ?? [])) : String(v)
	]);
}
const groups = { sendCopy, sendErrors, downloadCopy, shareCopy };

describe('plain language on every default screen', () => {
	for (const [name, g] of Object.entries(groups)) {
		it(`${name}: no internal nouns`, () => {
			for (const [k, text] of all(g)) {
				const lower = text.toLowerCase();
				for (const w of FORBIDDEN_OUTSIDE_PROOF) {
					expect(lower.includes(w), `${name}.${k} contains "${w}": ${text}`).toBe(false);
				}
				// "key" and "root" only as whole words, so "keep" and "keyboard" are not hits
				expect(
					/\b(key|keys|root|nonce|sha|aes|kyber|dilithium)\b/i.test(text),
					`${name}.${k}: ${text}`
				).toBe(false);
			}
		});
	}

	it('every string is a sentence a person can read: not empty, no code-style tokens', () => {
		for (const g of Object.values(groups)) {
			for (const [k, text] of all(g)) {
				expect(text.trim().length, k).toBeGreaterThan(0);
				expect(text, k).not.toMatch(/[{}<>]|0x[0-9a-f]{6,}|undefined|NaN/i);
			}
		}
	});

	it('the three failure screens say what happened in a full sentence', () => {
		expect(downloadCopy.expiredTitle).toMatch(/expired or was withdrawn/);
		expect(downloadCopy.mismatchTitle).toMatch(/Do not trust it\.$/);
		expect(downloadCopy.unreachableTitle).toMatch(/couldn't reach QoreChain/);
	});

	it('the sender-changed screens say what happened and never read as verified', () => {
		expect(downloadCopy.senderChangedTitle).toMatch(/not verified/i);
		expect(downloadCopy.rightsUnchecked).toMatch(/couldn't be checked/);
		for (const t of [
			downloadCopy.senderChangedTitle,
			downloadCopy.senderChangedBody,
			downloadCopy.rightsUnchecked
		]) {
			expect(t.toLowerCase()).not.toMatch(/\bauthentic\b/);
		}
	});

	it('a check that could not finish is never worded as verified', () => {
		expect(downloadCopy.unreachableTitle.toLowerCase()).not.toContain('verified');
		expect(downloadCopy.finishing.toLowerCase()).not.toContain('verified');
	});

	it('the honest expiry note is present', () => {
		expect(downloadCopy.expiryNote).toMatch(/does not erase a copy/);
	});

	it('QoreChain is the only chain name and appears only where the page says something was recorded', () => {
		for (const [, text] of [...all(sendCopy), ...all(downloadCopy)]) {
			if (/chain/i.test(text)) expect(text).toMatch(/QoreChain/);
		}
	});
});
