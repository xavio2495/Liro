// What the Verify page does, without the page: sort the dropped files, validate the card age, and run the public
// checks from @liro/envelope against the contract and the key registry. Plain functions, so they are tested without a
// browser and can move into a Web Worker as they are.
import {
	CARD_AGE,
	type ContractInfo,
	pinnedContractInfo,
	type KeyReader,
	type RoomReader,
	type VerifyReport,
	verifyEnvelopePublic
} from '@liro/envelope';
import type { RecipientCard } from '@qorechain/qoreseal';
import { makeClient, readCodeHash, roomReader } from './chain.ts';
import { CONFIG } from './config.ts';
import { planFiles } from './plan.ts';
import { restKeyReader } from './rest.ts';

export interface Dropped {
	envelope?: { name: string; bytes: Uint8Array };
	body?: { name: string; bytes: Uint8Array };
	cards: RecipientCard[];
	ignored: string[];
	errors: string[];
}

/** Sort dropped files by what they are (see planFiles) and read only the ones that will be used. */
export async function readDropped(list: readonly File[]): Promise<Dropped> {
	const plan = planFiles(list.map((f) => ({ name: f.name, size: f.size })));
	const out: Dropped = { cards: [], ignored: [...plan.ignored], errors: [...plan.errors] };
	if (plan.errors.length > 0) return out;
	const read = async (i: number) => new Uint8Array(await (list[i] as File).arrayBuffer());
	if (plan.envelope !== undefined) {
		out.envelope = { name: (list[plan.envelope] as File).name, bytes: await read(plan.envelope) };
	}
	if (plan.body !== undefined) {
		out.body = { name: (list[plan.body] as File).name, bytes: await read(plan.body) };
	}
	for (const i of plan.cards) {
		const name = (list[i] as File).name;
		try {
			const card = JSON.parse(new TextDecoder().decode(await read(i))) as RecipientCard;
			if (card?.version === 1 && typeof card.address === 'string') out.cards.push(card);
			else out.ignored.push(`${name} (not a recipient card)`);
		} catch {
			out.ignored.push(`${name} (not JSON)`);
		}
	}
	return out;
}

/** Days -> milliseconds for the card age limit: a whole or decimal number above 0 and at most the shared cap. */
export function parseMaxAgeDays(
	text: string
): { ok: true; ms: number; days: number } | { ok: false; error: string } {
	const t = text.trim();
	const maxDays = CARD_AGE.maxMs / 86_400_000;
	if (!/^\d+(\.\d+)?$/.test(t)) return { ok: false, error: 'Enter a number of days.' };
	const days = Number(t);
	if (!Number.isFinite(days) || days <= 0 || days > maxDays) {
		return { ok: false, error: `The card age limit must be above 0 and at most ${maxDays} days.` };
	}
	return { ok: true, ms: days * 86_400_000, days };
}

/** The contract identity this page checks: the pinned code hash, and the owner pin only for the default deployment. */
export function contractIdentity(
	contract: string,
	codeHash: string | null,
	codeHashError?: string
): ContractInfo {
	// the owner pin exists only for the default deployment; a build that pins another code hash says so here
	return {
		...pinnedContractInfo(contract, codeHash, codeHashError),
		pinnedCodeHash: CONFIG.codeHash
	};
}

export interface VerifyDeps {
	reader: RoomReader;
	keys: KeyReader;
	contract: ContractInfo;
	nowMs?: number;
}

export async function verifyDropped(
	dropped: Dropped,
	maxCardAgeMs: number,
	deps: VerifyDeps
): Promise<VerifyReport> {
	if (!dropped.envelope) throw new Error('no envelope file was dropped');
	return verifyEnvelopePublic({
		envelopeBytes: dropped.envelope.bytes,
		...(dropped.body ? { bodyBytes: dropped.body.bytes } : {}),
		cards: dropped.cards,
		reader: deps.reader,
		keys: deps.keys,
		contract: deps.contract,
		expected: { chainId: CONFIG.chainId, appId: CONFIG.appId, purpose: CONFIG.purpose },
		nowMs: deps.nowMs ?? Date.now(),
		maxCardAgeMs
	});
}

/** One line a person can read: what the verdict means, and what it did not check. */
export function verdictText(r: VerifyReport): {
	label: string;
	cls: 'pass' | 'skip' | 'fail';
	note: string;
} {
	if (r.ok) {
		const unchecked =
			r.unchecked.length > 0 ? ` (${r.unchecked.map((u) => `${u} not checked`).join(', ')})` : '';
		return {
			label: 'AUTHENTIC',
			cls: 'pass',
			note: `signed by the recorded uploader, anchored by the contract, for the member set it records${unchecked}`
		};
	}
	if (r.partial) {
		return {
			label: 'PARTIALLY VERIFIED',
			cls: 'skip',
			note: 'nothing failed, but a required check could not be completed; do not treat this as authentic'
		};
	}
	return {
		label: 'NOT VERIFIED',
		cls: 'fail',
		note: 'at least one public check failed, or a required one could not be completed'
	};
}

export interface Endpoints {
	evmRpc: string;
	rest: string;
	contract: string;
}

/**
 * The whole check, network included: read the contract's code hash (a failed read is a failed check, never an
 * abort), then verify. This is what runs inside the Web Worker, so hashing a large body never freezes the page.
 */
export async function runVerification(
	dropped: Dropped,
	maxCardAgeMs: number,
	at: Endpoints = CONFIG
): Promise<VerifyReport> {
	const client = makeClient(at.evmRpc);
	const contract = at.contract as `0x${string}`;
	let codeHash: `0x${string}` | null = null;
	let codeHashError: string | undefined;
	try {
		codeHash = await readCodeHash(client, contract);
	} catch (e) {
		codeHashError = (e instanceof Error ? e.message : String(e)).slice(0, 200);
	}
	return verifyDropped(dropped, maxCardAgeMs, {
		reader: roomReader(client, contract),
		keys: restKeyReader(at.rest),
		contract: contractIdentity(at.contract, codeHash, codeHashError)
	});
}

export interface PlainVerdict {
	cls: 'pass' | 'skip' | 'fail';
	/** One short headline: Authentic, Could not finish checking, Not verified. */
	headline: string;
	/** Sentences a person who has never heard of keys or hashes can act on. */
	lines: string[];
}

const detailOf = (r: VerifyReport, id: string) => r.checks.find((c) => c.id === id)?.detail;

/**
 * The verdict in plain language, for the default view. Names only what the checks actually found: the signer and
 * the document version come from the check details; what was not looked at (the encrypted file) is said, not hidden.
 * The full check list stays behind "Show proof".
 */
export function plainVerdict(r: VerifyReport): PlainVerdict {
	if (r.ok) {
		const signer = detailOf(r, 'uploader')?.match(/qor1[0-9a-z]+/)?.[0];
		const version = detailOf(r, 'epoch')?.match(/\d+/)?.[0];
		const lines = [
			`This document was signed by ${signer ?? 'the account recorded on QoreChain'} and is recorded on QoreChain${
				version !== undefined ? ` (version ${version})` : ''
			}. The record on the chain and the signed document agree.`
		];
		if (r.unchecked.includes('body')) {
			lines.push(
				'You did not add the encrypted file itself, so its contents were not compared with the record.'
			);
		} else {
			lines.push('The encrypted file is exactly the one that was signed.');
		}
		return { cls: 'pass', headline: 'Authentic', lines };
	}
	if (r.partial) {
		return {
			cls: 'skip',
			headline: 'Could not finish checking',
			lines: [
				'Nothing was found wrong, but one check could not be completed, most often because the network was unreachable.',
				'Do not rely on this document yet. Try again in a moment.'
			]
		};
	}
	const failed = r.checks.filter((c) => c.status === 'fail').map((c) => c.title);
	return {
		cls: 'fail',
		headline: 'Not verified',
		lines: [
			'Do not trust this document: it did not pass the checks.',
			...(failed.length > 0 ? [`What failed: ${failed.join('; ')}.`] : [])
		]
	};
}
