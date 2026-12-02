// Signing a receipt with the vault's device key (SPEC-VAULT §6): "this device fetched or opened this document". The vault shows
// the person what it will sign, signs only after approval (one passkey tap), and bounds the time against its own clock so a page
// cannot have it sign a receipt dated far in the past or the future.
import { v2 } from '@liro/envelope';
import type { Vault } from './vault.ts';

export class ReceiptError extends Error {
	constructor(
		readonly code: 'BAD_REQUEST' | 'TOO_OLD' | 'IN_THE_FUTURE',
		message: string
	) {
		super(message);
		this.name = 'ReceiptError';
	}
}

export interface ReceiptRequest {
	roomId: Uint8Array;
	docId: Uint8Array;
	contentId: Uint8Array;
	kind: 1 | 2;
	/** unix seconds */
	ts: bigint;
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const KIND_WORDS: Record<number, string> = { 1: 'fetched', 2: 'opened' };

/** Refuses what could not be a receipt, and what is dated outside the vault's own bounds. */
export function checkReceiptRequest(r: ReceiptRequest, now: number): void {
	try {
		v2.validateReceiptBody({ ...r, deviceCardHash: new Uint8Array(32) });
	} catch {
		throw new ReceiptError('BAD_REQUEST', 'that is not a receipt this vault can sign');
	}
	const n = BigInt(now);
	if (r.ts + v2.MAX_RECEIPT_AGE_SECONDS < n)
		throw new ReceiptError('TOO_OLD', 'that receipt is dated more than 7 days ago');
	if (r.ts > n + v2.MAX_RECEIPT_FUTURE_SECONDS)
		throw new ReceiptError('IN_THE_FUTURE', 'that receipt is dated in the future');
}

/** The lines the person approves, from the request only after it passed the checks above. */
export function describeReceipt(r: ReceiptRequest, account: string, now: number): string[] {
	checkReceiptRequest(r, now);
	return [
		`account       ${account}`,
		`room          ${hex(r.roomId)}`,
		`document      ${hex(r.docId).slice(0, 8)}  (full id ${hex(r.docId)})`,
		`you           ${KIND_WORDS[r.kind]} this document`,
		`at            ${new Date(Number(r.ts) * 1000).toISOString()}`,
		'this signs a statement that this device did that; it does not open anything'
	];
}

export interface SignedReceipt {
	receipt: Uint8Array;
	/** the device card and the account-signed list that names it: a verifier needs both with the receipt */
	deviceCard: Uint8Array;
	deviceList: Uint8Array;
}

/** After approval: one passkey tap, then the signature. The key is wiped when this returns or throws. */
export async function signApproved(
	vault: Vault,
	r: ReceiptRequest,
	now: number
): Promise<SignedReceipt> {
	checkReceiptRequest(r, now);
	return vault.withSecrets(async (s) => {
		const signed = v2.signReceipt(s.deviceSecretKey, {
			...r,
			deviceCardHash: v2.deviceCardHash(s.deviceCard)
		});
		return {
			receipt: v2.encodeReceipt(signed),
			deviceCard: Uint8Array.from(s.deviceCard),
			deviceList: Uint8Array.from(s.deviceList)
		};
	});
}
