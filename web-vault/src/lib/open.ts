// Opening a document with the vault (SPEC-VAULT §5). The vault does not take the page's word for anything: it reads the chain
// itself and verifies the document in full BEFORE it asks the person, and the lines it shows come from the verified manifest and
// report, never from the request. Only after the person approves (a passkey tap) does it open the seed and derive the one
// document's keys, verifying again so what it returns is as fresh as the yes.
import { v2 } from '@liro/envelope';
import { sealKeysFromSeed } from '@qorechain/qoreseal';
import type { Vault } from './vault.ts';

/** What the vault needs to read the chain: the same context the page's verifier uses, built from the vault's own endpoints. */
export interface ChainCtx {
	reader: v2.ChainReaderV2;
	keys: v2.SignerKeysV2;
	contract: v2.VerifyInputV2['contract'];
	expected: v2.VerifyInputV2['expected'];
}

export class OpenError extends Error {
	constructor(
		readonly code: 'VERIFY_FAILED' | 'NOT_A_RECIPIENT' | 'NEWER_VERSION' | 'BAD_REQUEST',
		message: string
	) {
		super(message);
		this.name = 'OpenError';
	}
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const DOC_ID = /^[0-9a-f]{64}$/;

export interface OpenRequest {
	/** 64 hex characters */
	docId: string;
	envelope: Uint8Array;
}
export interface OpenPrompt {
	/** the words the person approves, derived from the verified manifest and report */
	lines: string[];
	passed: number;
	skipped: string[];
	isCurrent: boolean;
}

function describeSigner(ref: v2.ManifestV2['signer']): string {
	if (ref.kind === 1) return ref.account;
	if (ref.kind === 2) return `${ref.account} (through a device)`;
	return `an anonymous key ${hex(ref.publicKey).slice(0, 16)}`;
}

function request(r: OpenRequest): { docId: Uint8Array; envelope: Uint8Array } {
	if (!DOC_ID.test(r.docId))
		throw new OpenError('BAD_REQUEST', 'the document id is not 64 hex characters');
	if (!(r.envelope instanceof Uint8Array) || r.envelope.length === 0)
		throw new OpenError('BAD_REQUEST', 'the envelope is missing');
	return {
		docId: Uint8Array.from(r.docId.match(/../g) as string[], (h) => parseInt(h, 16)),
		envelope: r.envelope
	};
}

function mapError(err: unknown): never {
	if (v2.isV2Error(err)) {
		if (err.code === 'VERIFY_FAILED') {
			const failed = (err.detail as { failed?: string[] } | undefined)?.failed ?? [];
			throw new OpenError(
				'VERIFY_FAILED',
				`the document did not verify: ${failed.join(', ') || err.message}`
			);
		}
		if (err.code === 'MEMBER_BINDING_FAILED')
			throw new OpenError('NOT_A_RECIPIENT', 'this account is not a recipient of this document');
		throw new OpenError('VERIFY_FAILED', err.message);
	}
	throw err;
}

/**
 * Step 1, no passkey: the public checks against the chain. Throws if any fails; otherwise the lines to show. `account` is the
 * vault's own enrolled account (from its public record), never anything the page sent.
 */
export async function prepareOpen(
	ctx: ChainCtx,
	account: string,
	r: OpenRequest
): Promise<OpenPrompt> {
	const { docId, envelope } = request(r);
	let report: v2.VerifyReportV2;
	let manifest: v2.ManifestV2;
	try {
		report = await v2.verifyV2({ envelopeBytes: envelope, docId, ...ctx });
		const failed = report.checks.filter((c) => c.status === 'fail').map((c) => c.id);
		if (failed.length > 0) mapError(new v2.V2Error('VERIFY_FAILED', 'did not pass', { failed }));
		manifest = v2.decodeManifest(v2.decodeEnvelopeV2(envelope).manifestBytes);
	} catch (e) {
		return mapError(e);
	}
	const passed = report.checks.filter((c) => c.status === 'pass').length;
	const skipped = report.checks.filter((c) => c.status === 'skip').map((c) => c.id);
	return {
		passed,
		skipped,
		isCurrent: report.isCurrent,
		lines: [
			`account       ${account}`,
			`room          ${hex(manifest.roomId)}`,
			`document      ${r.docId.slice(0, 8)}  (full id ${r.docId}, version ${manifest.epoch})`,
			`written by    ${describeSigner(manifest.signer)}`,
			`checked       ${passed} checks passed${skipped.length > 0 ? `; NOT checked: ${skipped.join(', ')}` : ''}`,
			report.isCurrent
				? 'this is the current version'
				: '!! a NEWER version of this document exists on the chain',
			'this gives the page the key to decrypt this one document'
		]
	};
}

/** What the vault hands back for one document: the same fields as the signer's open answer, un-sealed (it is in the vault's own window). */
export interface OpenResult {
	keys: v2.PageKeys;
	bodyCtx: Uint8Array;
	bodyCommit: Uint8Array;
	memberLeaf: Uint8Array;
	/** what was checked, for the page to show: the same summary the signer's answer carries */
	verified: {
		epoch: string;
		isCurrent: boolean;
		passed: number;
		notChecked: string[];
		notes: string[];
	};
}

/**
 * Step 2, after the person approved: one passkey tap, then verify again and derive this one document's keys. The seed and the
 * generation's keys are wiped on every path. A newer version that appeared while the person was deciding is refused.
 */
export async function approveOpen(
	vault: Vault,
	ctx: ChainCtx,
	prompt: OpenPrompt,
	r: OpenRequest
): Promise<OpenResult> {
	const { docId, envelope } = request(r);
	return vault.withSecrets(async (s) => {
		const gen = sealKeysFromSeed(Uint8Array.from(s.sealSeed));
		try {
			let out: v2.UnwrappedForPage;
			try {
				out = await v2.unwrapForPage({
					envelopeBytes: envelope,
					docId,
					...ctx,
					address: s.account,
					generations: [gen]
				});
			} catch (e) {
				return mapError(e);
			}
			if (prompt.isCurrent && !out.report.isCurrent) {
				v2.wipePageKeys(out.keys);
				throw new OpenError(
					'NEWER_VERSION',
					'a newer version of this document appeared while you were deciding: ask again'
				);
			}
			return {
				keys: out.keys,
				bodyCtx: out.bodyCtx,
				bodyCommit: out.bodyCommit,
				memberLeaf: out.memberLeaf,
				verified: {
					epoch: String(out.manifest.epoch),
					isCurrent: out.report.isCurrent,
					passed: out.report.checks.filter((c) => c.status === 'pass').length,
					notChecked: out.report.checks.filter((c) => c.status === 'skip').map((c) => c.id),
					notes: [...out.report.notes]
				}
			};
		} finally {
			gen.mlkemSecretKey.fill(0);
			gen.x25519SecretKey?.fill(0);
		}
	});
}
