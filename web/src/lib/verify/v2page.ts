// What the Verify page does for a version-2 file, without the page: tell the file kinds apart, read a `.liro` container
// without loading it (its body is only hashed, chunk by chunk), and run the public checks. Older (version 1) files go
// through the legacy path in room/verify-run.ts.
import { v2 } from '@liro/envelope';
import type { PlainVerdict } from '../room/verify-run.ts';

export type DropKind = 'pack' | 'envelope' | 'other';

const MAGIC_PACK = new TextEncoder().encode('LIROPACK');
const MAGIC_ENV = new TextEncoder().encode('LIRO');

/** By the first bytes only: a `.liro` container, a version-2 envelope, or anything else (the legacy path decides). */
export async function sniff(file: Blob): Promise<DropKind> {
	const head = new Uint8Array(await file.slice(0, 9).arrayBuffer());
	if (head.length >= 8 && MAGIC_PACK.every((b, i) => head[i] === b)) return 'pack';
	if (head.length >= 5 && MAGIC_ENV.every((b, i) => head[i] === b) && head[4] === 2)
		return 'envelope';
	return 'other';
}

export interface V2Drop {
	name: string;
	envelope: Uint8Array;
	bodyDigest?: v2.BodyDigest;
	rosterPlain?: Uint8Array;
	hint?: v2.ProfileHint;
}

const sourceOf = (b: Blob): v2.PackSource => ({
	size: b.size,
	read: async (s, e) => new Uint8Array(await b.slice(s, e).arrayBuffer())
});

/** Reads one dropped file: a pack (its body is hashed in a stream) or a bare envelope. Throws a `V2Error` if it is malformed. */
export async function readV2Drop(file: File, kind: Exclude<DropKind, 'other'>): Promise<V2Drop> {
	if (kind === 'envelope') {
		return { name: file.name, envelope: new Uint8Array(await file.arrayBuffer()) };
	}
	const src = sourceOf(file);
	const { pack, body } = await v2.readPackStreaming(src);
	const out: V2Drop = { name: file.name, envelope: pack.envelope };
	if (body)
		out.bodyDigest = await v2.digestBody(
			(s, e) => src.read(body.start + s, body.start + e),
			body.length
		);
	if (pack.hint) {
		try {
			out.hint = v2.decodeHint(pack.hint);
		} catch {
			/* the hint is untrusted and optional: a bad one is ignored */
		}
	}
	// a clear roster rides in the container as its plain bytes; a sealed one is not checked here (it needs a member's key)
	if (pack.roster) out.rosterPlain = pack.roster;
	return out;
}

export interface VerifyContextV2 {
	reader: v2.ChainReaderV2;
	keys: v2.SignerKeysV2;
	expected: { chainId: string; evmChainId: number; appId: string; purpose: string };
	contract: {
		address: Uint8Array;
		codeHash: string | null;
		pinnedCodeHashes: readonly string[];
		codeHashError?: string;
	};
}

export interface V2Result {
	report: v2.VerifyReportV2;
	signer: string | null;
	docId: Uint8Array;
	hintIgnored: boolean;
}

/** Runs the public checks. The document key comes from the container's hint when it has one, else from the manifest itself. */
export async function runV2(d: V2Drop, ctx: VerifyContextV2): Promise<V2Result> {
	const env = v2.decodeEnvelopeV2(d.envelope);
	const m = v2.decodeManifest(env.manifestBytes);
	const mh = v2.manifestHashOfBytes(env.manifestBytes);
	const fromManifest = m.epoch === 0n ? v2.docIdEpoch0(m.roomId, mh) : m.docIdField;
	const docId = d.hint?.docId ?? fromManifest;
	const report = await v2.verifyV2({
		envelopeBytes: d.envelope,
		docId,
		reader: ctx.reader,
		keys: ctx.keys,
		contract: ctx.contract,
		expected: ctx.expected,
		...(d.bodyDigest ? { bodyDigest: d.bodyDigest } : {}),
		...(d.rosterPlain ? { rosterPlain: d.rosterPlain } : {})
	});
	return {
		report,
		signer: m.signer.kind === 3 ? null : m.signer.account,
		docId,
		hintIgnored: d.hint !== undefined && !v2.equalCt(d.hint.docId, fromManifest) && m.epoch === 0n
	};
}

const detail = (r: v2.VerifyReportV2, id: string) => r.checks.find((c) => c.id === id);

/** The verdict in plain words. It says what was and was not looked at, and never calls a partial check "authentic". */
export function plainVerdictV2(res: V2Result): PlainVerdict {
	const r = res.report;
	if (r.ok) {
		const who = res.signer
			? `signed by ${res.signer}`
			: 'signed with a one-time sender key (the sender chose not to be named)';
		const lines = [
			`This document was ${who} and is recorded on QoreChain${r.epoch !== undefined ? ` (version ${r.epoch})` : ''}. The record on the chain and the signed document agree.`
		];
		if (!r.isCurrent)
			lines.push('A newer version of this document has been recorded: this is an older one.');
		lines.push(
			r.unchecked.includes('body')
				? 'You did not add the encrypted file itself, so its contents were not compared with the record.'
				: 'The encrypted file is exactly the one that was signed.'
		);
		const cards = detail(r, 'cards');
		if (cards && cards.status !== 'pass') lines.push(`Who it was sent to: ${cards.detail}.`);
		return { cls: 'pass', headline: 'Authentic', lines };
	}
	if (r.partial) {
		const skipped = r.checks.filter((c) => c.status === 'skip').map((c) => c.title);
		return {
			cls: 'skip',
			headline: 'Could not finish checking',
			lines: [
				'Nothing was found wrong, but some checks could not be completed, most often because the network was unreachable or the sender’s rights could not be read.',
				...(skipped.length ? [`Not checked: ${skipped.join('; ')}.`] : []),
				'Do not rely on this document yet. Try again in a moment.'
			]
		};
	}
	const failed = r.checks.filter((c) => c.status === 'fail');
	return {
		cls: 'fail',
		headline: 'Not verified',
		lines: [
			'Do not trust this document: it did not pass the checks.',
			...(failed.length ? [`What failed: ${failed.map((c) => c.title).join('; ')}.`] : [])
		]
	};
}
