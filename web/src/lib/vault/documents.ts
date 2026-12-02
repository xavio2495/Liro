// Opening a document through the passkey vault. The vault verifies the document against the chain with its own reads and asks the
// person in its own window; what comes back is checked here exactly as the signer's answer is: it must name the body context and
// commitment of THIS envelope, carry a key for every stream the manifest lists, and place the member in the signed tree.
import { v2 } from '@liro/envelope';
import { bodyCtxOf, type UnwrapResult } from '../bridge/documents.ts';
import { type VaultClient, VaultClientError } from './client.ts';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const wrong = (what: string) =>
	new VaultClientError(
		'BAD_ANSWER',
		`The vault’s answer was not as expected: ${what}. Nothing was opened.`
	);
const bytes = (v: unknown, n: number, what: string): Uint8Array => {
	if (!(v instanceof Uint8Array) || v.length !== n) throw wrong(what);
	return v;
};
const schedule = (w: unknown, what: string): v2.KeySchedule => {
	const o = w as { encKey?: unknown; noncePrefix?: unknown } | undefined;
	if (!o || typeof o !== 'object') throw wrong(`no ${what} key`);
	return {
		encKey: bytes(o.encKey, 32, `${what} key`),
		noncePrefix: bytes(o.noncePrefix, 7, `${what} nonce`)
	};
};

export async function vaultUnwrap(
	c: Pick<VaultClient, 'request'>,
	i: { docId: Uint8Array; envelope: Uint8Array },
	o: { onWaiting?: () => void } = {}
): Promise<UnwrapResult> {
	const m = v2.decodeManifest(v2.decodeEnvelopeV2(i.envelope).manifestBytes);
	o.onWaiting?.();
	const r = await c.request<{
		keys?: {
			body?: unknown;
			fileIndex?: unknown;
			thumbs?: Record<string, unknown>;
			roster?: unknown;
			memberFetchToken?: unknown;
		};
		bodyCtx?: unknown;
		bodyCommit?: unknown;
		memberLeaf?: unknown;
		verified?: UnwrapResult['verified'];
	}>({ type: 'open', docId: hex(i.docId), envelope: i.envelope });
	const bodyCtx = bytes(r?.bodyCtx, 32, 'body context');
	const bodyCommit = bytes(r.bodyCommit, 32, 'key commitment');
	if (!v2.equalCt(bodyCtx, bodyCtxOf(m)) || !v2.equalCt(bodyCommit, m.bodyCommit))
		throw wrong('it opened a different document than the one asked for');
	const k = r.keys;
	if (!k) throw wrong('no keys');
	const keys: v2.PageKeys = { body: schedule(k.body, 'body'), thumbs: {} };
	if (m.sidecars.some((s) => s.kind === 3)) keys.fileIndex = schedule(k.fileIndex, 'file index');
	for (const s of m.sidecars)
		if (s.kind === 2) keys.thumbs[s.index] = schedule(k.thumbs?.[s.index], 'preview');
	if (m.roster.kind === 2) keys.roster = schedule(k.roster, 'roster');
	if (k.memberFetchToken !== undefined)
		keys.memberFetchToken = bytes(k.memberFetchToken, 32, 'member fetch token');
	const memberLeaf =
		r.memberLeaf === undefined ? undefined : bytes(r.memberLeaf, 32, 'member leaf');
	if (memberLeaf && !m.leaves.some((l) => v2.equalCt(l, memberLeaf)))
		throw wrong('it named a place in the document that the document does not have');
	const verified = r.verified;
	if (!verified || typeof verified.passed !== 'number' || !Array.isArray(verified.notChecked))
		throw wrong('no record of what it checked');
	return { keys, ...(memberLeaf ? { memberLeaf } : {}), bodyCtx, bodyCommit, verified };
}
