// Opening and sealing documents through the local signer (SPEC-BRIDGE §6.5): the signer keeps the document key, and the page
// works with key schedules for exactly one document. Each call checks what it can of the bridge's answer against the public
// envelope: a signer that returns something other than what was asked is caught here, not trusted.
import { v2 } from '@liro/envelope';
import { BridgeClient, CONFIRM_MS, NotYourBridge } from './client.ts';
import { b64u, equalCt, unb64u } from './crypto.ts';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bad = (m: string) => new NotYourBridge(m);

type WireSchedule = { encKey: string; noncePrefix: string };
const schedule = (w: unknown, what: string): v2.KeySchedule => {
	const o = w as WireSchedule | undefined;
	if (!o || typeof o !== 'object') throw bad(`the signer sent no ${what} key`);
	try {
		return { encKey: unb64u(o.encKey, 32), noncePrefix: unb64u(o.noncePrefix, 7) };
	} catch {
		throw bad(`the signer sent a malformed ${what} key`);
	}
};

export interface UnwrapResult {
	keys: v2.PageKeys;
	/** The member's own leaf in the manifest's member tree (the storage service asks for it); checked to be one of the manifest's leaves. */
	memberLeaf?: Uint8Array;
	/** The body context the streams are bound to, checked against the envelope. */
	bodyCtx: Uint8Array;
	/** Checked by the signer against the document key; the page can only see it equals the signed manifest's. */
	bodyCommit: Uint8Array;
	verified: {
		epoch: string;
		isCurrent: boolean;
		passed: number;
		notChecked: string[];
		notes: string[];
	};
}

/** The body context a manifest implies (public inputs only). */
export const bodyCtxOf = (m: v2.ManifestV2) =>
	v2.bodyCtx({
		chainId: m.chainId,
		evmChainId: Number(m.evmChainId),
		contract: m.contract,
		roomId: m.roomId,
		docNonce: m.docNonce,
		contentId: m.body.contentId,
		bodyAuthor: m.body.bodyAuthor,
		appId: m.appId,
		purpose: m.purpose
	});

/**
 * Asks the signer for the keys to open one document. The person confirms at the signer's terminal (up to two minutes). The
 * answer must name the body context and commitment of THIS envelope, and carry a key for every stream the manifest lists.
 */
export async function unwrapDocument(
	c: BridgeClient,
	i: { docId: Uint8Array; envelope: Uint8Array },
	o: { onWaiting?: () => void } = {}
): Promise<UnwrapResult> {
	const env = v2.decodeEnvelopeV2(i.envelope);
	const m = v2.decodeManifest(env.manifestBytes);
	o.onWaiting?.();
	const r = await c.callRaw<{
		sealed: string;
		bodyCtx: string;
		bodyCommit: string;
		memberLeaf?: unknown;
		verified: UnwrapResult['verified'];
	}>(
		'/v2/open/unwrap',
		{ docId: hex(i.docId), envelope: b64u(i.envelope) },
		{ timeoutMs: CONFIRM_MS }
	);
	const bodyCtx = unb64u(r.result.bodyCtx, 32);
	const bodyCommit = unb64u(r.result.bodyCommit, 32);
	if (!equalCt(bodyCtx, bodyCtxOf(m)) || !equalCt(bodyCommit, m.bodyCommit))
		throw bad('the signer opened a different document than the one asked for');
	const plain = (await c.openSealed(r.result.sealed, r)) as {
		body?: unknown;
		fileIndex?: unknown;
		thumbs?: Record<string, unknown>;
		roster?: unknown;
		memberFetchToken?: unknown;
	};
	const keys: v2.PageKeys = { body: schedule(plain.body, 'body'), thumbs: {} };
	if (m.sidecars.some((s) => s.kind === 3))
		keys.fileIndex = schedule(plain.fileIndex, 'file index');
	for (const s of m.sidecars)
		if (s.kind === 2) keys.thumbs[s.index] = schedule(plain.thumbs?.[String(s.index)], 'preview');
	if (m.roster.kind === 2) keys.roster = schedule(plain.roster, 'roster');
	// what the page presents to the storage service to mint a download as this member (the service holds only its hash)
	if (plain.memberFetchToken !== undefined) {
		try {
			keys.memberFetchToken = unb64u(plain.memberFetchToken as string, 32);
		} catch {
			throw bad('the signer sent a malformed member fetch token');
		}
	}
	let memberLeaf: Uint8Array | undefined;
	const ml = r.result.memberLeaf;
	if (ml !== undefined) {
		if (typeof ml !== 'string' || !/^[0-9a-f]{64}$/.test(ml))
			throw bad('the signer sent a member leaf that is not 64 hex characters');
		memberLeaf = v2.fromHex(ml);
		// the leaf must be one the signed manifest lists: the signer cannot point the storage request anywhere else
		if (!m.leaves.some((l) => equalCt(l, memberLeaf as Uint8Array)))
			throw bad('the signer named a place in the document that the document does not have');
	}
	return {
		keys,
		...(memberLeaf ? { memberLeaf } : {}),
		bodyCtx,
		bodyCommit,
		verified: r.result.verified
	};
}

export interface SealBeginResult {
	sealId: string;
	pageKeys: v2.PageSealKeys;
}

/** Starts a seal in the signer: the page gets the key schedules to encrypt with, never the document key. No prompt. */
export async function sealBegin(
	c: BridgeClient,
	i: {
		room: Uint8Array;
		privacy: 0 | 1;
		prior?: {
			epoch: bigint;
			docId: Uint8Array;
			prevManifestHash: Uint8Array;
			docNonce: Uint8Array;
		};
	}
): Promise<SealBeginResult> {
	const r = await c.callRaw<{ sealId: string; bodyCtx: string; salt: string; sealed: string }>(
		'/v2/seal/begin',
		{
			room: hex(i.room),
			privacy: i.privacy,
			...(i.prior
				? {
						epoch: i.prior.epoch.toString(),
						docId: hex(i.prior.docId),
						prevManifestHash: hex(i.prior.prevManifestHash),
						docNonce: hex(i.prior.docNonce)
					}
				: {})
		}
	);
	const plain = (await c.openSealed(r.result.sealed, r)) as {
		body?: unknown;
		fileIndex?: unknown;
		thumbs?: Record<string, unknown>;
	};
	const thumbs: Record<number, v2.KeySchedule> = {};
	for (let k = 0; k < 63; k++) thumbs[k] = schedule(plain.thumbs?.[String(k)], 'preview');
	return {
		sealId: r.result.sealId,
		pageKeys: {
			bodyCtx: unb64u(r.result.bodyCtx, 32),
			salt: unb64u(r.result.salt, 16),
			body: schedule(plain.body, 'body'),
			fileIndex: schedule(plain.fileIndex, 'file index'),
			thumbs
		}
	};
}

export interface SealFinishInput {
	sealId: string;
	begun: SealBeginResult;
	/** From `sealBundleWithKeys` and the index and preview sealing the page did with the keys. */
	body: { chunkCount: number; sizePadded: number; root: Uint8Array; indexHash: Uint8Array };
	fileCount: number;
	fileIndex?: { sizePadded: number; root: Uint8Array };
	thumbs?: Array<{ index: number; sizePadded: number; root: Uint8Array }>;
	/** Card v2 bytes from the directory; the signer re-verifies each against the chain. */
	recipients: Array<{ card: Uint8Array; expiresAt?: bigint }>;
	bodyUris?: string[];
	rosterUris?: string[];
	sidecarUris?: string[];
}

export interface SealFinishResult {
	envelope: Uint8Array;
	manifestBytes: Uint8Array;
	manifest: v2.ManifestV2;
	manifestHash: Uint8Array;
	docId: Uint8Array;
	epoch: bigint;
	rosterBlob?: { chunks: Uint8Array[] } | { plain: Uint8Array };
	/** SHA-256 of the member fetch token (64 hex), derived by the signer from the document key; the gateway registers it. */
	memberFetchVerifier?: string;
	/** What re-wrapping the document later needs: keep them. */
	secrets: { roomTagKeys: Record<string, Uint8Array>; linkFetchTokens: Uint8Array[] };
}

/**
 * Has the signer build and sign the manifest (confirmed at its terminal). The page then checks that what came back is the
 * document it encrypted: the same body, previews and index, under the same context and salt, hashed as the manifest says.
 */
export async function sealFinish(
	c: BridgeClient,
	i: SealFinishInput,
	o: { onWaiting?: () => void } = {}
): Promise<SealFinishResult> {
	o.onWaiting?.();
	const wireDesc = (d: { sizePadded: number; root: Uint8Array }) => ({
		sizePadded: d.sizePadded,
		root: b64u(d.root)
	});
	const r = await c.callRaw<{
		manifest: string;
		manifestHash: string;
		envelope: string;
		docId: string;
		epoch: string;
		recipients: number;
		memberFetchVerifier?: unknown;
		rosterBlob?: { chunks: string[] } | { plain: string };
		sealed: string;
	}>(
		'/v2/seal/finish',
		{
			sealId: i.sealId,
			body: {
				chunkCount: i.body.chunkCount,
				sizePadded: i.body.sizePadded,
				root: b64u(i.body.root),
				indexHash: b64u(i.body.indexHash)
			},
			fileCount: i.fileCount,
			...(i.fileIndex ? { fileIndex: wireDesc(i.fileIndex) } : {}),
			...(i.thumbs?.length
				? { thumbs: i.thumbs.map((t) => ({ index: t.index, ...wireDesc(t) })) }
				: {}),
			recipients: i.recipients.map((x) => ({
				card: b64u(x.card),
				...(x.expiresAt !== undefined ? { expiresAt: x.expiresAt.toString() } : {})
			})),
			bodyUris: i.bodyUris ?? [],
			...(i.rosterUris?.length ? { rosterUris: i.rosterUris } : {}),
			...(i.sidecarUris?.length ? { sidecarUris: i.sidecarUris } : {})
		},
		{ timeoutMs: CONFIRM_MS }
	);
	const envelope = unb64u(r.result.envelope);
	const manifestBytes = unb64u(r.result.manifest);
	let manifest: v2.ManifestV2;
	try {
		const env = v2.decodeEnvelopeV2(envelope);
		if (!equalCt(env.manifestBytes, manifestBytes)) throw new Error('manifest differs');
		manifest = v2.decodeManifest(manifestBytes);
	} catch {
		throw bad('the signer returned an envelope that is not valid');
	}
	const manifestHash = v2.manifestHashOfBytes(manifestBytes);
	const docId = v2.fromHex(r.result.docId);
	const sc = manifest.sidecars;
	const want = [
		...(i.thumbs ?? []).map((t) => ({ kind: 2, ...t })).sort((a, b) => a.index - b.index),
		...(i.fileIndex ? [{ kind: 3, index: 0, ...i.fileIndex }] : [])
	];
	if (
		hex(manifestHash) !== r.result.manifestHash.toLowerCase() ||
		manifest.body.chunkCount !== i.body.chunkCount ||
		manifest.body.sizePadded !== BigInt(i.body.sizePadded) ||
		!equalCt(manifest.body.root, i.body.root) ||
		!equalCt(manifest.body.indexHash, i.body.indexHash) ||
		!equalCt(manifest.body.salt, i.begun.pageKeys.salt) ||
		!equalCt(bodyCtxOf(manifest), i.begun.pageKeys.bodyCtx) ||
		sc.length !== want.length ||
		want.some((w, k) => {
			const s = sc[k] as (typeof sc)[number];
			return (
				s.kind !== w.kind ||
				s.index !== w.index ||
				s.sizePadded !== BigInt(w.sizePadded) ||
				!equalCt(s.root, w.root)
			);
		}) ||
		(manifest.epoch === 0n && !equalCt(docId, v2.docIdEpoch0(manifest.roomId, manifestHash)))
	)
		throw bad('the signer returned a document that is not the one that was encrypted');
	const secrets = (await c.openSealed(r.result.sealed, r)) as {
		roomTagKeys?: Record<string, string>;
		linkFetchTokens?: string[];
	};
	const rb = r.result.rosterBlob;
	const mv = r.result.memberFetchVerifier;
	if (mv !== undefined && (typeof mv !== 'string' || !/^[0-9a-f]{64}$/.test(mv)))
		throw bad('the signer sent a member fetch verifier that is not 64 hex characters');
	return {
		envelope,
		manifestBytes,
		manifest,
		manifestHash,
		docId,
		epoch: manifest.epoch,
		...(mv ? { memberFetchVerifier: mv as string } : {}),
		...(rb
			? {
					rosterBlob:
						'chunks' in rb
							? { chunks: rb.chunks.map((x) => unb64u(x)) }
							: { plain: unb64u(rb.plain) }
				}
			: {}),
		secrets: {
			roomTagKeys: Object.fromEntries(
				Object.entries(secrets.roomTagKeys ?? {}).map(([a, k]) => [a, unb64u(k, 32)])
			),
			linkFetchTokens: (secrets.linkFetchTokens ?? []).map((t) => unb64u(t, 32))
		}
	};
}
