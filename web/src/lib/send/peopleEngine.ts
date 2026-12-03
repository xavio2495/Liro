// Sending to people through the local signer (SPEC-BRIDGE §6.4 to §6.6): the signer keeps the document key and the sender's
// signing key; the page encrypts the files with the key schedules it is given, the signer builds and signs the manifest (the
// person confirms it at the terminal), and the signer anchors it (confirmed again). The page checks the signer's answers
// against what it encrypted (documents.ts) and confirms the anchor on the chain itself before it says "recorded".
import { v2 } from '@liro/envelope';
import { type GatewayClient } from '@liro/gateway-client';
import { sendErrors } from '../copy/strings.ts';
import { anchorManifests } from '../bridge/removal.ts';
import { type BridgeClient, BridgeError } from '../bridge/client.ts';
import { sealBegin, sealFinish } from '../bridge/documents.ts';
import type { RoomsViews } from '../chain/views.ts';
import {
	type BlobSpool,
	memoryBlob,
	memorySpool,
	type PickedFile,
	type RecordContext,
	type Recorded,
	type SealedTransfer,
	type SendEngine,
	type SendRequest
} from './engine.ts';
import { sealedPeople } from './sealedFor.ts';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const STEP = 4 * 1024 * 1024;
const concat = (chunks: Uint8Array[]): Uint8Array => {
	const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
	let o = 0;
	for (const c of chunks) {
		out.set(c, o);
		o += c.length;
	}
	return out;
};
function pieces(f: PickedFile): () => AsyncIterable<Uint8Array> {
	if (f.stream) return f.stream;
	const read = f.read;
	if (!read) throw new Error('a file could not be read');
	return async function* () {
		const all = await read();
		for (let o = 0; o < all.length; o += STEP)
			yield all.subarray(o, Math.min(all.length, o + STEP));
	};
}

export interface PeopleEngineDeps {
	/** A paired bridge session. */
	bridge: BridgeClient;
	room: Uint8Array;
	/** The recipients' cards (card v2 bytes, from the directory or files); the signer verifies each against the chain. */
	recipients: Uint8Array[];
	gateway: GatewayClient;
	/** The chain the page reads, to confirm what the signer says it anchored. */
	views: Pick<RoomsViews, 'getDocument'>;
	/** Called before each step that waits for the person at the signer's terminal. */
	onWaiting?: (step: 'seal' | 'anchor') => void;
	sleep?: (ms: number) => Promise<void>;
	pollMs?: number;
	maxPolls?: number;
}

// Refusals the signer, or this page, can only give before anything is broadcast. Any other failure of the anchor request (a
// lost answer, a node that cannot be reached, a refusal the signer can also give after a first attempt) leaves that open.
const BEFORE_ANY_SEND = new Set([
	'NOT_PAIRED',
	'BAD_PARAMS',
	'CONFIRM_REFUSED',
	'CONFIRM_TIMEOUT',
	'NOT_SIGNED_HERE',
	'NOT_CONFIGURED',
	'SEND_NOT_ALLOWED',
	'RATE_LIMITED'
]);

/** The signer publishes only what it signed in the present session: after a restart or another signer, it must seal again. */
export class SignerForgot extends Error {
	readonly sealAgain = true;
	readonly notSent = true;
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super(sendErrors.signerForgot);
		this.name = 'SignerForgot';
	}
}

/** Publishing would name people or a room other than the ones this send was sealed for. */
export class NotAsSealed extends Error {
	readonly notSent = true;
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super(sendErrors.notAsSealed);
		this.name = 'NotAsSealed';
	}
}

const sameSet = (a: readonly string[], b: readonly string[]) =>
	a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n');

/** Whether the chain holds exactly the version this send sealed. */
export async function sendOnChain(
	views: Pick<RoomsViews, 'getDocument'>,
	sealed: SealedTransfer
): Promise<boolean> {
	const r = sealed.record;
	if (!r) return false;
	const d = await views.getDocument(v2.fromHex(String(r.roomId)), v2.fromHex(sealed.docId));
	return (d.status & 0x0f) !== 0 && v2.equalCt(d.manifestHash, v2.fromHex(String(r.manifestHash)));
}

export class DifferentVersionRecorded extends Error {
	/** what is recorded is not this send, and this one can no longer be */
	readonly notSent = true;
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super('A different version was recorded for this document.');
		this.name = 'DifferentVersionRecorded';
	}
}
export class MemberVerifierMissing extends Error {
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super(
			'Your signer did not give the storage service what the people you send to need to download this. Update the signer and try again; nothing was sent.'
		);
		this.name = 'MemberVerifierMissing';
	}
}
export class NotConfirmed extends Error {
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super('The document was sent but is not confirmed on QoreChain yet. Try again in a moment.');
		this.name = 'NotConfirmed';
	}
}

export function peopleEngine(deps: PeopleEngineDeps): SendEngine {
	const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
	return {
		needsRecord: true,
		onChain: (sealed) => sendOnChain(deps.views, sealed),
		async seal(
			req: SendRequest,
			signal?: AbortSignal,
			spool: BlobSpool = memorySpool()
		): Promise<SealedTransfer> {
			const aborted = () => {
				if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			};
			if (req.mode !== 'people') throw new Error('this engine sends to people');
			if (deps.recipients.length === 0) throw new Error('choose at least one recipient');
			aborted();
			const begun = await sealBegin(deps.bridge, { room: deps.room, privacy: 1 });
			const files = req.files.map((f) => ({
				name: f.name,
				mime: f.type || 'application/octet-stream',
				mtime: BigInt(f.modified ?? Math.floor(Date.now() / 1000)),
				size: BigInt(f.size),
				stream: pieces(f)
			}));
			const bodyOut = spool.create('body');
			const sealed = await v2.sealBundleWithKeys({
				keys: begun.pageKeys.body,
				bodyCtx: begun.pageKeys.bodyCtx,
				bundle: {
					title: files.length === 1 ? (files[0] as { name: string }).name : `${files.length} files`,
					message: req.message ?? '',
					files
				},
				onBodyChunk: async (ct) => {
					aborted();
					await bodyOut.append(ct);
				}
			});
			aborted();
			const index = await v2.sealFileIndexWithKeys({
				keys: begun.pageKeys.fileIndex,
				bodyCtx: begun.pageKeys.bodyCtx,
				prefix: sealed.prefix
			});
			// previews of the files that have one (at most 63, so the file index still fits)
			const thumbs: Array<{
				index: number;
				sizePadded: number;
				root: Uint8Array;
				chunks: Uint8Array[];
			}> = [];
			for (let k = 0; k < req.files.length && thumbs.length < 63; k++) {
				const f = req.files[k] as PickedFile;
				if (!f.preview) continue;
				try {
					const thumb = await f.preview();
					if (!thumb) continue;
					const t = await v2.sealThumbWithKeys({
						keys: begun.pageKeys.thumbs[k] as v2.KeySchedule,
						bodyCtx: begun.pageKeys.bodyCtx,
						thumb
					});
					thumbs.push({ index: k, sizePadded: t.sizePadded, root: t.root, chunks: t.chunks });
				} catch {
					/* a preview is a courtesy */
				}
				aborted();
			}
			deps.onWaiting?.('seal');
			const done = await sealFinish(
				deps.bridge,
				{
					sealId: begun.sealId,
					begun,
					body: sealed.body,
					fileCount: sealed.fileCount,
					fileIndex: { sizePadded: index.sizePadded, root: index.root },
					...(thumbs.length
						? {
								thumbs: thumbs.map((t) => ({
									index: t.index,
									sizePadded: t.sizePadded,
									root: t.root
								}))
							}
						: {}),
					recipients: deps.recipients.map((card) => ({ card }))
				},
				{}
			);
			aborted();
			// the storage service grants a member only with the token's hash registered at upload, and the token comes from the
			// document key, which only the signer has: without the hash nobody could fetch this document, so it is not sent
			if (!done.memberFetchVerifier) throw new MemberVerifierMissing();
			const rb = done.rosterBlob;
			const body = bodyOut.finish();
			const docId = hex(done.docId);
			return {
				record: {
					roomId: hex(deps.room),
					manifestHash: hex(done.manifestHash),
					epoch: Number(done.epoch),
					sizePadded: body.size,
					// who it is sealed for, so a send finished later can show them and refuse to publish for any others
					sealedFor: JSON.stringify(
						deps.recipients.map((c) => {
							const card = v2.decodeCardV2(c);
							return [card.account, card.displayName];
						})
					)
				},
				blobs: [
					body,
					memoryBlob('envelope', done.envelope),
					...(rb ? [memoryBlob('roster', 'chunks' in rb ? concat(rb.chunks) : rb.plain)] : []),
					// sidecars in manifest order: previews by file index, then the file index
					...thumbs.map((t) => memoryBlob('sidecar', concat(t.chunks))),
					memoryBlob('sidecar', concat(index.chunks))
				],
				// a member's fetch token comes from the document key, which the page never has: the signer's verifier is used
				fetchToken: new Uint8Array(32),
				fetchVerifier: done.memberFetchVerifier,
				deleteToken: rnd(32),
				watchToken: rnd(32),
				docId,
				fragment: ''
			};
		},

		async record(
			sealed: SealedTransfer,
			signal?: AbortSignal,
			ctx?: RecordContext
		): Promise<Recorded> {
			if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			const r = sealed.record;
			if (!r || !ctx?.uploadCap) throw new Error('nothing to record');
			const room = v2.fromHex(String(r.roomId));
			const manifestHash = v2.fromHex(String(r.manifestHash));
			const docId = v2.fromHex(sealed.docId);
			const sidecars = ctx.blobList
				? ctx.blobList.filter((b) => b.role === 'sidecar').map((b) => b.blobId)
				: [];
			// the gateway indexes the document by id and keeps it unanchored until the chain matches
			await deps.gateway.registerDoc(sealed.docId, ctx.uploadCap, {
				roomId: hex(room),
				epoch: Number(r.epoch),
				manifestHash: hex(manifestHash),
				envelopeBlobId: ctx.blobIds.envelope as string,
				...(ctx.blobIds.roster ? { rosterBlobId: ctx.blobIds.roster } : {}),
				bodyBlobId: ctx.blobIds.body as string,
				...(sidecars.length ? { sidecars } : {}),
				sizePadded: Number(r.sizePadded)
			});
			const read = async () => {
				const d = await deps.views.getDocument(room, docId);
				if ((d.status & 0x0f) === 0) return null;
				return d;
			};
			const check = (d: Awaited<ReturnType<typeof read>>): Recorded | null => {
				if (!d) return null;
				if (!v2.equalCt(d.manifestHash, manifestHash)) throw new DifferentVersionRecorded();
				return { recordedAt: Number(d.anchoredAt), block: Number(d.anchoredBlock) };
			};
			// a retry after a closed tab or a lost answer: the chain may already hold exactly this document
			const already = check(await read());
			if (already) return already;
			// what the screen has set up must be what was sealed: nothing is published for people the person cannot see there
			const sealedFor = sealedPeople(sealed)?.map(([account]) => account) ?? ctx.recipients;
			const setUp = deps.recipients.map((c) => v2.decodeCardV2(c).account);
			if (!v2.equalCt(room, deps.room) || (sealedFor && !sameSet(sealedFor, setUp)))
				throw new NotAsSealed();
			deps.onWaiting?.('anchor');
			if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			await ctx.publishing?.();
			if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			let a: Awaited<ReturnType<typeof anchorManifests>>;
			try {
				a = await anchorManifests(deps.bridge, [manifestHash]);
			} catch (e) {
				if (!(e instanceof BridgeError) || !BEFORE_ANY_SEND.has(e.code)) throw e;
				if (e.code === 'NOT_SIGNED_HERE') throw new SignerForgot();
				throw Object.assign(e, { notSent: true });
			}
			if (a.anchoredMatches === false) throw new DifferentVersionRecorded();
			const polls = deps.maxPolls ?? 10;
			for (let n = 0; n < polls; n++) {
				const got = check(await read());
				if (got) return got;
				await sleep(deps.pollMs ?? 3000);
			}
			throw new NotConfirmed();
		}
	};
}
