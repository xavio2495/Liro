// The sealing engine that uses the real envelope code: files are encrypted into a v2 envelope, the link secret is
// derived (Argon2id for a passphrase), and the document is anchored through the room's relayer. What is a stand-in is
// what it talks to: the chain (`AnchorTarget`) and the gateway, both in memory while the deployment is pending.
//
// A link send is signed by a fresh one-time key (an anonymous drop: the room has ANON_DROP and only relayers anchor). A
// "send to people" needs the sender's own signing key, which lives in the local signer and never in a page: that path is
// not wired here and throws `PeopleNeedSigner`.
import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { type GatewayClient, toBase64Url } from '@liro/gateway-client';
import type { Bytes } from '../chain/views.ts';
import { deriveLinkSecretOffThread } from '../crypto/argon.ts';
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

const STEP = 4 * 1024 * 1024;
const sidecarIds = (ctx: RecordContext): string[] =>
	ctx.blobList
		? ctx.blobList.filter((b) => b.role === 'sidecar').map((b) => b.blobId)
		: ctx.blobIds.sidecar
			? [ctx.blobIds.sidecar]
			: [];
const concatChunks = (chunks: Uint8Array[]): Uint8Array => {
	const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
	let o = 0;
	for (const c of chunks) {
		out.set(c, o);
		o += c.length;
	}
	return out;
};
/** A file's bytes in pieces: its own stream when it has one, else it is read once and cut up. */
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

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** Where a finished document is anchored. The fake chain implements it; the real one goes through the gas sponsor. */
export interface AnchorTarget {
	anchor(
		sender: Bytes,
		op: {
			roomId: Bytes;
			docId: Bytes;
			epoch: bigint;
			manifestHash: Bytes;
			prevManifestHash: Bytes;
			formatVersion: number;
		}
	): void;
	readonly time: bigint;
	readonly height: bigint;
	/** The recorded anchor of a document, or null: lets a second attempt see that the first already succeeded. */
	recordOf?(
		roomId: Bytes,
		docId: Bytes
	): Promise<{ manifestHash: Bytes; anchoredAt: bigint; anchoredBlock: bigint } | null>;
}

export class PeopleNeedSigner extends Error {
	constructor() {
		super('sending to people needs the local signer');
		this.name = 'PeopleNeedSigner';
	}
}

export interface RealEngineDeps {
	chain: AnchorTarget;
	gateway: GatewayClient;
	/** The room the drop goes to and the relayer account that anchors for it. */
	room: { ctx: v2.RoomContext; relayer20: Bytes };
	/** Argon2id parameters for a passphrase link. The production profile unless a test passes a small one. */
	argon2?: { mKiB: number; t: number; p: number };
	/** Derives a link secret; tests inject the small test profile. */
	deriveSecret?: (i: Parameters<typeof v2.deriveLinkSecret>[0]) => Promise<Uint8Array> | Uint8Array;
	now?: () => number;
}

export const DEFAULT_ARGON2 = { mKiB: 64 * 1024, t: 3, p: 1 } as const;

export function realEngine(deps: RealEngineDeps): SendEngine {
	const now = deps.now ?? (() => Math.floor(Date.now() / 1000));
	const derive = deps.deriveSecret ?? deriveLinkSecretOffThread;
	return {
		needsRecord: true,
		async seal(
			req: SendRequest,
			signal?: AbortSignal,
			spool: BlobSpool = memorySpool()
		): Promise<SealedTransfer> {
			if (req.mode === 'people') throw new PeopleNeedSigner();
			const aborted = () => {
				if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			};
			aborted();
			const files = req.files.map((f) => ({
				name: f.name,
				mime: f.type || 'application/octet-stream',
				mtime: BigInt(f.modified ?? now()),
				size: BigInt(f.size),
				stream: pieces(f)
			}));
			const bundle = {
				title: files.length === 1 ? (files[0] as { name: string }).name : `${files.length} files`,
				message: req.message ?? '',
				files
			};

			const linkKey = rnd(32);
			const expiresAt = BigInt(now() + req.ttlDays * 86_400);
			let link: v2.LinkSpec;
			if (req.passphrase) {
				// a password link: the address carries no key, so it can be sent by email without any secret in it; the
				// generated passphrase (about 77 bits) behind Argon2id is what protects it
				const params = { ...(deps.argon2 ?? DEFAULT_ARGON2), salt: rnd(16) };
				const secret = await derive({
					mode: v2.LINK_MODE.password,
					password: v2.passwordBytes(req.passphrase),
					params
				});
				link = { mode: v2.LINK_MODE.password, secret, expiresAt, argon2: params };
			} else {
				link = { mode: v2.LINK_MODE.key, secret: linkKey, expiresAt };
			}
			aborted();

			const keys = mldsa87.keygen();
			// previews of the files that have one (images), at most 63 so the file index still fits
			const thumbnails: Array<{ index: number; thumb: v2.Thumb }> = [];
			for (let k = 0; k < req.files.length && thumbnails.length < 63; k++) {
				const f = req.files[k] as PickedFile;
				if (!f.preview) continue;
				try {
					const thumb = await f.preview();
					if (thumb) thumbnails.push({ index: k, thumb });
				} catch {
					/* a preview is a courtesy: no preview for this file */
				}
				aborted();
			}
			// the body is written to the spool one chunk at a time: a large file is never held whole
			const bodyOut = spool.create('body');
			const sealed = await v2.sealDocumentV2Streaming({
				ctx: deps.room.ctx,
				signer: { ref: { kind: 3, publicKey: keys.publicKey }, secretKey: keys.secretKey },
				privacy: 1,
				bundle,
				recipients: [],
				links: [link],
				bodyUris: [],
				// a small encrypted file list, so the download page can show names before it fetches the body
				fileIndex: true,
				thumbnails,
				onBodyChunk: async (ct) => {
					aborted();
					await bodyOut.append(ct);
				}
			});
			aborted();

			const linkRec = sealed.manifest.links[0] as { linkId: Uint8Array };
			const body = bodyOut.finish();
			const docId = hex(sealed.docId);
			return {
				// everything `record` needs travels with the sealed send, so it survives a closed tab
				record: {
					roomId: hex(deps.room.ctx.roomId),
					manifestHash: hex(sealed.manifestHash),
					epoch: Number(sealed.manifest.epoch),
					sizePadded: body.size
				},
				blobs: [
					body,
					memoryBlob('envelope', sealed.envelopeBytes),
					// sidecars in manifest order: previews by file index, then the file index
					...(sealed.thumbBlobs ?? []).map((t) => memoryBlob('sidecar', concatChunks(t.chunks))),
					...(sealed.fileIndexBlob
						? [memoryBlob('sidecar', concatChunks(sealed.fileIndexBlob.chunks))]
						: [])
				],
				fetchToken: sealed.secrets.linkFetchTokens[0] as Uint8Array,
				deleteToken: rnd(32),
				watchToken: rnd(32),
				docId,
				fragment: req.passphrase
					? `#l=${toBase64Url(linkRec.linkId)}`
					: `#l=${toBase64Url(linkRec.linkId)}&k=${toBase64Url(linkKey)}`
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
			const p = {
				roomId: v2.fromHex(String(r.roomId)),
				manifestHash: v2.fromHex(String(r.manifestHash)),
				docId: v2.fromHex(sealed.docId),
				epoch: BigInt(r.epoch as number),
				sizePadded: Number(r.sizePadded)
			};
			// the service indexes the document by id, so a reader can find the envelope and the body
			await deps.gateway.registerDoc(sealed.docId, ctx.uploadCap, {
				roomId: hex(p.roomId),
				epoch: Number(p.epoch),
				manifestHash: hex(p.manifestHash),
				envelopeBlobId: ctx.blobIds.envelope as string,
				bodyBlobId: ctx.blobIds.body as string,
				...(sidecarIds(ctx).length ? { sidecars: sidecarIds(ctx) } : {}),
				sizePadded: p.sizePadded
			});
			try {
				deps.chain.anchor(deps.room.relayer20, {
					roomId: p.roomId,
					docId: p.docId,
					epoch: p.epoch,
					manifestHash: p.manifestHash,
					prevManifestHash: new Uint8Array(32),
					formatVersion: 2
				});
			} catch (e) {
				// the same send finished from another tab (or an earlier attempt landed): the chain already holds exactly this
				// document, which is a success, not a failure. Anything else is a real error.
				const known = await deps.chain.recordOf?.(p.roomId, p.docId);
				if (!known || !v2.equalCt(known.manifestHash, p.manifestHash)) throw e;
				return { recordedAt: Number(known.anchoredAt), block: Number(known.anchoredBlock) };
			}
			return { recordedAt: Number(deps.chain.time), block: Number(deps.chain.height) };
		}
	};
}
