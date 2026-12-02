// The download page's source over the real envelope code: the public checks (`verifyV2`: pinned contract, signature, the
// signer's role at the anchor time, the chain's record), then, for a link holder, the unlock and the decrypted files. What
// it reads from (the chain reader, the gateway) is supplied, so the same code runs against the in-memory doubles now and
// the deployed contract later.
//
// `unlock` fetches and verifies the whole body (the file list and message live inside it, and every chunk and the Merkle
// root must verify before anything is shown or saved); `fetchFiles` then hands back what it already decrypted.
import { v2 } from '@liro/envelope';
import { fromBase64Url, GatewayError, type GatewayClient, toBase64Url } from '@liro/gateway-client';
import {
	type Contents,
	type DocSource,
	type DocView,
	type ProofRow,
	WrongPassword
} from './model.ts';
import { previewHeaderOk } from '../thumbs/header.ts';
import { unwrapDocument } from '../bridge/documents.ts';
import type { VaultClient } from '../vault/client.ts';
import { vaultUnwrap } from '../vault/documents.ts';
import type { BridgeClient } from '../bridge/client.ts';
import { deriveLinkSecretOffThread } from '../crypto/argon.ts';
import { memoryOutStore, type OutFile, type OutStore } from './outStore.ts';
import { ZipStream } from './zipStream.ts';

const CHUNK_WIRE = (1 << 20) + 16;

export interface RealSourceDeps {
	gateway: GatewayClient;
	reader: v2.ChainReaderV2;
	keys: v2.SignerKeysV2;
	expected: { chainId: string; evmChainId: number; appId: string; purpose: string };
	contract: { address: Uint8Array; codeHash: string | null; pinnedCodeHashes: readonly string[] };
	/** Derives a link secret; tests inject the small test profile. */
	/** Where decrypted files are written as they are checked (OPFS in a browser). Memory by default. */
	outStore?: () => Promise<OutStore>;
	deriveSecret?: (i: Parameters<typeof v2.deriveLinkSecret>[0]) => Promise<Uint8Array> | Uint8Array;
	now?: () => number;
	/**
	 * Documents the person is a MEMBER of (they have no link): opened through their passkey vault when its window is open, else
	 * through the paired signer. Either holds their key; the page never does.
	 */
	member?: { bridge(): BridgeClient | null; vault?(): Pick<VaultClient, 'request'> | null };
	/**
	 * The chain context, resolved at the moment of use (the live chain checks its contract and network first). When present it
	 * replaces `reader`, `keys`, `expected` and `contract`.
	 */
	resolve?: () => Promise<Pick<RealSourceDeps, 'reader' | 'keys' | 'expected' | 'contract'>>;
}

/** The person must connect their signer before this can be opened. */
export class MemberNeedsSigner extends Error {
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super(
			'Connect your signer to open this. It holds the key that opens documents shared with you.'
		);
		this.name = 'MemberNeedsSigner';
	}
}

/** The signer did not say which leaf of the member tree is the person's, so the storage service cannot be asked. */
export class MemberLeafMissing extends Error {
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super(
			'Your signer did not say which place in the document is yours, so the file cannot be fetched. Update the signer and try again.'
		);
		this.name = 'MemberLeafMissing';
	}
}

/** `#l=<linkId>&k=<key>` (either part may be missing: a password link has no key; an old demo link has only `k=`). */
/**
 * The link record a holder is trying: the one named by `l=`, else the first that fits what they hold (a key opens a key or
 * key+password record; nothing at all can only be a password record).
 */
export function pickRecord(
	links: v2.ManifestV2['links'],
	link: { linkId?: Uint8Array; key?: Uint8Array }
) {
	if (link.linkId) return links.find((l) => v2.equalCt(l.linkId, link.linkId as Uint8Array));
	return links.find((l) =>
		link.key ? l.mode !== v2.LINK_MODE.password : l.mode === v2.LINK_MODE.password
	);
}

export function parseLinkFragment(
	fragment: string
): { linkId?: Uint8Array; key?: Uint8Array } | null {
	const out: { linkId?: Uint8Array; key?: Uint8Array } = {};
	for (const part of fragment.replace(/^#/, '').split('&')) {
		if (part === '') continue;
		const m = /^([lk])=([A-Za-z0-9_-]+)$/.exec(part);
		if (!m) return null;
		try {
			const b = fromBase64Url(m[2] as string);
			if (m[1] === 'l' && b.length === 16) out.linkId = b;
			else if (m[1] === 'k' && b.length === 32) out.key = b;
			else return null;
		} catch {
			return null;
		}
	}
	// an empty fragment is allowed: a password link mailed as `/d/<docId>` has none, and the document says what it needs
	return out;
}

const rows = (r: v2.VerifyReportV2): ProofRow[] =>
	r.checks.map((c) => ({ title: c.title, status: c.status, detail: c.detail }));

interface Opened {
	files: Array<{ name: string; blob: Blob }>;
	contents: Contents;
}

export function realDocSource(deps: RealSourceDeps): DocSource {
	const now = deps.now ?? (() => Math.floor(Date.now() / 1000));
	const derive = deps.deriveSecret ?? deriveLinkSecretOffThread;
	const sessions = new Map<string, Session>();
	let cx: Pick<RealSourceDeps, 'reader' | 'keys' | 'expected' | 'contract'> = {
		reader: deps.reader,
		keys: deps.keys,
		expected: deps.expected,
		contract: deps.contract
	};
	const refresh = async () => {
		if (deps.resolve) cx = await deps.resolve();
	};

	async function envelopeOf(docId: string) {
		const res = await deps.gateway.resolveDoc(docId);
		const bytes = await deps.gateway.docBytes(docId, 'envelope');
		return { res, bytes };
	}

	async function signerKeyFor(
		manifest: v2.ManifestV2,
		trailer: ReturnType<typeof v2.decodeEnvelopeV2>['trailer']
	) {
		const s = manifest.signer;
		if (s.kind === 3) return s.publicKey;
		if (s.kind === 2) {
			const item = trailer.find(
				(t) =>
					t.type === v2.TRAILER_TYPE.deviceCard &&
					v2.equalCt(v2.deviceCardHash(t.bytes), s.deviceCardHash)
			);
			return item ? v2.decodeDeviceCard(item.bytes).manifestKey : null;
		}
		return cx.keys.resolve(s);
	}

	/** What one person's opening of one document keeps between `unlock` and `fetchFiles`. */
	interface Session {
		bytes: Uint8Array;
		manifest: v2.ManifestV2;
		/** Absent for a member, who has no link. */
		rec: v2.ManifestV2['links'][number] | undefined;
		/** Opens the whole body with keys the signer gave (a member); links use their secret. */
		openBody?: (
			chunks: AsyncIterable<Uint8Array>,
			sink: v2.BodySink
		) => Promise<{ header: v2.OpenedDocument['header'] }>;
		epoch: Awaited<ReturnType<GatewayClient['resolveDoc']>>['epochs'][number];
		signerKey: Uint8Array | null;
		secret: Uint8Array;
		indexRef: v2.ManifestV2['sidecars'][number] | undefined;
		indexChunks?: Uint8Array[];
		/** The header the index announced; the body's own header must equal it. */
		indexHeader?: v2.OpenedDocument['header'];
		/** The index as `openFileIndexViaLink` returned it (checked against the body's first chunks). */
		list?: Awaited<ReturnType<typeof v2.openFileIndexViaLink>>;
		contents?: Contents;
		result?: Opened;
		indexToken(): string;
		readRange(blobId: string, start: number, end: number): Promise<Uint8Array>;
		readAll(blobId: string, size: number, token?: string): Promise<Uint8Array>;
		close(): void;
	}

	const split = (bytes: Uint8Array): Uint8Array[] => {
		const out: Uint8Array[] = [];
		for (let o = 0; o < bytes.length; o += CHUNK_WIRE)
			out.push(bytes.subarray(o, Math.min(bytes.length, o + CHUNK_WIRE)));
		return out;
	};
	const expectedFor = (m: v2.ManifestV2) => ({
		chainId: cx.expected.chainId,
		evmChainId: cx.expected.evmChainId,
		contract: cx.contract.address,
		roomId: m.roomId,
		appId: cx.expected.appId,
		purpose: cx.expected.purpose
	});

	/** Mints access for a blob and reads it by range: for a link (its fetch token) or a member (the signer's token and leaf proof). */
	function makeTransport(kind: 'link' | 'member', token: string, proof: unknown) {
		// one download session per blob, so a download limit counts a person once however many ranges they read
		const sessionIds = new Map<string, string>();
		const links = new Map<string, Awaited<ReturnType<GatewayClient['mintToken']>>>();
		const mint = async (blobId: string) => {
			const sid = sessionIds.get(blobId);
			const r = await deps.gateway.mintToken(blobId, {
				kind,
				token,
				proof,
				...(sid ? { session: sid } : {})
			});
			sessionIds.set(blobId, r.session);
			links.set(blobId, r);
			return r;
		};
		const readRange = async (blobId: string, start: number, end: number) => {
			if (end <= start) return new Uint8Array(0);
			let l = links.get(blobId);
			if (!l || l.url.expiresAt * 1000 < Date.now() + 5_000) l = await mint(blobId);
			const range = { start, end: end - 1 };
			try {
				return await deps.gateway.getBlob(l.url, range);
			} catch (e) {
				if (!(e instanceof GatewayError && (e.status === 403 || e.code === 'STORAGE_EXPIRED')))
					throw e;
				return await deps.gateway.getBlob((await mint(blobId)).url, range);
			}
		};
		const STEP = 8 * 1024 * 1024;
		const readAll = async (
			blobId: string,
			size: number,
			_t?: string,
			onProgress?: (done: number, total: number) => void,
			signal?: AbortSignal
		) => {
			const out = new Uint8Array(size);
			for (let o = 0; o < size; o += STEP) {
				if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
				const part = await readRange(blobId, o, Math.min(size, o + STEP));
				if (part.length !== Math.min(size, o + STEP) - o)
					throw new GatewayError(
						'BAD_RESPONSE',
						'the storage returned a different size than asked',
						502
					);
				out.set(part, o);
				onProgress?.(o + part.length, size);
			}
			return out;
		};
		return { readRange, readAll };
	}

	async function beginMember(
		docId: string,
		bytes: Uint8Array,
		env: ReturnType<typeof v2.decodeEnvelopeV2>,
		manifest: v2.ManifestV2,
		epoch: Session['epoch']
	): Promise<Session> {
		const vault = deps.member?.vault?.() ?? null;
		const bridge = deps.member?.bridge() ?? null;
		if (!vault && !bridge) throw new MemberNeedsSigner();
		// the vault or the signer verifies the document against the chain, finds this person's entry and hands over keys for this
		// one document
		const input = { docId: v2.fromHex(docId), envelope: bytes };
		const un = vault
			? await vaultUnwrap(vault, input)
			: await unwrapDocument(bridge as BridgeClient, input);
		if (!un.keys.memberFetchToken) throw new MemberLeafMissing();
		if (!un.memberLeaf) throw new MemberLeafMissing();
		const token = toBase64Url(un.keys.memberFetchToken);
		const proof = { leaf: v2.toHex(un.memberLeaf), epoch: epoch.epoch, docId };
		const { readRange, readAll } = makeTransport('member', token, proof);
		const signerKey = await signerKeyFor(manifest, env.trailer);
		return {
			bytes,
			manifest,
			rec: undefined,
			epoch,
			signerKey,
			secret: new Uint8Array(0),
			// the whole body is read and checked (no separate index path for a member yet)
			indexRef: undefined,
			indexToken: () => token,
			readRange,
			readAll: (blobId, size, t) => readAll(blobId, size, t),
			openBody: (chunks, sink) =>
				v2.openBodyStreamingWithKeys({
					keys: un.keys.body,
					bodyCtx: un.bodyCtx,
					manifest,
					bodyChunks: chunks,
					sink
				}),
			close: () => v2.wipePageKeys(un.keys)
		};
	}

	async function begin(docId: string, fragment: string, password?: string): Promise<Session> {
		await refresh();
		const link = parseLinkFragment(fragment);
		if (!link) throw new Error('bad link');
		const { res, bytes } = await envelopeOf(docId);
		const env = v2.decodeEnvelopeV2(bytes);
		const manifest = v2.decodeManifest(env.manifestBytes);
		const epoch =
			res.epochs.find((e) => e.epoch === res.current) ?? res.epochs[res.epochs.length - 1];
		if (!epoch) throw new Error('not found');
		// a document with no link is for named members: it opens through the person's signer
		if (manifest.links.length === 0) return beginMember(docId, bytes, env, manifest, epoch);
		const rec = pickRecord(manifest.links, link);
		if (!rec) throw new Error('bad link');

		// one Argon2 run: the secret gives the fetch token now and opens the wrap below
		const secret = await (async () => {
			if (rec.mode !== v2.LINK_MODE.key && rec.mode !== v2.LINK_MODE.password && !link.key)
				return null;
			if (rec.mode === v2.LINK_MODE.key)
				return await derive({ mode: rec.mode, ...(link.key ? { linkKey: link.key } : {}) });
			if (!password) return null;
			return await derive({
				mode: rec.mode,
				...(link.key ? { linkKey: link.key } : {}),
				password: v2.passwordBytes(password),
				...(rec.argon2 ? { params: rec.argon2 } : {})
			});
		})();
		if (!secret) throw new WrongPassword();
		const fetchToken = v2.linkFetchToken(secret, rec.linkId);
		const token = toBase64Url(fetchToken);
		// what the gateway needs to grant this link a blob when it checks the chain: the link's own leaf in the manifest's tree
		// (its expiry is not checked there, it is hidden in the salted leaf, so the client keeps checking it), the link's id so
		// its public expiry can be read, and the epoch and document as hints
		const proof = {
			leaf: v2.toHex(
				v2.leafHash(v2.LEAF_KIND.link, v2.linkCommit(rec.linkId, fetchToken), rec.expiresAt)
			),
			linkId: v2.toHex(rec.linkId),
			epoch: epoch.epoch,
			docId
		};
		const signerKey = await signerKeyFor(manifest, env.trailer);

		const { readRange, readAll } = makeTransport('link', token, proof);
		const session: Session = {
			bytes,
			manifest,
			rec,
			epoch,
			signerKey,
			secret,
			indexRef: manifest.sidecars.find((x) => x.kind === 3),
			indexToken: () => token,
			readRange,
			readAll: (blobId, size, t) => readAll(blobId, size, t),
			close: () => secret.fill(0)
		};
		return session;
	}

	const linkOpen = (s: Session) => ({
		envelopeBytes: s.bytes,
		expected: expectedFor(s.manifest),
		signerKey: () => s.signerKey,
		linkId: (s.rec as NonNullable<Session['rec']>).linkId,
		// the secret was derived once; the opener wipes what it is given, so it gets a copy
		deriveSecret: () => s.secret.slice()
	});
	const wrongPassword = (e: unknown): never => {
		if (v2.isV2Error(e) && e.code === 'BAD_PASSWORD') throw new WrongPassword();
		throw e;
	};

	async function listFromIndex(s: Session, idx: Uint8Array[], lead: Uint8Array[]) {
		try {
			return await v2.openFileIndexViaLink({
				...linkOpen(s),
				fileIndexChunks: idx,
				...(lead.length ? { leadingBodyChunks: lead } : {})
			});
		} catch (e) {
			return wrongPassword(e);
		}
	}

	const sameHeader = (a: v2.OpenedDocument['header'], b: v2.OpenedDocument['header']) =>
		a.title === b.title &&
		a.message === b.message &&
		a.files.length === b.files.length &&
		a.files.every((f, k) => {
			const g = b.files[k] as (typeof b.files)[number];
			return f.name === g.name && f.size === g.size && v2.equalCt(f.sha3, g.sha3);
		});

	/**
	 * Reads the body range by range, decrypts it chunk by chunk and writes each file to the output store as it verifies. A
	 * single file is saved as itself; several are saved as one zip, written entry by entry. Nothing is released until the
	 * whole document has verified; on any failure every temporary file is removed.
	 */
	async function streamOpen(
		s: Session,
		onProgress?: (done: number, total: number) => void,
		signal?: AbortSignal
	): Promise<Opened> {
		const store = await (deps.outStore?.() ?? Promise.resolve(memoryOutStore()));
		const made: OutFile[] = [];
		const total = s.epoch.sizePadded;
		const STEP = 8 * 1024 * 1024;
		async function* chunks() {
			let rest = new Uint8Array(0);
			let done = 0;
			for (let o = 0; o < total; o += STEP) {
				if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
				const part = await s.readRange(s.epoch.bodyBlobId, o, Math.min(total, o + STEP));
				done += part.length;
				onProgress?.(done, total);
				let buf = part;
				if (rest.length) {
					buf = new Uint8Array(rest.length + part.length);
					buf.set(rest);
					buf.set(part, rest.length);
				}
				let at = 0;
				while (buf.length - at >= CHUNK_WIRE) {
					yield buf.subarray(at, at + CHUNK_WIRE);
					at += CHUNK_WIRE;
				}
				rest = buf.slice(at);
			}
			if (rest.length) yield rest;
		}

		let header: v2.OpenedDocument['header'] | undefined;
		let single: OutFile | undefined;
		let zip: ZipStream | undefined;
		let zipOut: OutFile | undefined;
		let cur = -1;
		const beginEntry = async (k: number) => {
			const f = (header as NonNullable<typeof header>).files[k] as {
				name: string;
				size: bigint;
				mtime: bigint;
			};
			await (zip as ZipStream).begin(
				f.name,
				f.size,
				f.mtime ? new Date(Number(f.mtime) * 1000) : undefined
			);
		};
		const advanceTo = async (k: number) => {
			if (!zip) return;
			if (cur >= 0) await zip.end();
			for (let n = cur + 1; n < k; n++) {
				await beginEntry(n);
				await zip.end();
			}
			await beginEntry(k);
			cur = k;
		};
		const sink: v2.BodySink = {
			async onHeader(h) {
				header = h;
				if (h.files.length === 1) {
					single = await store.create((h.files[0] as { name: string }).name);
					made.push(single);
				} else {
					zipOut = await store.create('liro-files.zip');
					made.push(zipOut);
					zip = new ZipStream((b) => (zipOut as OutFile).write(b));
				}
			},
			async onData(k, piece) {
				if (single) await single.write(piece);
				else {
					if (k !== cur) await advanceTo(k);
					await (zip as ZipStream).data(piece);
				}
			}
		};
		try {
			const r = s.openBody
				? await s.openBody(chunks(), sink)
				: await v2.openDocumentViaLinkStreaming({
						...linkOpen(s),
						bodyChunks: chunks(),
						sink
					});
			if (s.indexHeader && !sameHeader(s.indexHeader, r.header))
				throw new v2.V2Error('MALFORMED', 'the file list does not match the file');
			const h = r.header;
			let files: Opened['files'];
			if (single) {
				files = [{ name: (h.files[0] as { name: string }).name, blob: await single.close() }];
			} else {
				if (zip) {
					// close the last entry, then any empty files after it
					if (cur >= 0) await zip.end();
					for (let n = cur + 1; n < h.files.length; n++) {
						await beginEntry(n);
						await zip.end();
					}
					await zip.finish();
				}
				files = [{ name: 'liro-files.zip', blob: await (zipOut as OutFile).close() }];
			}
			return {
				files,
				contents: {
					files: h.files.map((f) => ({ name: f.name, size: Number(f.size) })),
					...(h.message ? { message: h.message } : {})
				}
			};
		} catch (e) {
			await Promise.all(made.map((f) => f.abort().catch(() => {})));
			return wrongPassword(e);
		}
	}

	return {
		async lookup(docId, fragment): Promise<DocView> {
			const link = parseLinkFragment(fragment);
			if (!link) return { kind: 'incomplete' };
			try {
				await refresh();
			} catch {
				return {
					kind: 'unreachable',
					proof: [
						{
							title: 'Reach the chain',
							status: 'fail',
							detail: 'the chain could not be reached or is not the expected one'
						}
					]
				};
			}
			let env: Awaited<ReturnType<typeof envelopeOf>>;
			try {
				env = await envelopeOf(docId);
			} catch (e) {
				if (e instanceof GatewayError && (e.status === 404 || e.code === 'NOT_FOUND'))
					return { kind: 'expired' };
				return {
					kind: 'unreachable',
					proof: [
						{ title: 'Find the document', status: 'fail', detail: 'the service did not answer' }
					]
				};
			}
			let report: v2.VerifyReportV2;
			try {
				report = await v2.verifyV2({
					envelopeBytes: env.bytes,
					docId: v2.fromHex(docId),
					reader: cx.reader,
					keys: cx.keys,
					contract: cx.contract,
					expected: cx.expected,
					epoch0Envelope: async () => {
						try {
							return await deps.gateway.docBytes(docId, 'envelope', 0);
						} catch {
							return null;
						}
					}
				});
			} catch {
				return {
					kind: 'unreachable',
					proof: [{ title: 'Check the record', status: 'fail', detail: 'the check could not run' }]
				};
			}
			const proof = rows(report);
			const failed = report.checks.some((c) => c.status === 'fail');
			if (failed) return { kind: 'mismatch', proof };

			let manifest: v2.ManifestV2;
			try {
				manifest = v2.decodeManifest(v2.decodeEnvelopeV2(env.bytes).manifestBytes);
			} catch {
				return { kind: 'mismatch', proof };
			}
			// a document with no link is for named members and opens through their signer
			const isMember = manifest.links.length === 0;
			const rec = isMember ? undefined : pickRecord(manifest.links, link);
			if (!isMember && !rec) return { kind: 'incomplete' };
			if (rec && rec.expiresAt !== 0n && BigInt(now()) >= rec.expiresAt) return { kind: 'expired' };
			// a link with a key part needs it; a password-only link does not
			if (rec && rec.mode !== v2.LINK_MODE.password && !link.key) return { kind: 'incomplete' };

			const skippedRequired = report.checks.filter(
				(c) => c.status === 'skip' && v2.REQUIRED_CHECKS.includes(c.id)
			);
			const onlyRightsSkipped =
				!report.ok &&
				skippedRequired.length > 0 &&
				skippedRequired.every((c) => c.id === 'authorised');
			if (!report.ok && !onlyRightsSkipped) return { kind: 'unreachable', proof };
			const signer = manifest.signer;
			return {
				kind: 'ok',
				sender: signer.kind === 3 ? null : { address: signer.account },
				recordedAt: Number(report.anchoredAt ?? 0n),
				availableUntil: !rec || rec.expiresAt === 0n ? null : Number(rec.expiresAt),
				requiresPassword: rec ? rec.mode !== v2.LINK_MODE.key : false,
				...(isMember ? { requiresSigner: true } : {}),
				sharedWith: manifest.roster.kind === 0 ? null : manifest.bucket,
				...(onlyRightsSkipped && !report.ok ? { rightsNote: 'unchecked' as const } : {}),
				...(report.notes.some((n) => /lost the uploader role|since lost/i.test(n))
					? { rightsNote: 'removed' as const }
					: {}),
				proof
			};
		},

		async unlock(docId, fragment, password): Promise<Contents> {
			const s = await begin(docId, fragment, password);
			sessions.get(docId)?.close();
			sessions.set(docId, s);
			try {
				// the gateway lists a document's sidecars in manifest order: the index is at its manifest position
				const indexPos = s.manifest.sidecars.findIndex((x) => x.kind === 3);
				const indexBlobId = indexPos >= 0 ? s.epoch.sidecars[indexPos] : undefined;
				if (s.indexRef && indexBlobId) {
					// the file list comes from the small index: names and sizes now, the body only when the person downloads
					const idx = split(
						await s.readAll(indexBlobId, Number(s.indexRef.sizePadded), s.indexToken())
					);
					const lead = await s.readRange(
						s.epoch.bodyBlobId,
						0,
						Math.min(s.epoch.sizePadded, CHUNK_WIRE * 4)
					);
					const list = await listFromIndex(s, idx, split(lead));
					s.indexChunks = idx;
					s.indexHeader = list.header;
					s.list = list;
					s.contents = {
						files: list.header.files.map((f) => ({ name: f.name, size: Number(f.size) })),
						...(list.header.message ? { message: list.header.message } : {})
					};
					return s.contents;
				}
				// an older document without an index: the whole body has to be read to list it
				const opened = await streamOpen(s);
				s.result = opened;
				s.contents = opened.contents;
				return opened.contents;
			} catch (e) {
				s.close();
				sessions.delete(docId);
				throw e;
			}
		},

		async fetchOne(docId, fragment, fileIndex, o) {
			let s = sessions.get(docId);
			if (!s) {
				await this.unlock(docId, fragment, o.password);
				s = sessions.get(docId);
			}
			if (!s?.indexHeader || !s.list) throw new Error('this document has no file index');
			const file = s.indexHeader.files[fileIndex];
			if (!file) throw new Error('no such file');
			const store = await (deps.outStore?.() ?? Promise.resolve(memoryOutStore()));
			const r = v2.chunksOfFile(s.list.header, s.list.prefixLength, fileIndex, {
				chunkCount: s.manifest.body.chunkCount,
				sizePadded: s.epoch.sizePadded
			});
			const out = await store.create(file.name);
			const total = r.wireEnd - r.wireStart;
			try {
				async function* chunks() {
					const STEP = 8 * 1024 * 1024;
					let rest = new Uint8Array(0);
					let done = 0;
					for (let at = r.wireStart; at < r.wireEnd; at += STEP) {
						if (o.signal?.aborted) throw o.signal.reason ?? new Error('cancelled');
						const part = await (s as Session).readRange(
							(s as Session).epoch.bodyBlobId,
							at,
							Math.min(r.wireEnd, at + STEP)
						);
						done += part.length;
						o.onProgress?.(done, total);
						const buf = new Uint8Array(rest.length + part.length);
						buf.set(rest);
						buf.set(part, rest.length);
						let off = 0;
						while (buf.length - off >= CHUNK_WIRE) {
							yield buf.subarray(off, off + CHUNK_WIRE);
							off += CHUNK_WIRE;
						}
						rest = buf.slice(off);
					}
					if (rest.length) yield rest;
				}
				await v2.openFileViaLink({
					...linkOpen(s),
					list: s.list,
					fileIndex,
					chunks: chunks(),
					onData: (p) => out.write(p)
				});
				o.onProgress?.(total, total);
				return { name: file.name, blob: await out.close() };
			} catch (e) {
				await out.abort().catch(() => {});
				return wrongPassword(e);
			}
		},

		async previews(docId, fragment) {
			const s = sessions.get(docId);
			if (!s?.list) return new Map();
			const wanted = s.manifest.sidecars
				.map((ref, pos) => ({ ref, blobId: s.epoch.sidecars[pos] }))
				.filter((x) => x.ref.kind === 2 && x.blobId !== undefined);
			if (wanted.length === 0) return new Map();
			const fetched = new Map<number, Uint8Array[]>();
			for (const w of wanted) {
				try {
					// a preview is one small block: fetched whole, and judged by the envelope
					const bytes = await s.readAll(w.blobId as string, Number(w.ref.sizePadded));
					fetched.set(w.ref.index, split(bytes));
				} catch {
					/* no preview for that file */
				}
			}
			const r = await v2.openThumbnailsViaLink({
				envelopeBytes: s.bytes,
				expected: expectedFor(s.manifest),
				signerKey: () => s.signerKey,
				linkId: (s.rec as NonNullable<Session['rec']>).linkId,
				deriveSecret: () => s.secret.slice(),
				fileCount: s.list.header.files.length,
				chunksFor: async (i) => fetched.get(i) ?? null
			});
			const out = new Map<number, Blob>();
			const mime = { 1: 'image/webp', 2: 'image/jpeg', 3: 'image/png' } as const;
			for (const [i, t] of r.thumbs) {
				// the sender's bytes go to the browser's decoder: only an image whose own header matches what was declared, and
				// is at most 512 px, ever becomes a blob: address (a few bytes can declare a gigapixel picture)
				if (!previewHeaderOk(t)) continue;
				out.set(i, new Blob([t.bytes as BlobPart], { type: mime[t.format] }));
			}
			void fragment;
			return out;
		},

		release(docId) {
			sessions.get(docId)?.close();
			sessions.delete(docId);
		},

		async fetchFiles(docId, fragment, o) {
			let s = sessions.get(docId);
			if (!s) {
				await this.unlock(docId, fragment, o.password);
				s = sessions.get(docId);
			}
			if (!s) throw new Error('not found');
			try {
				if (!s.result) {
					s.result = await streamOpen(s, o.onProgress, o.signal);
				}
				if (o.signal?.aborted) throw o.signal.reason ?? new Error('cancelled');
				o.onProgress?.(1, 1);
				return s.result.files;
			} finally {
				if (!o.signal?.aborted) {
					s.close();
					sessions.delete(docId);
				}
			}
		}
	};
}
