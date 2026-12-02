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
import { deriveLinkSecretOffThread } from '../crypto/argon.ts';
import { makeZip } from './zip.ts';

const CHUNK_WIRE = (1 << 20) + 16;

export interface RealSourceDeps {
	gateway: GatewayClient;
	reader: v2.ChainReaderV2;
	keys: v2.SignerKeysV2;
	expected: { chainId: string; evmChainId: number; appId: string; purpose: string };
	contract: { address: Uint8Array; codeHash: string | null; pinnedCodeHashes: readonly string[] };
	/** Derives a link secret; tests inject the small test profile. */
	deriveSecret?: (i: Parameters<typeof v2.deriveLinkSecret>[0]) => Promise<Uint8Array> | Uint8Array;
	now?: () => number;
}

/** `#l=<linkId>&k=<key>` (either part may be missing: a password link has no key; an old demo link has only `k=`). */
export function parseLinkFragment(
	fragment: string
): { linkId?: Uint8Array; key?: Uint8Array } | null {
	const out: { linkId?: Uint8Array; key?: Uint8Array } = {};
	for (const part of fragment.replace(/^#/, '').split('&')) {
		const m = /^([lk])=([A-Za-z0-9_-]+)$/.exec(part);
		if (!m) continue;
		try {
			const b = fromBase64Url(m[2] as string);
			if (m[1] === 'l' && b.length === 16) out.linkId = b;
			else if (m[1] === 'k' && b.length === 32) out.key = b;
			else return null;
		} catch {
			return null;
		}
	}
	return out.linkId || out.key ? out : null;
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
		return deps.keys.resolve(s);
	}

	/** What one person's opening of one document keeps between `unlock` and `fetchFiles`. */
	interface Session {
		bytes: Uint8Array;
		manifest: v2.ManifestV2;
		rec: v2.ManifestV2['links'][number];
		epoch: Awaited<ReturnType<GatewayClient['resolveDoc']>>['epochs'][number];
		signerKey: Uint8Array | null;
		secret: Uint8Array;
		indexRef: v2.ManifestV2['sidecars'][number] | undefined;
		indexChunks?: Uint8Array[];
		contents?: Contents;
		result?: Opened;
		indexToken(): string;
		readRange(blobId: string, start: number, end: number): Promise<Uint8Array>;
		readAll(blobId: string, size: number, token?: string): Promise<Uint8Array>;
		readBody(
			onProgress?: (done: number, total: number) => void,
			signal?: AbortSignal
		): Promise<Uint8Array[]>;
		close(): void;
	}

	const split = (bytes: Uint8Array): Uint8Array[] => {
		const out: Uint8Array[] = [];
		for (let o = 0; o < bytes.length; o += CHUNK_WIRE)
			out.push(bytes.subarray(o, Math.min(bytes.length, o + CHUNK_WIRE)));
		return out;
	};
	const expectedFor = (m: v2.ManifestV2) => ({
		chainId: deps.expected.chainId,
		evmChainId: deps.expected.evmChainId,
		contract: deps.contract.address,
		roomId: m.roomId,
		appId: deps.expected.appId,
		purpose: deps.expected.purpose
	});

	async function begin(docId: string, fragment: string, password?: string): Promise<Session> {
		const link = parseLinkFragment(fragment);
		if (!link) throw new Error('bad link');
		const { res, bytes } = await envelopeOf(docId);
		const env = v2.decodeEnvelopeV2(bytes);
		const manifest = v2.decodeManifest(env.manifestBytes);
		const rec = link.linkId
			? manifest.links.find((l) => v2.equalCt(l.linkId, link.linkId as Uint8Array))
			: manifest.links[0];
		if (!rec) throw new Error('bad link');
		const epoch =
			res.epochs.find((e) => e.epoch === res.current) ?? res.epochs[res.epochs.length - 1];
		if (!epoch) throw new Error('not found');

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
		const token = toBase64Url(v2.linkFetchToken(secret, rec.linkId));
		const signerKey = await signerKeyFor(manifest, env.trailer);

		// one download session per blob, so a download limit counts a person once however many ranges they read
		const sessionIds = new Map<string, string>();
		const links = new Map<string, Awaited<ReturnType<GatewayClient['mintToken']>>>();
		const mint = async (blobId: string) => {
			const sid = sessionIds.get(blobId);
			const r = await deps.gateway.mintToken(blobId, {
				kind: 'link',
				token,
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
			readBody: async (onProgress, signal) =>
				split(await readAll(epoch.bodyBlobId, epoch.sizePadded, token, onProgress, signal)),
			close: () => secret.fill(0)
		};
		return session;
	}

	const linkOpen = (s: Session) => ({
		envelopeBytes: s.bytes,
		expected: expectedFor(s.manifest),
		signerKey: () => s.signerKey,
		linkId: s.rec.linkId,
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

	async function openAll(s: Session, body: Uint8Array[]): Promise<Opened> {
		let doc: v2.OpenedDocument;
		try {
			doc = await v2.openDocumentViaLink({
				...linkOpen(s),
				bodyChunks: body,
				...(s.indexChunks ? { fileIndexChunks: s.indexChunks } : {})
			});
		} catch (e) {
			return wrongPassword(e);
		}
		const contents: Contents = {
			files: doc.files.map((f) => ({ name: f.info.name, size: f.data.length })),
			...(doc.header.message ? { message: doc.header.message } : {})
		};
		const parts = doc.files.map((f) => ({ name: f.info.name, data: f.data }));
		const files =
			parts.length === 1
				? [
						{
							name: (parts[0] as { name: string }).name,
							blob: new Blob([parts[0]!.data as BlobPart])
						}
					]
				: [
						{
							name: 'liro-files.zip',
							blob: new Blob([makeZip(parts) as BlobPart], { type: 'application/zip' })
						}
					];
		return { files, contents };
	}

	return {
		async lookup(docId, fragment): Promise<DocView> {
			const link = parseLinkFragment(fragment);
			if (!link) return { kind: 'incomplete' };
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
					reader: deps.reader,
					keys: deps.keys,
					contract: deps.contract,
					expected: deps.expected,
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
			const rec = link.linkId
				? manifest.links.find((l) => v2.equalCt(l.linkId, link.linkId as Uint8Array))
				: manifest.links[0];
			if (!rec) return { kind: 'incomplete' };
			if (rec.expiresAt !== 0n && BigInt(now()) >= rec.expiresAt) return { kind: 'expired' };
			// a link with a key part needs it; a password-only link does not
			if (rec.mode !== v2.LINK_MODE.password && !link.key) return { kind: 'incomplete' };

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
				availableUntil: rec.expiresAt === 0n ? null : Number(rec.expiresAt),
				requiresPassword: rec.mode !== v2.LINK_MODE.key,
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
				if (s.indexRef && s.epoch.sidecars[0]) {
					// the file list comes from the small index: names and sizes now, the body only when the person downloads
					const idx = split(
						await s.readAll(s.epoch.sidecars[0], Number(s.indexRef.sizePadded), s.indexToken())
					);
					const lead = await s.readRange(
						s.epoch.bodyBlobId,
						0,
						Math.min(s.epoch.sizePadded, CHUNK_WIRE * 4)
					);
					const list = await listFromIndex(s, idx, split(lead));
					s.indexChunks = idx;
					s.contents = {
						files: list.header.files.map((f) => ({ name: f.name, size: Number(f.size) })),
						...(list.header.message ? { message: list.header.message } : {})
					};
					return s.contents;
				}
				// an older document without an index: the whole body has to be read to list it
				const all = await s.readBody();
				const opened = await openAll(s, all);
				s.result = opened;
				s.contents = opened.contents;
				return opened.contents;
			} catch (e) {
				s.close();
				sessions.delete(docId);
				throw e;
			}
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
					const all = await s.readBody(o.onProgress, o.signal);
					s.result = await openAll(s, all);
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
