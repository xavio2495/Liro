// The download page's source over the real envelope code: the public checks (`verifyV2`: pinned contract, signature, the
// signer's role at the anchor time, the chain's record), then, for a link holder, the unlock and the decrypted files. What
// it reads from (the chain reader, the gateway) is supplied, so the same code runs against the in-memory doubles now and
// the deployed contract later.
//
// `unlock` fetches and verifies the whole body (the file list and message live inside it, and every chunk and the Merkle
// root must verify before anything is shown or saved); `fetchFiles` then hands back what it already decrypted.
import { v2 } from '@liro/envelope';
import {
	fromBase64Url,
	GatewayError,
	type GatewayClient,
	readBlob,
	toBase64Url
} from '@liro/gateway-client';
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
	const opened = new Map<string, Opened>();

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
			const chunks: Uint8Array[] = [];
			let pending = new Uint8Array(0);
			await readBlob(deps.gateway, epoch.bodyBlobId, epoch.sizePadded, {
				kind: 'link',
				token,
				onChunk: (c) => {
					const merged = new Uint8Array(pending.length + c.length);
					merged.set(pending);
					merged.set(c, pending.length);
					pending = merged;
					while (pending.length >= CHUNK_WIRE) {
						chunks.push(pending.slice(0, CHUNK_WIRE));
						pending = pending.slice(CHUNK_WIRE);
					}
				}
			});
			if (pending.length > 0) chunks.push(pending);

			const signerKey = await signerKeyFor(manifest, env.trailer);
			let doc: v2.OpenedDocument;
			try {
				doc = await v2.openDocumentViaLink({
					envelopeBytes: bytes,
					expected: {
						chainId: deps.expected.chainId,
						evmChainId: deps.expected.evmChainId,
						contract: deps.contract.address,
						roomId: manifest.roomId,
						appId: deps.expected.appId,
						purpose: deps.expected.purpose
					},
					signerKey: () => signerKey,
					bodyChunks: chunks,
					linkId: rec.linkId,
					// the secret was derived once above; the opener wipes what it is given, so it gets a copy
					deriveSecret: () => secret.slice()
				});
			} catch (e) {
				if (v2.isV2Error(e) && e.code === 'BAD_PASSWORD') throw new WrongPassword();
				throw e;
			} finally {
				secret.fill(0);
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
			opened.set(docId, { files, contents });
			return contents;
		},

		async fetchFiles(docId, fragment, o) {
			let got = opened.get(docId);
			if (!got) {
				await this.unlock(docId, fragment, o.password);
				got = opened.get(docId);
			}
			if (!got) throw new Error('not found');
			if (o.signal?.aborted) throw o.signal.reason ?? new Error('cancelled');
			o.onProgress?.(1, 1);
			const files = got.files;
			opened.delete(docId);
			return files;
		}
	};
}
