// The vault: enrol once, then open documents and sign receipts with a passkey tap, holding only what the passkey wraps
// (SPEC-VAULT). Every secret exists in memory for one flow and is wiped on every path out of it.
import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { decodeBlob, encodeBlob, type VaultSecrets, wipeSecrets } from './blob.ts';
import { EnrolError, enrolKeys, fingerprint, seedMatchesGeneration, unwrapSeed } from './enrol.ts';
import type { PrfAuthenticator } from './webauthn.ts';
import { PASSKEY_COPY, PasskeyError } from './webauthn.ts';
import type { VaultRecord, VaultStore } from './store.ts';
import { blobKey, enrolKemSeed, SALT_BYTES, unwrapBlob, wrapBlob } from './wrap.ts';

export type VaultErrorCode =
	| 'NOT_ENROLLED'
	| 'EXPIRED'
	| 'NO_ENROL_IN_PROGRESS'
	| 'ENROL_TIMED_OUT'
	| 'ANSWER_REJECTED'
	| 'WRONG_PASSKEY'
	| 'NO_PRF';

export class VaultError extends Error {
	constructor(
		readonly code: VaultErrorCode,
		message: string
	) {
		super(message);
		this.name = 'VaultError';
	}
}

export const VAULT_COPY = {
	notEnrolled: 'This vault is not set up yet.',
	expired: 'This vault’s keys have expired and were deleted. Set it up again from your signer.',
	noEnrol: 'There is no setup in progress. Start again.',
	timedOut: 'The setup took too long and was dropped. Start again.',
	rejected: 'The signer’s answer is not for this vault. Nothing was saved.',
	wrongPasskey: 'That passkey does not open this vault.'
} as const;

/** What the signer returns for `vault/enrol` (SPEC-VAULT §4), already decoded from base64url. */
export interface EnrolAnswer {
	wrappedSeed: Uint8Array;
	deviceCard: Uint8Array;
	cardHash: Uint8Array;
	deviceList: Uint8Array;
	listSeq: bigint;
	sealKeyHash: Uint8Array;
	expiresAt: bigint;
}

/** What the vault gives the page to hand to the signer. */
export interface EnrolRequest {
	vaultOrigin: string;
	kemPublicKey: Uint8Array;
	devicePublicKey: Uint8Array;
	nonce: Uint8Array;
	/** what both windows show, so a person can tell the request is the one their terminal asks about */
	fingerprint: string;
}

export interface VaultDeps {
	auth: PrfAuthenticator;
	store: VaultStore;
	/** the vault's own origin, exactly: its hostname is the passkey's relying party */
	origin: string;
	now(): number;
}

const PENDING_SECONDS = 600;

export class Vault {
	private pending: {
		device: { publicKey: Uint8Array; secretKey: Uint8Array };
		nonce: Uint8Array;
		kemPublicKey: Uint8Array;
		startedAt: number;
	} | null = null;
	private readonly rpId: string;

	constructor(private readonly d: VaultDeps) {
		this.rpId = new URL(d.origin).hostname;
	}

	async status(): Promise<
		| { state: 'none' }
		| { state: 'passkey-only' }
		| { state: 'enrolled'; account: string; expiresAt: bigint; fingerprint: string }
		| { state: 'expired'; account: string }
	> {
		const rec = await this.d.store.load();
		if (!rec) return { state: 'none' };
		if (!rec.blob || !rec.meta) return { state: 'passkey-only' };
		if (BigInt(this.d.now()) >= rec.meta.expiresAt)
			return { state: 'expired', account: rec.meta.account };
		return {
			state: 'enrolled',
			account: rec.meta.account,
			expiresAt: rec.meta.expiresAt,
			fingerprint: rec.meta.fingerprint
		};
	}

	/** Deletes everything this vault holds on the device. */
	async reset(): Promise<void> {
		this.pending?.device.secretKey.fill(0);
		this.pending = null;
		await this.d.store.clear();
	}

	/** One user-verified passkey tap: the PRF output, or a refusal. The caller wipes it. */
	private async prf(rec: VaultRecord): Promise<Uint8Array> {
		const out = await this.d.auth.get({
			rpId: this.rpId,
			credentialId: rec.credentialId,
			salt: rec.salt
		});
		if (!out) throw new VaultError('NO_PRF', PASSKEY_COPY.noPrf);
		return out;
	}

	/** Step 1: make (or reuse) the passkey, derive the enrolment key, make the device key. Nothing is stored but the passkey. */
	async beginEnrol(): Promise<EnrolRequest> {
		let rec = await this.d.store.load();
		if (!rec) {
			const credUser = crypto.getRandomValues(new Uint8Array(16));
			const made = await this.d.auth.create({
				rpId: this.rpId,
				rpName: 'Liro vault',
				userId: credUser,
				userName: 'Liro vault'
			});
			if (!made.prfEnabled) throw new PasskeyError('NO_PRF', PASSKEY_COPY.noPrf);
			rec = {
				credentialId: made.credentialId,
				salt: crypto.getRandomValues(new Uint8Array(SALT_BYTES))
			};
			await this.d.store.save(rec);
		}
		const prf = await this.prf(rec);
		const seed = await enrolKemSeed(prf, rec.salt);
		prf.fill(0);
		const kem = enrolKeys(seed); // wipes the seed
		kem.secretKey.fill(0); // re-derived at finish: no enrolment secret sits in memory between the two steps
		const device = mldsa87.keygen();
		this.pending?.device.secretKey.fill(0);
		const nonce = crypto.getRandomValues(new Uint8Array(32));
		this.pending = { device, nonce, kemPublicKey: kem.publicKey, startedAt: this.d.now() };
		return {
			vaultOrigin: this.d.origin,
			kemPublicKey: kem.publicKey,
			devicePublicKey: device.publicKey,
			nonce,
			fingerprint: fingerprint(kem.publicKey, device.publicKey)
		};
	}

	/**
	 * Step 2: take the signer's answer. A second tap re-derives the enrolment key; the seed is unwrapped only if everything it
	 * was bound to matches; the card must be this device's, receipts-only, and its hash must be the one the signer reported.
	 */
	async finishEnrol(
		a: EnrolAnswer
	): Promise<{ account: string; expiresAt: bigint; fingerprint: string }> {
		const p = this.pending;
		if (!p) throw new VaultError('NO_ENROL_IN_PROGRESS', VAULT_COPY.noEnrol);
		if (this.d.now() - p.startedAt > PENDING_SECONDS) {
			p.device.secretKey.fill(0);
			this.pending = null;
			throw new VaultError('ENROL_TIMED_OUT', VAULT_COPY.timedOut);
		}
		const rec = await this.d.store.load();
		if (!rec) throw new VaultError('NO_ENROL_IN_PROGRESS', VAULT_COPY.noEnrol);
		const reject = (): never => {
			throw new VaultError('ANSWER_REJECTED', VAULT_COPY.rejected);
		};
		// the card first, before any passkey tap: a wrong answer costs the person nothing
		let card: v2.DeviceCard;
		try {
			card = v2.decodeDeviceCard(a.deviceCard);
		} catch {
			return reject();
		}
		const eq = v2.equalCt;
		let list: v2.DeviceList;
		try {
			list = v2.decodeDeviceList(a.deviceList);
		} catch {
			return reject();
		}
		if (
			list.account !== card.account ||
			list.seq !== a.listSeq ||
			!list.cards.some((c) => eq(c, a.cardHash))
		)
			return reject();
		if (
			!eq(v2.deviceCardHash(a.deviceCard), a.cardHash) ||
			!eq(card.receiptKey, p.device.publicKey) ||
			card.caps !== v2.CAPS.receipts ||
			card.manifestKey.length !== 0 ||
			a.sealKeyHash.length !== 32 ||
			a.wrappedSeed.length === 0
		)
			return reject();
		const prf = await this.prf(rec);
		let seed: Uint8Array | null = null;
		let secrets: VaultSecrets | null = null;
		try {
			const kem = enrolKeys(await enrolKemSeed(prf, rec.salt));
			try {
				seed = await unwrapSeed(kem.secretKey, a.wrappedSeed, {
					nonce: p.nonce,
					account: card.account,
					vaultOrigin: this.d.origin,
					kemPublicKey: p.kemPublicKey,
					sealKeyHash: a.sealKeyHash
				});
			} catch (e) {
				if (e instanceof EnrolError) return reject();
				throw e;
			} finally {
				kem.secretKey.fill(0);
			}
			if (!seedMatchesGeneration(seed, a.sealKeyHash)) return reject();
			const now = BigInt(this.d.now());
			secrets = {
				sealSeed: seed,
				sealKeyHash: a.sealKeyHash,
				devicePublicKey: p.device.publicKey,
				deviceSecretKey: p.device.secretKey,
				deviceCard: a.deviceCard,
				deviceList: a.deviceList,
				listSeq: a.listSeq,
				account: card.account,
				vaultOrigin: this.d.origin,
				expiresAt: a.expiresAt,
				createdAt: now
			};
			const plain = encodeBlob(secrets);
			const wrapped = await wrapBlob(await blobKey(prf, rec.salt), rec.credentialId, plain);
			plain.fill(0);
			const fp = fingerprint(p.kemPublicKey, p.device.publicKey);
			await this.d.store.save({
				...rec,
				blob: wrapped,
				meta: {
					account: card.account,
					vaultOrigin: this.d.origin,
					expiresAt: a.expiresAt,
					createdAt: now,
					cardHash: a.cardHash,
					fingerprint: fp
				}
			});
			return { account: card.account, expiresAt: a.expiresAt, fingerprint: fp };
		} finally {
			prf.fill(0);
			seed?.fill(0);
			p.device.secretKey.fill(0);
			if (secrets) wipeSecrets(secrets);
			this.pending = null;
		}
	}

	/**
	 * One passkey tap, then `f` runs with the secrets; they are wiped when it returns or throws. Refuses an expired vault
	 * (and deletes what it holds) before asking for the passkey.
	 */
	async withSecrets<T>(f: (s: VaultSecrets) => Promise<T>): Promise<T> {
		const rec = await this.d.store.load();
		if (!rec || !rec.blob || !rec.meta)
			throw new VaultError('NOT_ENROLLED', VAULT_COPY.notEnrolled);
		if (BigInt(this.d.now()) >= rec.meta.expiresAt) {
			await this.d.store.clear();
			throw new VaultError('EXPIRED', VAULT_COPY.expired);
		}
		const prf = await this.prf(rec);
		let plain: Uint8Array | null = null;
		try {
			plain = await unwrapBlob(await blobKey(prf, rec.salt), rec.credentialId, rec.blob);
		} finally {
			prf.fill(0);
		}
		if (!plain) throw new VaultError('WRONG_PASSKEY', VAULT_COPY.wrongPasskey);
		let secrets: VaultSecrets | null = null;
		try {
			secrets = decodeBlob(plain);
			return await f(secrets);
		} finally {
			plain.fill(0);
			if (secrets) wipeSecrets(secrets);
		}
	}
}
