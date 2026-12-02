import { randomBytes } from 'node:crypto';
import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { sealKeysFromSeed } from '@qorechain/qoreseal';
import { kemKeyId } from '../../../packages/signer/src/keystore/handle.ts';
import { wrapSeedForVault } from '../../../packages/signer/src/vault-wrap.ts';
import type { EnrolAnswer, EnrolRequest } from '../../src/lib/vault.ts';

export const rnd = (n: number) => new Uint8Array(randomBytes(n));
export const ACCOUNT = 'qor1z87d39cs9eqqh5mkrgw9y0g2a4tcudjx69f5fk';

/** What the signer's `vault/enrol` route does, with the signer's own wrap function and the envelope's own card and list. */
export function signerAnswers(
	req: EnrolRequest,
	o: {
		now: number;
		seed?: Uint8Array;
		sealKeyHash?: Uint8Array;
		account?: string;
		caps?: number;
		listCards?: Uint8Array[];
	} = { now: 1_800_000_000 }
): { answer: EnrolAnswer; seed: Uint8Array; account: Uint8Array } {
	const accountKey = mldsa87.keygen();
	const account = o.account ?? ACCOUNT;
	const seed = o.seed ?? rnd(32);
	// the signer's own id of the generation the seed expands to
	const sealKeyHash =
		o.sealKeyHash ??
		new Uint8Array(
			Buffer.from(kemKeyId(sealKeysFromSeed(Uint8Array.from(seed)).mlkemPublicKey), 'hex')
		);
	const expiresAt = BigInt(o.now + 7 * 86_400);
	const card = v2.signDeviceCard(accountKey.secretKey, {
		account,
		deviceId: rnd(16),
		sigAlg: 0,
		mlsSigKey: new Uint8Array(0),
		receiptKey: req.devicePublicKey,
		manifestKey: new Uint8Array(0),
		caps: o.caps ?? v2.CAPS.receipts,
		issuedAt: BigInt(o.now),
		expiresAt,
		seq: 1n,
		displayName: 'Vault'
	});
	const cardBytes = v2.encodeDeviceCard(card);
	const cardHash = v2.deviceCardHash(cardBytes);
	const list = v2.signDeviceList(accountKey.secretKey, {
		account,
		seq: 1n,
		issuedAt: BigInt(o.now),
		validUntil: expiresAt,
		cards: o.listCards ?? [cardHash],
		signature: undefined as never
	} as never);
	const wrappedSeed = wrapSeedForVault(seed, {
		nonce: req.nonce,
		account,
		vaultOrigin: req.vaultOrigin,
		kemPublicKey: req.kemPublicKey,
		sealKeyHash
	});
	return {
		answer: {
			wrappedSeed,
			deviceCard: cardBytes,
			cardHash,
			deviceList: v2.encodeDeviceList(list),
			listSeq: 1n,
			sealKeyHash,
			expiresAt
		},
		seed,
		account: accountKey.publicKey
	};
}
