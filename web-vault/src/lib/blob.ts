// What is inside the wrapped blob (SPEC-VAULT §3): the decrypt-only seal seed, the device's receipt key, its card and the
// account-signed list that names it. A strict, length-framed layout: no field can slide into its neighbour, and a blob with a
// trailing byte or an unknown version is refused.
import { v2 } from '@liro/envelope';

export const BLOB_VERSION = 1;

export interface VaultSecrets {
	sealSeed: Uint8Array;
	/** the 32-byte id of the seal generation the seed belongs to */
	sealKeyHash: Uint8Array;
	devicePublicKey: Uint8Array;
	deviceSecretKey: Uint8Array;
	deviceCard: Uint8Array;
	deviceList: Uint8Array;
	listSeq: bigint;
	account: string;
	vaultOrigin: string;
	/** unix seconds: the seed and the card stop being used at this time */
	expiresAt: bigint;
	createdAt: bigint;
}

export function encodeBlob(s: VaultSecrets): Uint8Array {
	return new v2.W()
		.u8(BLOB_VERSION)
		.fixed(s.sealSeed, 32, 'sealSeed')
		.fixed(s.sealKeyHash, 32, 'sealKeyHash')
		.bytes(s.devicePublicKey)
		.bytes(s.deviceSecretKey)
		.bytes(s.deviceCard)
		.bytes(s.deviceList)
		.u64(s.listSeq)
		.str(s.account)
		.str(s.vaultOrigin)
		.u64(s.expiresAt)
		.u64(s.createdAt)
		.done();
}

export function decodeBlob(bytes: Uint8Array): VaultSecrets {
	const r = new v2.R(bytes);
	if (r.u8() !== BLOB_VERSION) throw new Error('the vault blob has an unknown version');
	const out: VaultSecrets = {
		sealSeed: r.fixed(32),
		sealKeyHash: r.fixed(32),
		devicePublicKey: r.bytes(4096),
		deviceSecretKey: r.bytes(8192),
		deviceCard: r.bytes(16_384),
		deviceList: r.bytes(65_536),
		listSeq: r.u64(),
		account: r.str(128),
		vaultOrigin: r.str(256),
		expiresAt: r.u64(),
		createdAt: r.u64()
	};
	r.end();
	return out;
}

/** Overwrites every secret in place. Called on every path out of a flow that opened the blob. */
export function wipeSecrets(s: VaultSecrets): void {
	s.sealSeed.fill(0);
	s.deviceSecretKey.fill(0);
}
