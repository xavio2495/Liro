// The room contract's views and the account views, read from a deployed chain through viem. This is the other half of
// `FakeChain`: both implement `RoomsViews`, so going live is a matter of building these two objects from the profile's
// addresses. The ABI is the one the contract was built from (`@liro/abi`); nothing here is hand-written calldata.
import { liroKeyStatusAbi, liroRoomsAbi } from '@liro/abi';
import { bytesToHex, hexToBytes, type PublicClient } from 'viem';
import type { AccountViews, Bytes, RoomsViews } from './views.ts';

type Hex = `0x${string}`;
const hex = (b: Bytes): Hex => bytesToHex(b);
/** A 20-byte account as the address argument viem expects (lower case, so no checksum is demanded). */
const addr = (b: Bytes): Hex => {
	if (b.length !== 20) throw new RangeError('an account is 20 bytes');
	return bytesToHex(b);
};
const b32 = (b: Bytes): Hex => {
	if (b.length !== 32) throw new RangeError('an id is 32 bytes');
	return bytesToHex(b);
};

export type ReadClient = Pick<PublicClient, 'readContract'>;

/** The contract may answer with a tuple or an object; both are read by position. */
const at = <T>(r: unknown, i: number, name: string): T => {
	if (Array.isArray(r)) return r[i] as T;
	return (r as Record<string, unknown>)[name] as T;
};

export function viemRoomsViews(client: ReadClient, address: Hex): RoomsViews {
	const read = (functionName: string, args: readonly unknown[]) =>
		client.readContract({
			address,
			abi: liroRoomsAbi,
			functionName,
			args
		} as never) as Promise<unknown>;
	return {
		async getRoom(roomId) {
			const r = await read('getRoom', [b32(roomId)]);
			return {
				admin: hexToBytes(at<Hex>(r, 0, 'admin')),
				delay: at<bigint>(r, 1, 'delay'),
				flags: Number(at<number | bigint>(r, 2, 'flags')),
				migratedTo: hexToBytes(at<Hex>(r, 3, 'migratedTo')),
				migratedRoomId: hexToBytes(at<Hex>(r, 4, 'migratedRoomId'))
			};
		},
		async roleIntervalOf(roomId, account20) {
			const r = await read('roleIntervalOf', [b32(roomId), addr(account20)]);
			return {
				mask: Number(at<number | bigint>(r, 0, 'mask')),
				uploaderGrantedAt: at<bigint>(r, 1, 'uploaderGrantedAt'),
				uploaderRevokedAt: at<bigint>(r, 2, 'uploaderRevokedAt'),
				compromisedSince: at<bigint>(r, 3, 'compromisedSince'),
				regranted: at<boolean>(r, 4, 'regranted')
			};
		},
		async getDocument(roomId, docId) {
			const r = await read('getDocument', [b32(roomId), b32(docId)]);
			return {
				manifestHash: hexToBytes(at<Hex>(r, 0, 'manifestHash')),
				epoch: at<bigint>(r, 1, 'epoch'),
				formatVersion: Number(at<number | bigint>(r, 2, 'formatVersion')),
				status: Number(at<number | bigint>(r, 3, 'status')),
				anchoredAt: at<bigint>(r, 4, 'anchoredAt'),
				anchoredBlock: at<bigint>(r, 5, 'anchoredBlock'),
				registeredAt: at<bigint>(r, 6, 'registeredAt'),
				registeredBlock: at<bigint>(r, 7, 'registeredBlock')
			};
		},
		async anchorAt(roomId, docId, epoch) {
			const r = await read('anchorAt', [b32(roomId), b32(docId), epoch]);
			return {
				manifestHash: hexToBytes(at<Hex>(r, 0, 'manifestHash')),
				anchoredAt: at<bigint>(r, 1, 'anchoredAt'),
				anchoredBlock: at<bigint>(r, 2, 'anchoredBlock'),
				status: Number(at<number | bigint>(r, 3, 'status'))
			};
		},
		async revokedAt(roomId, docId, leaves) {
			const r = await read('isRevoked', [b32(roomId), b32(docId), leaves.map(b32)]);
			if (!Array.isArray(r) || r.length !== leaves.length)
				throw new Error('the contract answered isRevoked with the wrong number of entries');
			return r.map((t) => BigInt(t as bigint));
		},
		async logHeadOf(roomId) {
			const r = await read('logHeadOf', [b32(roomId)]);
			return { head: hexToBytes(at<Hex>(r, 0, 'head')), count: at<bigint>(r, 1, 'count') };
		}
	};
}

export interface AccountViewsOptions {
	/** `LiroKeyStatus`: the card watermark. Without it `cardsNotBefore` is left out and the verdict says it could not be read. */
	keyStatus?: Hex;
	/** The chain's REST gateway, for the registered KEM key and for confirming a rotation transaction. */
	rest?: string;
	fetch?: typeof fetch;
	/** `qor1…` for a 20-byte account (the REST registry is keyed by it). */
	bech32?: (account20: Bytes) => string;
}

const MLKEM1024_PK = 1568;

export function viemAccountViews(client: ReadClient, o: AccountViewsOptions): AccountViews {
	const f = o.fetch ?? fetch;
	const base = o.rest?.replace(/\/+$/, '');
	const out: AccountViews = {};
	const keyStatus = o.keyStatus;
	if (keyStatus) {
		out.cardsNotBefore = async (account20) =>
			(await client.readContract({
				address: keyStatus,
				abi: liroKeyStatusAbi,
				functionName: 'cardsNotBefore',
				args: [addr(account20)]
			} as never)) as bigint;
	}
	if (base && o.bech32) {
		const bech32 = o.bech32;
		out.kemKeyOf = async (account20) => {
			const res = await f(`${base}/qorechain/pqc/v1/kem/${bech32(account20)}`, {
				redirect: 'error'
			});
			if (!res.ok) throw new Error(`the registry answered HTTP ${res.status}`);
			const j = (await res.json()) as {
				found?: boolean;
				key?: { public_key?: string; registered_height?: string | number };
			};
			if (typeof j.found !== 'boolean') throw new Error('the registry answer has no `found` flag');
			if (!j.found) return null;
			const pk = j.key?.public_key;
			const h = j.key?.registered_height;
			if (!pk || h === undefined) throw new Error('the KEM entry is incomplete');
			const bin = atob(pk);
			if (bin.length !== MLKEM1024_PK) throw new Error('the KEM key is not 1568 bytes');
			return {
				publicKey: Uint8Array.from(bin, (c) => c.charCodeAt(0)),
				registeredHeight: BigInt(h)
			};
		};
		out.rotationConfirmed = async (c) => {
			const h = Array.from(c.rotationTxHash, (x) => x.toString(16).padStart(2, '0'))
				.join('')
				.toUpperCase();
			const res = await f(`${base}/cosmos/tx/v1beta1/txs/${h}`, { redirect: 'error' });
			// a node that does not have it (or does not answer) cannot say either way: unverifiable, never "not confirmed"
			if (!res.ok) return 'unverifiable';
			const j = (await res.json()) as { tx_response?: { height?: string; code?: number } };
			if (!j.tx_response) return 'unverifiable';
			// the transaction must exist, have succeeded, and sit at the height the certificate claims
			return j.tx_response.code === 0 && BigInt(j.tx_response.height ?? -1) === c.rotationHeight
				? 'confirmed'
				: 'not-confirmed';
		};
	}
	return out;
}
