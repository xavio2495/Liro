// The read surface of LiroRooms that the page needs, as plain bytes (not hex): the same names and shapes as the contract's
// views (getRoom, roleIntervalOf, getDocument, anchorAt, logHeadOf). Two implementations stand behind it: `FakeChain`
// (in memory, the demo and the tests) and, once the contract is deployed, a viem-backed one reading the real address.
// Everything the verifier needs is derived from these views, so swapping is configuration, not code.
import type { v2 } from '@liro/envelope';

export type Bytes = Uint8Array;

export interface RoomView {
	/** All zeros for a room that does not exist. */
	admin: Bytes;
	delay: bigint;
	flags: number;
	migratedTo: Bytes;
	migratedRoomId: Bytes;
}
export interface RoleIntervalView {
	mask: number;
	uploaderGrantedAt: bigint;
	uploaderRevokedAt: bigint;
	compromisedSince: bigint;
	regranted: boolean;
}
export interface DocumentView {
	manifestHash: Bytes;
	epoch: bigint;
	formatVersion: number;
	/** Low nibble: 0 none, 1 active, 2 retired; 0x10 relayed. */
	status: number;
	anchoredAt: bigint;
	anchoredBlock: bigint;
	registeredAt: bigint;
	registeredBlock: bigint;
}
export interface AnchorView {
	manifestHash: Bytes;
	anchoredAt: bigint;
	anchoredBlock: bigint;
	status: number;
}

export interface RoomsViews {
	getRoom(roomId: Bytes): Promise<RoomView>;
	roleIntervalOf(roomId: Bytes, account20: Bytes): Promise<RoleIntervalView>;
	getDocument(roomId: Bytes, docId: Bytes): Promise<DocumentView>;
	anchorAt(roomId: Bytes, docId: Bytes, epoch: bigint): Promise<AnchorView>;
	logHeadOf(roomId: Bytes): Promise<{ head: Bytes; count: bigint }>;
	/** When each leaf was revoked for this document (0 = not revoked): `isRevoked`. Absent on a chain model that has none. */
	revokedAt?(roomId: Bytes, docId: Bytes, leaves: Bytes[]): Promise<bigint[]>;
}

/** What the page reads besides the room contract: the key-status contract and the account's KEM key. Each is optional. */
export interface AccountViews {
	cardsNotBefore?(account20: Bytes): Promise<bigint>;
	kemKeyOf?(account20: Bytes): Promise<{ publicKey: Bytes; registeredHeight: bigint } | null>;
	rotationConfirmed?(cert: {
		account: string;
		rotationTxHash: Bytes;
		rotationHeight: bigint;
	}): Promise<v2.RotationConfirmation>;
}

const UPLOADER = 1;
const isZero = (b: Bytes) => b.every((x) => x === 0);

/** The verifier's chain reader, derived from the contract's views. A view that throws surfaces as an error to the verifier. */
export function readerFromViews(views: RoomsViews, extra: AccountViews = {}): v2.ChainReaderV2 {
	return {
		async room(roomId) {
			const r = await views.getRoom(roomId);
			return isZero(r.admin) && r.delay === 0n && r.flags === 0 ? null : { flags: r.flags };
		},
		async getDocument(roomId, docId) {
			const d = await views.getDocument(roomId, docId);
			if ((d.status & 0x0f) === 0) return null;
			return { ...d };
		},
		async anchorAt(roomId, docId, epoch) {
			return views.anchorAt(roomId, docId, epoch);
		},
		async uploaderInterval(roomId, account20) {
			const r = await views.roleIntervalOf(roomId, account20);
			// never held UPLOADER (a relayer-only or no-role account): a successful null, which the verifier reports as a failure ("never held upload rights"); only a view that throws is "could not be read"
			if (r.uploaderGrantedAt === 0n && (r.mask & UPLOADER) === 0) return null;
			return {
				grantedAt: r.uploaderGrantedAt,
				revokedAt: r.uploaderRevokedAt,
				compromisedSince: r.compromisedSince,
				regranted: r.regranted
			};
		},
		...(extra.cardsNotBefore ? { cardsNotBefore: extra.cardsNotBefore } : {}),
		...(extra.kemKeyOf ? { kemKeyOf: extra.kemKeyOf } : {}),
		...(extra.rotationConfirmed ? { rotationConfirmed: extra.rotationConfirmed } : {})
	};
}
