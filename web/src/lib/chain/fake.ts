// An in-memory LiroRooms: the contract's anchor rules (SPEC-CONTRACT-V2 §2.2), role intervals (§8.5b) and per-epoch history,
// behind the same views as the real contract (`RoomsViews`). The demo and the tests use it while the contract is not
// deployed; the pages say so (DemoBanner). It is a model of the SPEC, not a second implementation of the contract: when the
// two disagree the contract wins and this file is fixed.
import { v2 } from '@liro/envelope';
import type {
	AccountViews,
	AnchorView,
	Bytes,
	DocumentView,
	RoleIntervalView,
	RoomsViews,
	RoomView
} from './views.ts';

export const ROLE = { uploader: 1, grantor: 2, guardian: 4, relayer: 8 } as const;
export const FLAG = {
	publicRoster: 1,
	publicAttestation: 2,
	chatEvents: 4,
	receiptsRequired: 8,
	adminConfirm: 16,
	anonDrop: 32,
	teamEdit: 64,
	paused: 1 << 15
} as const;

/** The contract's custom errors, by name. */
export type ChainRevert =
	| 'UnknownRoom'
	| 'RoomPaused'
	| 'NotAuthorized'
	| 'EmptyField'
	| 'BadFormatVersion'
	| 'Retired'
	| 'WrongEpoch'
	| 'StaleEpoch'
	| 'PrevMismatch'
	| 'NoChange'
	| 'BadDocId'
	| 'BadFlags'
	| 'RoomExists';

export class Revert extends Error {
	constructor(readonly error: ChainRevert) {
		super(error);
		this.name = 'Revert';
	}
}

const hex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const ZERO32 = new Uint8Array(32);
const ZERO20 = new Uint8Array(20);
const eq = (a: Bytes, b: Bytes) => hex(a) === hex(b);

interface RoleRecord {
	mask: number;
	grantedAt: bigint;
	revokedAt: bigint;
	compromisedSince: bigint;
	regranted: boolean;
}
interface Room {
	admin: Bytes;
	delay: bigint;
	flags: number;
	roles: Map<string, RoleRecord>;
	docs: Map<string, Doc>;
	docOrder: string[];
	headCount: bigint;
	head: Bytes;
}
interface Doc {
	epoch: bigint;
	hashes: Bytes[];
	/** For epoch e, the time and block when it was anchored; for a superseded epoch, when it was superseded. */
	times: Array<{ at: bigint; block: bigint }>;
	status: number;
	registeredAt: bigint;
	registeredBlock: bigint;
}

export interface AnchorOp {
	roomId: Bytes;
	docId: Bytes;
	epoch: bigint;
	manifestHash: Bytes;
	prevManifestHash: Bytes;
	formatVersion: number;
}

export interface FakeChainOptions {
	/** Unix seconds; the chain clock only moves when told to, or by `blockSeconds` per transaction. */
	start?: bigint;
	startBlock?: bigint;
	blockSeconds?: bigint;
}

export class FakeChain implements RoomsViews, AccountViews {
	private rooms = new Map<string, Room>();
	private now: bigint;
	private block: bigint;
	private readonly blockSeconds: bigint;
	private watermark = new Map<string, bigint>();
	private kem = new Map<string, { publicKey: Bytes; registeredHeight: bigint }>();
	private rotations = new Set<string>();

	constructor(o: FakeChainOptions = {}) {
		this.now = o.start ?? BigInt(Math.floor(Date.now() / 1000));
		this.block = o.startBlock ?? 11_000_000n;
		this.blockSeconds = o.blockSeconds ?? 2n;
	}

	// ---- the clock -------------------------------------------------------------------------------------------------
	get time(): bigint {
		return this.now;
	}
	get height(): bigint {
		return this.block;
	}
	/** Moves the clock; blocks advance with it. */
	advance(seconds: bigint) {
		this.now += seconds;
		this.block += seconds / this.blockSeconds;
	}
	private tx() {
		this.now += this.blockSeconds;
		this.block += 1n;
	}

	private room(roomId: Bytes): Room {
		const r = this.rooms.get(hex(roomId));
		if (!r) throw new Revert('UnknownRoom');
		return r;
	}
	private roleOf(r: Room, account: Bytes): RoleRecord {
		let x = r.roles.get(hex(account));
		if (!x) {
			x = { mask: 0, grantedAt: 0n, revokedAt: 0n, compromisedSince: 0n, regranted: false };
			r.roles.set(hex(account), x);
		}
		return x;
	}
	private setRole(r: Room, account: Bytes, bit: number, on: boolean) {
		const x = this.roleOf(r, account);
		if (on) {
			if (bit === ROLE.uploader && (x.mask & ROLE.uploader) === 0) {
				if (x.grantedAt !== 0n) x.regranted = true;
				x.grantedAt = this.now;
				x.revokedAt = 0n;
			}
			x.mask |= bit;
		} else {
			if (bit === ROLE.uploader && (x.mask & ROLE.uploader) !== 0) x.revokedAt = this.now;
			x.mask &= ~bit;
		}
	}

	// ---- writes ----------------------------------------------------------------------------------------------------
	/** `roomId = keccak256(chainId, contract, sender, salt)` in the contract; here any 32 bytes derived the same way from the inputs. */
	createRoom(
		sender: Bytes,
		salt: Bytes,
		o: {
			admin: Bytes;
			delay?: bigint;
			flags?: number;
			uploaders?: Bytes[];
			grantors?: Bytes[];
			guardians?: Bytes[];
			relayers?: Bytes[];
		}
	): Bytes {
		this.tx();
		const flags = o.flags ?? 0;
		if ((flags & (FLAG.paused | (1 << 14))) !== 0) throw new Revert('BadFlags');
		if ((flags & FLAG.anonDrop) !== 0 && (o.uploaders?.length ?? 0) > 0)
			throw new Revert('BadFlags');
		const roomId = v2.keccak256(new Uint8Array([...sender, ...salt]));
		if (this.rooms.has(hex(roomId))) throw new Revert('RoomExists');
		const room: Room = {
			admin: o.admin,
			delay: o.delay ?? 0n,
			flags,
			roles: new Map(),
			docs: new Map(),
			docOrder: [],
			headCount: 0n,
			head: ZERO32
		};
		this.rooms.set(hex(roomId), room);
		for (const a of o.uploaders ?? []) this.setRole(room, a, ROLE.uploader, true);
		for (const a of o.grantors ?? []) this.setRole(room, a, ROLE.grantor, true);
		for (const a of o.guardians ?? []) this.setRole(room, a, ROLE.guardian, true);
		for (const a of o.relayers ?? []) this.setRole(room, a, ROLE.relayer, true);
		this.bump(room, 'RoomCreated', roomId);
		return roomId;
	}

	/** An addition that has already waited out the room's delay (the fake does not model the proposal queue). */
	grantRole(sender: Bytes, roomId: Bytes, account: Bytes, bit: number) {
		this.tx();
		const r = this.room(roomId);
		if (!eq(sender, r.admin)) throw new Revert('NotAuthorized');
		if (bit === ROLE.uploader && (r.flags & FLAG.anonDrop) !== 0) throw new Revert('BadFlags');
		this.setRole(r, account, bit, true);
		this.bump(r, 'RolesChanged', account);
	}
	removeRole(sender: Bytes, roomId: Bytes, account: Bytes, bit: number) {
		this.tx();
		const r = this.room(roomId);
		const s = this.roleOf(r, sender);
		if (!eq(sender, r.admin) && (s.mask & ROLE.guardian) === 0) throw new Revert('NotAuthorized');
		this.setRole(r, account, bit, false);
		this.bump(r, 'RolesChanged', account);
	}
	markCompromised(sender: Bytes, roomId: Bytes, account: Bytes, since: bigint) {
		this.tx();
		const r = this.room(roomId);
		const s = this.roleOf(r, sender);
		const window =
			(s.mask & ROLE.guardian) !== 0 ? 30n * 86_400n : eq(sender, r.admin) ? 90n * 86_400n : -1n;
		if (window < 0n) throw new Revert('NotAuthorized');
		if (since < this.now - window || since > this.now) throw new Revert('NotAuthorized');
		const x = this.roleOf(r, account);
		if (x.compromisedSince === 0n || since < x.compromisedSince) x.compromisedSince = since;
		this.bump(r, 'AccountCompromised', account);
	}
	pause(sender: Bytes, roomId: Bytes) {
		this.tx();
		const r = this.room(roomId);
		const s = this.roleOf(r, sender);
		if (!eq(sender, r.admin) && (s.mask & ROLE.guardian) === 0) throw new Revert('NotAuthorized');
		r.flags |= FLAG.paused;
	}
	unpause(sender: Bytes, roomId: Bytes) {
		this.tx();
		const r = this.room(roomId);
		if (!eq(sender, r.admin)) throw new Revert('NotAuthorized');
		r.flags &= ~FLAG.paused;
	}
	retireDocument(sender: Bytes, roomId: Bytes, docId: Bytes) {
		this.tx();
		const r = this.room(roomId);
		const s = this.roleOf(r, sender);
		if (!eq(sender, r.admin) && (s.mask & ROLE.grantor) === 0) throw new Revert('NotAuthorized');
		const d = r.docs.get(hex(docId));
		if (d) d.status = 2;
	}

	/** SPEC-CONTRACT-V2 §2.2, steps 1 to 8 (the optional step 9, room policy (ii), is not modelled). */
	anchor(sender: Bytes, op: AnchorOp) {
		const r = this.room(op.roomId);
		if ((r.flags & FLAG.paused) !== 0) throw new Revert('RoomPaused');
		const role = this.roleOf(r, sender).mask;
		if ((role & (ROLE.uploader | ROLE.relayer)) === 0) throw new Revert('NotAuthorized');
		if (isZero(op.manifestHash) || isZero(op.docId)) throw new Revert('EmptyField');
		if (op.formatVersion !== 2) throw new Revert('BadFormatVersion');
		const key = hex(op.docId);
		const d = r.docs.get(key);
		if (d && (d.status & 0x0f) !== 1) throw new Revert('Retired');
		if (op.epoch === 0n) {
			if (d) throw new Revert('WrongEpoch');
			if (!isZero(op.prevManifestHash)) throw new Revert('PrevMismatch');
			if (!eq(op.docId, v2.docIdEpoch0(op.roomId, op.manifestHash))) throw new Revert('BadDocId');
		} else {
			if (!d) throw new Revert('WrongEpoch');
			if (op.epoch <= d.epoch) throw new Revert('StaleEpoch');
			if (op.epoch !== d.epoch + 1n) throw new Revert('WrongEpoch');
			if (!eq(op.prevManifestHash, d.hashes[Number(d.epoch)] as Bytes))
				throw new Revert('PrevMismatch');
			if (eq(op.manifestHash, d.hashes[Number(d.epoch)] as Bytes)) throw new Revert('NoChange');
		}
		this.tx();
		if (!d) {
			r.docs.set(key, {
				epoch: 0n,
				hashes: [op.manifestHash],
				times: [{ at: this.now, block: this.block }],
				status: 1,
				registeredAt: this.now,
				registeredBlock: this.block
			});
			r.docOrder.push(key);
		} else {
			// the previous epoch keeps the time it was superseded
			d.times[Number(d.epoch)] = { at: this.now, block: this.block };
			d.epoch = op.epoch;
			d.hashes.push(op.manifestHash);
			d.times.push({ at: this.now, block: this.block });
		}
		this.bump(r, 'DocumentAnchored', op.docId);
	}

	private bump(r: Room, kind: string, subject: Bytes) {
		r.headCount += 1n;
		r.head = v2.keccak256(
			new Uint8Array([...r.head, ...new TextEncoder().encode(kind), ...subject])
		);
	}

	// ---- account state (LiroKeyStatus and the pqc module) ----------------------------------------------------------
	setKemKey(account20: Bytes, publicKey: Bytes) {
		this.tx();
		this.kem.set(hex(account20), { publicKey, registeredHeight: this.block });
	}
	raiseCardsNotBefore(account20: Bytes, to: bigint) {
		this.tx();
		const cur = this.watermark.get(hex(account20)) ?? 0n;
		if (to > cur) this.watermark.set(hex(account20), to);
	}
	/** A rotation transaction the chain knows about (what `rotationConfirmed` looks up). */
	recordRotation(txHash: Bytes, height?: bigint) {
		this.tx();
		this.rotations.add(`${hex(txHash)}:${height ?? this.block}`);
	}

	/** The anchor of a document (what a second attempt checks before calling its own a failure). */
	async recordOf(roomId: Bytes, docId: Bytes) {
		const d = await this.getDocument(roomId, docId);
		return (d.status & 0x0f) === 0
			? null
			: { manifestHash: d.manifestHash, anchoredAt: d.anchoredAt, anchoredBlock: d.anchoredBlock };
	}

	// ---- views -----------------------------------------------------------------------------------------------------
	async getRoom(roomId: Bytes): Promise<RoomView> {
		const r = this.rooms.get(hex(roomId));
		if (!r)
			return { admin: ZERO20, delay: 0n, flags: 0, migratedTo: ZERO20, migratedRoomId: ZERO32 };
		return {
			admin: r.admin,
			delay: r.delay,
			flags: r.flags,
			migratedTo: ZERO20,
			migratedRoomId: ZERO32
		};
	}
	async roleIntervalOf(roomId: Bytes, account20: Bytes): Promise<RoleIntervalView> {
		const r = this.rooms.get(hex(roomId));
		const x = r?.roles.get(hex(account20));
		return {
			mask: x?.mask ?? 0,
			uploaderGrantedAt: x?.grantedAt ?? 0n,
			uploaderRevokedAt: x?.revokedAt ?? 0n,
			compromisedSince: x?.compromisedSince ?? 0n,
			regranted: x?.regranted ?? false
		};
	}
	async getDocument(roomId: Bytes, docId: Bytes): Promise<DocumentView> {
		const d = this.rooms.get(hex(roomId))?.docs.get(hex(docId));
		if (!d)
			return {
				manifestHash: ZERO32,
				epoch: 0n,
				formatVersion: 0,
				status: 0,
				anchoredAt: 0n,
				anchoredBlock: 0n,
				registeredAt: 0n,
				registeredBlock: 0n
			};
		const t = d.times[Number(d.epoch)] as { at: bigint; block: bigint };
		return {
			manifestHash: d.hashes[Number(d.epoch)] as Bytes,
			epoch: d.epoch,
			formatVersion: 2,
			status: d.status,
			anchoredAt: t.at,
			anchoredBlock: t.block,
			registeredAt: d.registeredAt,
			registeredBlock: d.registeredBlock
		};
	}
	async anchorAt(roomId: Bytes, docId: Bytes, epoch: bigint): Promise<AnchorView> {
		const d = this.rooms.get(hex(roomId))?.docs.get(hex(docId));
		if (!d || epoch > d.epoch)
			return { manifestHash: ZERO32, anchoredAt: 0n, anchoredBlock: 0n, status: 0 };
		const t = d.times[Number(epoch)] as { at: bigint; block: bigint };
		return {
			manifestHash: d.hashes[Number(epoch)] as Bytes,
			anchoredAt: t.at,
			anchoredBlock: t.block,
			status: epoch === d.epoch ? d.status : 1
		};
	}
	async logHeadOf(roomId: Bytes): Promise<{ head: Bytes; count: bigint }> {
		const r = this.rooms.get(hex(roomId));
		return { head: r?.head ?? ZERO32, count: r?.headCount ?? 0n };
	}

	async cardsNotBefore(account20: Bytes): Promise<bigint> {
		return this.watermark.get(hex(account20)) ?? 0n;
	}
	async kemKeyOf(account20: Bytes) {
		return this.kem.get(hex(account20)) ?? null;
	}
	async rotationConfirmed(c: {
		rotationTxHash: Bytes;
		rotationHeight: bigint;
	}): Promise<v2.RotationConfirmation> {
		return this.rotations.has(`${hex(c.rotationTxHash)}:${c.rotationHeight}`)
			? 'confirmed'
			: 'not-confirmed';
	}
}

const isZero = (b: Bytes) => b.every((x) => x === 0);
