// A streaming ZIP writer: "stored" entries (no compression), written one piece at a time to a sink, so several multi-GB
// files can be handed over as one archive without holding any of it. Sizes are known from the signed file list, so an entry
// switches to ZIP64 exactly when it needs to (a size of 4 GiB or more), and the end-of-archive record does when the archive
// needs it. The CRC-32 comes last, in a data descriptor.
import { crc32Finish, crc32Update, safeName } from './zip.ts';

const te = new TextEncoder();
const U32 = 0xffff_ffff;
const U16 = 0xffff;

export interface ZipStreamOptions {
	/** `always` writes every entry and the end record in ZIP64 form (to test that path on small data). */
	zip64?: 'auto' | 'always';
	/** Modification time for entries that do not give one. */
	now?: Date;
}

function dos(d: Date): { time: number; date: number } {
	const y = Math.max(1980, d.getUTCFullYear());
	return {
		time: (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1),
		date: ((y - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate()
	};
}

interface Entry {
	name: Uint8Array;
	crc: number;
	size: bigint;
	offset: bigint;
	zip64: boolean;
	time: number;
	date: number;
}

export class ZipStream {
	private pos = 0n;
	private entries: Entry[] = [];
	private cur: (Entry & { state: number; written: bigint }) | null = null;
	private names = new Set<string>();
	private finished = false;

	constructor(
		private readonly write: (b: Uint8Array) => Promise<void>,
		private readonly o: ZipStreamOptions = {}
	) {}

	private async out(b: Uint8Array) {
		await this.write(b);
		this.pos += BigInt(b.length);
	}

	/** Starts an entry whose size is known. */
	async begin(rawName: string, size: number | bigint, mtime?: Date) {
		if (this.finished) throw new Error('the archive is finished');
		if (this.cur) throw new Error('the previous entry is not ended');
		const name = safeName(rawName);
		if (this.names.has(name)) throw new Error('two files have the same name');
		this.names.add(name);
		const sz = BigInt(size);
		if (sz < 0n) throw new RangeError('size');
		const zip64 = this.o.zip64 === 'always' || sz >= BigInt(U32);
		const nb = te.encode(name);
		const { time, date } = dos(mtime ?? this.o.now ?? new Date());
		const extra = zip64 ? 20 : 0; // 2 id + 2 len + 16
		const h = new Uint8Array(30 + nb.length + extra);
		const v = new DataView(h.buffer);
		v.setUint32(0, 0x04034b50, true);
		v.setUint16(4, zip64 ? 45 : 20, true);
		v.setUint16(6, 0x0808, true); // data descriptor follows; UTF-8 names
		v.setUint16(8, 0, true); // stored
		v.setUint16(10, time, true);
		v.setUint16(12, date, true);
		v.setUint32(14, 0, true); // crc and sizes follow the data
		v.setUint32(18, zip64 ? U32 : 0, true);
		v.setUint32(22, zip64 ? U32 : 0, true);
		v.setUint16(26, nb.length, true);
		v.setUint16(28, extra, true);
		h.set(nb, 30);
		if (zip64) {
			v.setUint16(30 + nb.length, 0x0001, true);
			v.setUint16(32 + nb.length, 16, true);
		}
		const offset = this.pos;
		await this.out(h);
		this.cur = {
			name: nb,
			crc: 0,
			size: sz,
			offset,
			zip64,
			time,
			date,
			state: 0xffffffff,
			written: 0n
		};
	}

	async data(piece: Uint8Array) {
		const c = this.cur;
		if (!c) throw new Error('no entry is open');
		if (c.written + BigInt(piece.length) > c.size)
			throw new Error('more bytes than the entry announced');
		c.written += BigInt(piece.length);
		c.state = crc32Update(c.state, piece);
		await this.out(piece);
	}

	async end() {
		const c = this.cur;
		if (!c) throw new Error('no entry is open');
		if (c.written !== c.size) throw new Error('fewer bytes than the entry announced');
		c.crc = crc32Finish(c.state);
		const d = new Uint8Array(c.zip64 ? 24 : 16);
		const v = new DataView(d.buffer);
		v.setUint32(0, 0x08074b50, true);
		v.setUint32(4, c.crc, true);
		if (c.zip64) {
			v.setBigUint64(8, c.size, true);
			v.setBigUint64(16, c.size, true);
		} else {
			v.setUint32(8, Number(c.size), true);
			v.setUint32(12, Number(c.size), true);
		}
		await this.out(d);
		const { state: _s, written: _w, ...entry } = c;
		this.entries.push(entry);
		this.cur = null;
	}

	/** Writes the central directory and the end record. Nothing may be added afterwards. */
	async finish() {
		if (this.cur) throw new Error('the last entry is not ended');
		if (this.finished) return;
		this.finished = true;
		const cdStart = this.pos;
		for (const e of this.entries) {
			const needOffset64 = e.offset >= BigInt(U32);
			const z = e.zip64 || needOffset64;
			const extraLen = z ? 4 + (e.zip64 ? 16 : 0) + (needOffset64 ? 8 : 0) : 0;
			const h = new Uint8Array(46 + e.name.length + extraLen);
			const v = new DataView(h.buffer);
			v.setUint32(0, 0x02014b50, true);
			v.setUint16(4, z ? 45 : 20, true);
			v.setUint16(6, z ? 45 : 20, true);
			v.setUint16(8, 0x0808, true);
			v.setUint16(10, 0, true);
			v.setUint16(12, e.time, true);
			v.setUint16(14, e.date, true);
			v.setUint32(16, e.crc, true);
			v.setUint32(20, e.zip64 ? U32 : Number(e.size), true);
			v.setUint32(24, e.zip64 ? U32 : Number(e.size), true);
			v.setUint16(28, e.name.length, true);
			v.setUint16(30, extraLen, true);
			v.setUint32(42, needOffset64 ? U32 : Number(e.offset), true);
			h.set(e.name, 46);
			if (z) {
				let at = 46 + e.name.length;
				v.setUint16(at, 0x0001, true);
				v.setUint16(at + 2, extraLen - 4, true);
				at += 4;
				if (e.zip64) {
					v.setBigUint64(at, e.size, true);
					v.setBigUint64(at + 8, e.size, true);
					at += 16;
				}
				if (needOffset64) v.setBigUint64(at, e.offset, true);
			}
			await this.out(h);
		}
		const cdSize = this.pos - cdStart;
		const n = this.entries.length;
		const big =
			this.o.zip64 === 'always' || n >= U16 || cdStart >= BigInt(U32) || cdSize >= BigInt(U32);
		if (big) {
			const r = new Uint8Array(56 + 20);
			const v = new DataView(r.buffer);
			const eocd64At = this.pos;
			v.setUint32(0, 0x06064b50, true);
			v.setBigUint64(4, 44n, true);
			v.setUint16(12, 45, true);
			v.setUint16(14, 45, true);
			v.setBigUint64(24, BigInt(n), true);
			v.setBigUint64(32, BigInt(n), true);
			v.setBigUint64(40, cdSize, true);
			v.setBigUint64(48, cdStart, true);
			v.setUint32(56, 0x07064b50, true);
			v.setBigUint64(64, eocd64At, true);
			v.setUint32(72, 1, true);
			await this.out(r);
		}
		const e = new Uint8Array(22);
		const v = new DataView(e.buffer);
		v.setUint32(0, 0x06054b50, true);
		v.setUint16(8, big ? U16 : n, true);
		v.setUint16(10, big ? U16 : n, true);
		v.setUint32(12, big ? U32 : Number(cdSize), true);
		v.setUint32(16, big ? U32 : Number(cdStart), true);
		await this.out(e);
	}
}
