// A minimal ZIP writer (no compression, "stored" entries) for handing several files to the person as one download.
// It builds the archive in memory, so it suits the demo and small transfers; the real download streams. File names
// are written as UTF-8 (general purpose flag bit 11); a name that tries to climb out of the folder is refused.
import { showFileName } from '@liro/envelope/file-name';

const te = new TextEncoder();

const CRC_TABLE = (() => {
	const t = new Uint32Array(256);
	for (let n = 0; n < 256; n++) {
		let c = n;
		for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
		t[n] = c >>> 0;
	}
	return t;
})();

/** Running CRC-32: start with 0xffffffff, feed pieces, finish with `crc32Finish`. */
export function crc32Update(state: number, data: Uint8Array): number {
	let c = state;
	for (const b of data) c = (CRC_TABLE[(c ^ b) & 0xff] as number) ^ (c >>> 8);
	return c;
}
export const crc32Finish = (state: number): number => (state ^ 0xffffffff) >>> 0;

export function crc32(data: Uint8Array): number {
	return crc32Finish(crc32Update(0xffffffff, data));
}

/**
 * A name someone else chose, as it is shown and saved: hidden characters written out, and still no longer than a file system
 * takes (the stem is shortened, never the extension).
 */
export function savedName(name: string): string {
	const shown = showFileName(name);
	if (te.encode(shown).length <= 255) return shown;
	const dot = shown.lastIndexOf('.');
	const ext = dot > 0 && te.encode(shown.slice(dot)).length <= 32 ? shown.slice(dot) : '';
	const stem = [...shown.slice(0, shown.length - ext.length)];
	while (te.encode(`${stem.join('')}…${ext}`).length > 255) stem.pop();
	return `${stem.join('')}…${ext}`;
}

export function safeName(name: string): string {
	const n = name.normalize('NFC');
	if (
		!n ||
		n.length > 255 ||
		/[\\/\0]/.test(n) ||
		/[\x00-\x1f]/.test(n) ||
		n === '.' ||
		n === '..'
	) {
		throw new Error(`unsafe file name: ${JSON.stringify(name.slice(0, 40))}`);
	}
	return n;
}

const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
/** How two names compare on a file system that ignores case and Unicode form (macOS, Windows). */
const foldKey = (n: string) => n.normalize('NFD').toLowerCase();

/**
 * The name an entry gets in the archive. The file's real name is kept wherever it can be, but a name that would not extract
 * safely everywhere is adjusted rather than the download refused: Windows reserved names get a leading underscore, a trailing
 * dot or space and the characters Windows forbids become `_`, and a name that matches an earlier one apart from case or Unicode
 * form becomes `name (2).ext`, so extracting never silently overwrites one file with another. `taken` is updated.
 */
export function archiveName(name: string, taken: Set<string>): string {
	let n = safeName(name)
		.replace(/[<>:"|?*]/g, '_')
		.replace(/[. ]+$/, (m) => '_'.repeat(m.length));
	if (RESERVED.test(n.split('.')[0] ?? '')) n = `_${n}`;
	let candidate = n;
	if (taken.has(foldKey(candidate))) {
		const dot = n.lastIndexOf('.');
		const stem = dot > 0 ? n.slice(0, dot) : n;
		const ext = dot > 0 ? n.slice(dot) : '';
		for (let i = 2; taken.has(foldKey(candidate)); i++) {
			const suffix = ` (${i})${ext}`;
			// keep the whole name within 255 bytes: shorten the stem, never the extension or the number
			let st = stem;
			while (te.encode(st + suffix).length > 255 && st.length > 0)
				st = [...st].slice(0, -1).join('');
			candidate = st + suffix;
		}
	}
	taken.add(foldKey(candidate));
	return candidate;
}

export function makeZip(
	files: ReadonlyArray<{ name: string; data: Uint8Array; mtime?: Date }>
): Uint8Array {
	const seen = new Set<string>();
	const local: Uint8Array[] = [];
	const central: Uint8Array[] = [];
	let offset = 0;
	for (const f of files) {
		const name = safeName(f.name);
		if (seen.has(name)) throw new Error(`duplicate file name: ${name}`);
		seen.add(name);
		const nameBytes = te.encode(name);
		const crc = crc32(f.data);
		const d = f.mtime ?? new Date(Date.UTC(2026, 0, 1));
		const dosTime = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1);
		const dosDate =
			(Math.max(0, d.getUTCFullYear() - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
		const lh = new DataView(new ArrayBuffer(30));
		lh.setUint32(0, 0x04034b50, true);
		lh.setUint16(4, 20, true);
		lh.setUint16(6, 0x0800, true); // UTF-8 names
		lh.setUint16(8, 0, true); // stored
		lh.setUint16(10, dosTime, true);
		lh.setUint16(12, dosDate, true);
		lh.setUint32(14, crc, true);
		lh.setUint32(18, f.data.length, true);
		lh.setUint32(22, f.data.length, true);
		lh.setUint16(26, nameBytes.length, true);
		lh.setUint16(28, 0, true);
		const header = new Uint8Array(30 + nameBytes.length);
		header.set(new Uint8Array(lh.buffer), 0);
		header.set(nameBytes, 30);
		local.push(header, f.data);
		const ch = new DataView(new ArrayBuffer(46));
		ch.setUint32(0, 0x02014b50, true);
		ch.setUint16(4, 20, true);
		ch.setUint16(6, 20, true);
		ch.setUint16(8, 0x0800, true);
		ch.setUint16(10, 0, true);
		ch.setUint16(12, dosTime, true);
		ch.setUint16(14, dosDate, true);
		ch.setUint32(16, crc, true);
		ch.setUint32(20, f.data.length, true);
		ch.setUint32(24, f.data.length, true);
		ch.setUint16(28, nameBytes.length, true);
		ch.setUint32(42, offset, true);
		const cd = new Uint8Array(46 + nameBytes.length);
		cd.set(new Uint8Array(ch.buffer), 0);
		cd.set(nameBytes, 46);
		central.push(cd);
		offset += header.length + f.data.length;
	}
	if (files.length > 0xffff || offset > 0xfffffffe) throw new Error('too large for a simple ZIP');
	const cdSize = central.reduce((n, c) => n + c.length, 0);
	const end = new DataView(new ArrayBuffer(22));
	end.setUint32(0, 0x06054b50, true);
	end.setUint16(8, files.length, true);
	end.setUint16(10, files.length, true);
	end.setUint32(12, cdSize, true);
	end.setUint32(16, offset, true);
	const parts = [...local, ...central, new Uint8Array(end.buffer)];
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let o = 0;
	for (const p of parts) {
		out.set(p, o);
		o += p.length;
	}
	return out;
}
