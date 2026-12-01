// Dates and sizes as people read them. Dates are UTC and come from the chain or the service, never the sender's clock.
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function fmtDate(unixSec: number): string {
	const d = new Date(unixSec * 1000);
	return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

export function fmtDateTime(unixSec: number): string {
	const d = new Date(unixSec * 1000);
	const hh = String(d.getUTCHours()).padStart(2, '0');
	const mm = String(d.getUTCMinutes()).padStart(2, '0');
	return `${fmtDate(unixSec)}, ${hh}:${mm} UTC`;
}

export function fmtSize(bytes: number): string {
	if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
	if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
	return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

/** `qor1abcdefgh…wxyz`: enough to recognise, short enough to read. */
export function shortAddress(a: string): string {
	return a.length <= 20 ? a : `${a.slice(0, 9)}…${a.slice(-4)}`;
}
