// The file list of an opened document, as the page shows it. The names are someone else's: a document sealed before names
// were held to the present rule can hold hidden characters or two names that look the same, and it still opens, so both are
// made visible here.
import type { v2 } from '@liro/envelope';
import { lookAlikeFileNames } from '@liro/envelope/file-name';
import type { Contents } from './model.ts';
import { savedName } from './zip.ts';

export function listingOf(header: v2.OpenedDocument['header']): Contents {
	const raw = header.files.map((f) => f.name);
	const shown = raw.map(savedName);
	return {
		files: header.files.map((f, i) => ({ name: shown[i] as string, size: Number(f.size) })),
		...(header.message ? { message: header.message } : {}),
		...(shown.some((n, i) => n !== raw[i]) ? { namesWritten: true } : {}),
		...(lookAlikeFileNames(raw).size > 0 ? { namesAlike: true } : {})
	};
}
