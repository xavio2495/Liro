// A DocSource over the in-memory gateway and library, plus a few fixed demo scenarios (ids starting `demo-`), so every
// screen of the download page can be seen and tested without a service. The proof rows are labelled as demo data:
// nothing here has been checked against a chain.
import type { GatewayClient } from '@liro/gateway-client';
import type { MockLibrary } from '../mock/library.ts';
import { normalisePassphrase } from '../send/passphrase.ts';
import {
	type Contents,
	type DocSource,
	type DocView,
	type ProofRow,
	secretFromFragment,
	WrongPassword
} from './model.ts';
import { makeZip } from './zip.ts';

const DEMO_PASSPHRASE = 'abandon-ability-able-about-above-absent-absorb';
export const DEMO_IDS = [
	'demo-ok',
	'demo-room',
	'demo-anonymous',
	'demo-password',
	'demo-newer',
	'demo-expired',
	'demo-mismatch',
	'demo-offline',
	'demo-incomplete'
] as const;
const DEMO_FRAGMENT = `#k=${'A'.repeat(43)}`;

const proofRows = (status: 'pass' | 'fail' | 'skip', fail?: string): ProofRow[] => [
	{ title: 'The file is in the right form', status: 'pass', detail: 'demo data' },
	{
		title: 'The room contract is the pinned one',
		status: status === 'skip' ? 'skip' : 'pass',
		detail: 'demo data'
	},
	{ title: 'The record on QoreChain matches the signed file', status, detail: fail ?? 'demo data' },
	{
		title: 'The signature is valid',
		status: status === 'skip' ? 'skip' : 'pass',
		detail: 'demo data'
	}
];

const DEMO_FILES = [
	{ name: 'report-final.pdf', size: 2_400_000 },
	{ name: 'photos.zip', size: 118_000_000 }
];
const NOW = () => Math.floor(Date.now() / 1000);

function demoView(id: string): DocView | null {
	const base = {
		recordedAt: NOW() - 3 * 86_400,
		availableUntil: NOW() + 4 * 86_400,
		requiresPassword: false,
		sharedWith: null as number | null,
		fileCount: 2,
		proof: proofRows('pass')
	};
	switch (id) {
		case 'demo-ok':
			return {
				kind: 'ok',
				sender: { name: 'Alice', address: 'qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz' },
				...base
			};
		case 'demo-room':
			return {
				kind: 'ok',
				sender: { name: 'Alice', address: 'qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz' },
				...base,
				sharedWith: 8
			};
		case 'demo-anonymous':
			return { kind: 'ok', sender: null, ...base };
		case 'demo-password':
			return {
				kind: 'ok',
				sender: { name: 'Alice', address: 'qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz' },
				...base,
				requiresPassword: true
			};
		case 'demo-newer':
			return {
				kind: 'ok',
				sender: { name: 'Alice', address: 'qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz' },
				...base,
				olderVersion: 2
			};
		case 'demo-changed':
			return {
				kind: 'ok',
				sender: { name: 'Alice', address: 'qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz' },
				...base,
				senderChangedFrom: 2
			};
		case 'demo-teamedit':
			return {
				kind: 'ok',
				sender: { name: 'Alice', address: 'qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz' },
				...base,
				changedBy: 'Bob'
			};
		case 'demo-rights':
			return {
				kind: 'ok',
				sender: { name: 'Alice', address: 'qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz' },
				...base,
				rightsNote: 'removed'
			};
		case 'demo-expired':
			return { kind: 'expired' };
		case 'demo-mismatch':
			return {
				kind: 'mismatch',
				proof: proofRows('fail', 'the manifest hash does not match the one on chain')
			};
		case 'demo-offline':
			return { kind: 'unreachable', proof: proofRows('skip', 'could not read QoreChain') };
		case 'demo-incomplete':
			return { kind: 'incomplete' };
		default:
			return null;
	}
}

const textFile = (name: string, size: number) =>
	new TextEncoder().encode(
		`Demo file "${name}" (${size} bytes in a real send).\nThis is placeholder text: nothing you chose was uploaded.\n`
	);

export function mockDocSource(deps: {
	gateway: GatewayClient;
	library: MockLibrary;
	delayMs?: number;
}): DocSource {
	const delay = (ms: number) => new Promise((r) => setTimeout(r, deps.delayMs ?? ms));
	const contentsOf = (
		files: Array<{ name: string; size: number }>,
		message?: string
	): Contents => ({ files, ...(message ? { message } : {}) });
	const filesToBlobs = (files: Array<{ name: string; size: number }>) => {
		const parts = files.map((f) => ({ name: f.name, data: textFile(f.name, f.size) }));
		if (parts.length === 1)
			return [
				{ name: (parts[0] as { name: string }).name, blob: new Blob([parts[0]!.data as BlobPart]) }
			];
		return [
			{
				name: 'liro-files.zip',
				blob: new Blob([makeZip(parts) as BlobPart], { type: 'application/zip' })
			}
		];
	};

	return {
		async lookup(docId, fragment) {
			await delay(350);
			const demo = demoView(docId);
			if (demo) return demo;
			const e = deps.library.get(docId);
			if (!e) return { kind: 'expired' };
			if (e.availableUntil <= NOW()) return { kind: 'expired' };
			if (secretFromFragment(fragment) === null) return { kind: 'incomplete' };
			return {
				kind: 'ok',
				sender: e.sender,
				recordedAt: e.recordedAt,
				availableUntil: e.availableUntil,
				requiresPassword: e.passphrase !== undefined,
				sharedWith: e.sharedWith,
				fileCount: e.files.length,
				proof: proofRows('pass')
			};
		},
		async unlock(docId, _fragment, password) {
			await delay(150);
			if (docId === 'demo-password') {
				if (!password || normalisePassphrase(password) !== DEMO_PASSPHRASE)
					throw new WrongPassword();
				return contentsOf(DEMO_FILES, 'Hi, here are the Q4 files.');
			}
			if (docId.startsWith('demo-'))
				return contentsOf(
					DEMO_FILES,
					docId === 'demo-ok' ? 'Hi, here are the Q4 files.' : undefined
				);
			const e = deps.library.get(docId);
			if (!e) throw new Error('not found');
			if (
				e.passphrase !== undefined &&
				normalisePassphrase(password ?? '') !== normalisePassphrase(e.passphrase)
			)
				throw new WrongPassword();
			return contentsOf(e.files, e.message);
		},
		async fetchFiles(docId, fragment, opts) {
			const sizeOf = (files: Array<{ size: number }>) => files.reduce((n, f) => n + f.size, 0);
			if (docId.startsWith('demo-')) {
				const total = sizeOf(DEMO_FILES);
				for (const step of [0.2, 0.5, 0.8, 1]) {
					await delay(250);
					if (opts.signal?.aborted) throw opts.signal.reason ?? new Error('cancelled');
					opts.onProgress?.(Math.floor(total * step), total);
				}
				return filesToBlobs(DEMO_FILES);
			}
			const e = deps.library.get(docId);
			if (!e) throw new Error('not found');
			const secret = secretFromFragment(fragment);
			if (!secret) throw new Error('bad link');
			// a real minted, presigned fetch through the in-memory gateway: counts a download session, honours limits
			const tok = await deps.gateway.mintToken(e.bodyBlobId, {
				kind: 'link',
				token: fragment.replace(/^#k=/, '')
			});
			opts.onProgress?.(0, 1);
			await deps.gateway.getBlob(tok.url);
			if (opts.signal?.aborted) throw opts.signal.reason ?? new Error('cancelled');
			opts.onProgress?.(1, 1);
			return filesToBlobs(e.files);
		}
	};
}

export { DEMO_FRAGMENT, DEMO_PASSPHRASE };
