import { mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { downloadCopy } from '../src/lib/copy/strings.ts';
import { DownloadFlow, secretFromFragment, verdictOf } from '../src/lib/download/model.ts';
import { DEMO_FRAGMENT, DEMO_PASSPHRASE, mockDocSource } from '../src/lib/download/mockSource.ts';
import { MockLibrary } from '../src/lib/mock/library.ts';
import { mockEngine } from '../src/lib/send/engine.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';

function setup() {
	const gateway = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
	const library = new MockLibrary();
	const source = mockDocSource({ gateway, library, delayMs: 0 });
	return { gateway, library, source };
}
const open = async (
	source: ReturnType<typeof setup>['source'],
	id: string,
	fragment = DEMO_FRAGMENT
) => {
	const f = new DownloadFlow(source, id, fragment);
	await f.open();
	return f;
};

describe('the three failure screens and the incomplete link', () => {
	it.each([
		['demo-expired', 'expired'],
		['demo-mismatch', 'mismatch'],
		['demo-offline', 'unreachable'],
		['demo-incomplete', 'incomplete']
	])('%s lands on %s, with no file list and no download', async (id, phase) => {
		const { source } = setup();
		const f = await open(source, id);
		expect(f.state.phase).toBe(phase);
		expect(f.state.contents).toBeNull();
		await f.download();
		expect(f.state.phase).toBe(phase); // download does nothing outside "ready"
	});

	it('a mismatch and an unreachable check each keep proof rows to show, and neither is worded as verified', async () => {
		const { source } = setup();
		for (const id of ['demo-mismatch', 'demo-offline']) {
			const f = await open(source, id);
			expect((f.state.view as { proof: unknown[] }).proof.length).toBeGreaterThan(0);
		}
		expect(downloadCopy.unreachableTitle).not.toMatch(/verified|authentic/i);
	});

	it('a lookup that throws is treated as a check that could not run, never as a pass', async () => {
		const source = {
			...setup().source,
			lookup: async () => {
				throw new Error('boom');
			}
		};
		const f = await open(source, 'x');
		expect(f.state.phase).toBe('unreachable');
	});
});

describe('a verified document', () => {
	it('opens straight to ready with the sender, the chain date and the files; a named sender, an anonymous one and a room', async () => {
		const { source } = setup();
		const ok = await open(source, 'demo-ok');
		expect(ok.state.phase).toBe('ready');
		expect(ok.state.view).toMatchObject({
			kind: 'ok',
			sender: { name: 'Alice' },
			sharedWith: null
		});
		expect(ok.state.contents?.files).toHaveLength(2);
		const anon = await open(source, 'demo-anonymous');
		expect(anon.state.view).toMatchObject({ kind: 'ok', sender: null });
		const room = await open(source, 'demo-room');
		expect(room.state.view).toMatchObject({ sharedWith: 8 });
	});

	it('a newer unsigned version is flagged and the older one still opens', async () => {
		const { source } = setup();
		const f = await open(source, 'demo-newer');
		expect(f.state.phase).toBe('ready');
		expect(f.state.view).toMatchObject({ olderVersion: 2 });
	});

	it('the file list stays hidden behind a password; a wrong one gives the one fixed sentence and a right one unlocks', async () => {
		const { source } = setup();
		const f = await open(source, 'demo-password');
		expect(f.state.phase).toBe('locked');
		expect(f.state.contents).toBeNull();
		await f.submitPassword('abandon-ability-able-about-above-absent-wrong');
		expect(f.state.phase).toBe('locked');
		expect(f.state.passwordError).toBe(downloadCopy.passwordWrong);
		await f.submitPassword(DEMO_PASSPHRASE.split('-').join(' ').toUpperCase()); // typed with spaces and capitals
		expect(f.state.phase).toBe('ready');
		expect(f.state.passwordError).toBeNull();
		expect(f.state.contents?.message).toBe('Hi, here are the Q4 files.');
	});
});

describe('sender-changed and upload-rights notes', () => {
	it('a version by a different sender is flagged, a team edit names who changed it, and rights notes show', async () => {
		const { source } = setup();
		const changed = await open(source, 'demo-changed');
		expect(changed.state.phase).toBe('ready');
		expect(changed.state.view).toMatchObject({ senderChangedFrom: 2 });
		const team = await open(source, 'demo-teamedit');
		expect(team.state.view).toMatchObject({ changedBy: 'Bob' });
		const rights = await open(source, 'demo-rights');
		expect(rights.state.view).toMatchObject({ rightsNote: 'removed' });
	});
});

describe('downloading', () => {
	it('moves through downloading and finishing, and releases the files only at the end (a zip for several)', async () => {
		const { source } = setup();
		const f = await open(source, 'demo-ok');
		const phases: string[] = [];
		const pcts: number[] = [];
		f.subscribe(() => {
			if (phases.at(-1) !== f.state.phase) phases.push(f.state.phase);
			pcts.push(f.state.pct);
			if (f.state.phase !== 'saved') expect(f.state.files).toHaveLength(0);
		});
		await f.download();
		expect(phases).toEqual(['downloading', 'finishing', 'saved']);
		expect(pcts.every((p, i) => i === 0 || p >= (pcts[i - 1] as number))).toBe(true);
		expect(f.state.files).toHaveLength(1);
		expect(f.state.files[0]?.name).toBe('liro-files.zip');
	});

	it('a failure keeps nothing and says so', async () => {
		const { source } = setup();
		const bad = {
			...source,
			fetchFiles: async () => {
				throw new Error('chunk failed');
			}
		};
		const f = await open(bad, 'demo-ok');
		await f.download();
		expect(f.state.phase).toBe('failed');
		expect(f.state.files).toHaveLength(0);
		expect(f.state.error).toBe(downloadCopy.downloadFailed);
	});

	it('cancel returns to ready without keeping anything', async () => {
		const { source } = setup();
		const f = await open(source, 'demo-ok');
		const run = f.download();
		f.cancel();
		await run;
		expect(f.state.phase).toBe('ready');
		expect(f.state.files).toHaveLength(0);
	});
});

describe('send, then open the link (the whole demo loop)', () => {
	async function sendOne(
		over: { password?: boolean; ttlDays?: number; limit?: number | null } = {}
	) {
		const gateway = mockGateway({
			config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 }
		});
		const library = new MockLibrary();
		const flow = new SendFlow({
			gateway,
			engine: mockEngine({ maxMockBytes: 200_000, library }),
			cursor: memoryCursor(),
			sleep: async () => {}
		});
		await flow.init();
		flow.addFiles([
			{ name: 'a.pdf', size: 120_000 },
			{ name: 'b.png', size: 4_000 }
		]);
		if (over.password) flow.setPassword(true);
		if (over.ttlDays) flow.setTtl(over.ttlDays);
		if (over.limit !== undefined) flow.setLimit(over.limit);
		await flow.send();
		const r = flow.state.result!;
		const [, , id, hash] = /^\/d\/([0-9a-f]{64})(#k=.+)$/.exec(r.path)
			? [null, null, r.path.slice(3, 67), r.path.slice(67)]
			: [];
		return {
			gateway,
			library,
			source: mockDocSource({ gateway, library, delayMs: 0 }),
			id: id as string,
			hash: hash as string,
			result: r
		};
	}

	it('a link made on the Send screen opens, shows the names, and downloads through a real mint', async () => {
		const s = await sendOne();
		const f = await open(s.source, s.id, s.hash);
		expect(f.state.phase).toBe('ready');
		expect(f.state.contents?.files.map((x) => x.name)).toEqual(['a.pdf', 'b.png']);
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect([...s.gateway.state.blobs.values()].find((b) => b.role === 'body')?.downloadsUsed).toBe(
			1
		);
	});

	it('a password link needs the generated passphrase', async () => {
		const s = await sendOne({ password: true });
		const f = await open(s.source, s.id, s.hash);
		expect(f.state.phase).toBe('locked');
		await f.submitPassword('wrong-wrong-wrong-wrong-wrong-wrong-wrong');
		expect(f.state.phase).toBe('locked');
		await f.submitPassword(s.result.passphrase as string);
		expect(f.state.phase).toBe('ready');
	});

	it('a link cut off before its secret is "incomplete", not an error about the file', async () => {
		const s = await sendOne();
		const f = await open(s.source, s.id, '');
		expect(f.state.phase).toBe('incomplete');
	});

	it('a limit of one session lets the second person in only if they have the session (they do not)', async () => {
		const s = await sendOne({ limit: 1 });
		const first = await open(s.source, s.id, s.hash);
		await first.download();
		expect(first.state.phase).toBe('saved');
		const second = await open(s.source, s.id, s.hash);
		await second.download();
		expect(second.state.phase).toBe('failed'); // DOWNLOAD_LIMIT_REACHED surfaces as a failed download, nothing kept
		expect(second.state.files).toHaveLength(0);
	});

	it('an unknown document is the expired screen', async () => {
		const { source } = setup();
		const f = await open(source, 'f'.repeat(64), DEMO_FRAGMENT);
		expect(f.state.phase).toBe('expired');
	});
});

describe('secretFromFragment', () => {
	it('accepts only #k= followed by 43 base64url characters that decode to 32 bytes', () => {
		expect(secretFromFragment(`#k=${'A'.repeat(43)}`)?.length).toBe(32);
		expect(secretFromFragment(`k=${'A'.repeat(43)}`)?.length).toBe(32);
		for (const bad of [
			'',
			'#k=',
			'#k=short',
			`#k=${'A'.repeat(44)}`,
			`#x=${'A'.repeat(43)}`,
			`#k=${'!'.repeat(43)}`
		]) {
			expect(secretFromFragment(bad), bad).toBeNull();
		}
	});
});

describe('the verdict value (checked on the enum, not only on strings)', () => {
	it('only a fully checked document is authentic; unchecked rights, an unreachable check, a mismatch and an unavailable link never are', async () => {
		const { source } = setup();
		const kind = async (id: string) => verdictOf((await open(source, id)).state.view!);
		expect(await kind('demo-ok')).toBe('authentic');
		expect(await kind('demo-room')).toBe('authentic');
		expect(await kind('demo-rights')).toBe('authentic'); // 'removed' is a note: it was authorised when recorded
		expect(await kind('demo-offline')).toBe('partial');
		expect(await kind('demo-mismatch')).toBe('not-verified');
		expect(await kind('demo-expired')).toBe('unavailable');
		expect(await kind('demo-incomplete')).toBe('unavailable');
		// a view whose upload rights could not be read is partial, whatever else it says
		const ok = (await open(source, 'demo-ok')).state.view!;
		expect(verdictOf({ ...(ok as object), rightsNote: 'unchecked' } as typeof ok)).toBe('partial');
	});
});
