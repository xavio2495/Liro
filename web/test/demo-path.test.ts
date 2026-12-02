// A build that names a gateway sends for real, and keeps the demo as a path of its own on which nothing leaves the tab.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { sendErrors } from '../src/lib/copy/strings.ts';
import { DownloadFlow, verdictOf } from '../src/lib/download/model.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import type { ResumedSend, ResumeStore } from '../src/lib/send/resumeStore.ts';

const GATEWAY = 'https://liro-gateway-1.europe-west1.run.app';
const text = (s: string) => new TextEncoder().encode(s);
const asked: string[] = [];

async function named() {
	vi.resetModules();
	vi.stubEnv('VITE_LIRO_GATEWAY', GATEWAY);
	vi.stubEnv('VITE_LIRO_RELAY', 'https://relay.example');
	return await import('../src/lib/services.ts');
}

beforeEach(() => {
	asked.length = 0;
	// anything that reaches for the network is recorded and refused
	vi.stubGlobal('fetch', (input: unknown) => {
		asked.push(String(input));
		return Promise.reject(new Error('no network in this test'));
	});
});
afterEach(() => {
	vi.unstubAllEnvs();
	vi.unstubAllGlobals();
});

describe('a build that names a gateway', () => {
	it('offers the demo, and a whole demo send and download touch no network at all', async () => {
		const s = await named();
		expect(s.USING_MOCK).toBe(false);
		expect(s.CAN_TRY_DEMO).toBe(true);

		const flow = new SendFlow({
			gateway: s.getDemoGateway(),
			engine: s.getDemoEngine(),
			cursor: memoryCursor(),
			sleep: async () => {}
		});
		await flow.init();
		flow.addFiles([
			{ name: 'hello.txt', size: 5, type: 'text/plain', read: async () => text('hello') }
		]);
		await flow.send();
		expect(flow.state.error).toBeNull();
		expect(flow.state.phase).toBe('done');
		const path = flow.state.result?.path as string;
		const [, docId, fragment] = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(path) as RegExpExecArray;

		expect(s.isDemoDoc(docId as string)).toBe(true);
		const download = new DownloadFlow(s.getDocSource(), docId as string, fragment as string);
		await download.open();
		expect(download.state.phase).toBe('ready');
		expect(verdictOf(download.state.view as NonNullable<typeof download.state.view>)).toBe(
			'authentic'
		);
		await download.download();
		expect(download.state.phase).toBe('saved');
		expect(await download.state.files[0]?.blob.text()).toBe('hello');
		download.dispose();

		expect(await s.getDemoRelay()).not.toBe(s.getRelay());
		expect(asked).toEqual([]);
	});

	it('reads the canned demo documents from the stand-in and says they are one; others are not', async () => {
		const s = await named();
		expect(s.isDemoDoc('demo-ok')).toBe(true);
		expect(s.isDemoDoc('ab'.repeat(32))).toBe(false);
		const canned = new DownloadFlow(s.getDocSource(), 'demo-ok', `#k=${'A'.repeat(43)}`);
		await canned.open();
		expect(canned.state.phase).toBe('ready');
		canned.dispose();
		expect(asked).toEqual([]);
	});

	it('keeps the honest answer for a link send for real, and the real service is the default', async () => {
		const s = await named();
		await expect(async () =>
			s.getEngine().seal({
				files: [],
				mode: 'link',
				people: [],
				ttlDays: 7,
				downloadLimit: null
			})
		).rejects.toBeInstanceOf(s.LinkNeedsDropRoom);
		await expect(s.getGateway().config()).rejects.toThrow();
		expect(asked.every((u) => u.startsWith(GATEWAY))).toBe(true);
		expect(asked.length).toBeGreaterThan(0);
	});

	it('drops a link send an all-demo build kept, rather than finishing it against the real service', async () => {
		const s = await named();
		let cleared = 0;
		const kept: ResumedSend = {
			sealed: { fragment: '#l=x&k=y', record: { epoch: 0 }, blobs: [] } as never,
			request: { files: [] } as never,
			upload: null,
			savedAt: 0
		};
		const resume = {
			load: async () => kept,
			clear: async () => void cleared++
		} as unknown as ResumeStore;
		const flow = new SendFlow({
			gateway: s.getDemoGateway(),
			engine: s.getEngine(),
			resume
		});
		await flow.init();
		expect(cleared).toBe(1);
		expect(flow.state.resumable).toBeNull();
		expect(flow.state.error?.message).toBe(sendErrors.resumeStale);
	});
});

describe('an all-demo build', () => {
	it('has no second demo path, and everything it shows is a demo', async () => {
		vi.resetModules();
		const s = await import('../src/lib/services.ts');
		expect(s.USING_MOCK).toBe(true);
		expect(s.CAN_TRY_DEMO).toBe(false);
		expect(s.isDemoDoc('ab'.repeat(32))).toBe(true);
		expect(s.getEngine().canResume).toBeUndefined();
	});
});
