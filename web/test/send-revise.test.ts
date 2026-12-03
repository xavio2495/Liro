// What a failed attempt sealed was made for the choices of that moment. A change after the failure must reach what is sent.
import { GatewayError, mockGateway } from '@liro/gateway-client';
import { describe, expect, it, vi } from 'vitest';
import { sendErrors } from '../src/lib/copy/strings.ts';
import { mockEngine, type SendEngine, type SendRequest } from '../src/lib/send/engine.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import type { ResumedSend, ResumeStore } from '../src/lib/send/resumeStore.ts';

const file = (name: string) => ({ name, size: 10 });

async function make(o: { refuseLink?: boolean; resume?: ResumeStore } = {}) {
	const gateway = mockGateway({ config: { partSize: 64 * 1024 } });
	const net = { down: false, aborted: [] as string[], deleted: [] as string[] };
	const del = gateway.deleteBlob.bind(gateway);
	gateway.deleteBlob = async (id, token) => {
		net.deleted.push(id);
		return del(id, token);
	};
	const put = gateway.putPart.bind(gateway);
	gateway.putPart = async (req, bytes) => {
		if (net.down) throw new GatewayError('STORAGE_PUT_FAILED', 'down', 503);
		return put(req, bytes);
	};
	const abort = gateway.abortUpload.bind(gateway);
	gateway.abortUpload = async (id, cap) => {
		net.aborted.push(id);
		return abort(id, cap);
	};
	const mock = mockEngine({ maxMockBytes: 1000 });
	const sealed: SendRequest[] = [];
	const rec = { fail: false };
	const engine: SendEngine = {
		seal: async (req, signal, spool) => {
			if (o.refuseLink && req.mode === 'link')
				throw Object.assign(new Error('no'), { userMessage: 'Not by link here.' });
			sealed.push({ ...req, files: [...req.files], people: [...req.people] });
			return mock.seal(req, signal, spool);
		},
		record: async (s, signal, ctx) => {
			if (rec.fail) throw new Error('not yet');
			return mock.record(s, signal, ctx);
		}
	};
	const flow = new SendFlow({
		gateway,
		engine,
		cursor: memoryCursor(),
		sleep: async () => {},
		...(o.resume ? { resume: o.resume } : {})
	});
	await flow.init();
	return { flow, net, sealed, rec };
}

/** A send of two files to two people that stops during the upload. */
async function stopped() {
	const w = await make();
	w.flow.addFiles([file('a.txt'), file('b.txt')]);
	w.flow.setMode('people');
	w.flow.addPerson('qor1alice');
	w.flow.addPerson('qor1bob');
	w.net.down = true;
	await w.flow.send();
	expect(w.flow.state.phase).toBe('error');
	w.net.down = false;
	return w;
}

describe('after a failed send', () => {
	it('an unchanged retry continues with what was sealed', async () => {
		const w = await stopped();
		await w.flow.send();
		expect(w.flow.state.phase).toBe('done');
		expect(w.sealed).toHaveLength(1);
		expect(w.net.aborted).toEqual([]);
	});

	const changes: Array<[string, (f: SendFlow) => void]> = [
		['a file is removed', (f) => f.removeFile(1)],
		['a file is added', (f) => f.addFiles([file('c.txt')])],
		['a person is removed', (f) => f.removePerson('qor1bob')],
		['a person is added', (f) => f.addPerson('qor1carol')],
		['the way of sending changes', (f) => f.setMode('link')],
		['the expiry changes', (f) => f.setTtl(1)],
		['a password is asked for', (f) => f.setPassword(true)],
		['the download limit changes', (f) => f.setLimit(1)],
		['the message changes', (f) => f.setMessage('new words')]
	];
	for (const [what, change] of changes) {
		it(`${what}: the old sealed data is dropped, its upload abandoned, and the next send seals the new choice`, async () => {
			const w = await stopped();
			change(w.flow);
			expect(w.flow.state.error).toBeNull();
			expect(w.flow.state.phase).toBe('ready');
			expect(w.net.aborted).toHaveLength(1);
			await w.flow.send();
			expect(w.flow.state.phase).toBe('done');
			expect(w.sealed).toHaveLength(2);
			const now = w.sealed[1] as SendRequest;
			expect(now.files.map((f) => f.name)).toEqual(w.flow.state.files.map((f) => f.name));
			expect(now.people).toEqual(w.flow.state.people);
			expect(now.mode).toBe(w.flow.state.mode);
		});
	}

	it('choosing what is already chosen changes nothing', async () => {
		const w = await stopped();
		w.flow.setMode('people');
		w.flow.addPerson('qor1alice');
		w.flow.removePerson('qor1nobody');
		w.flow.setTtl(w.flow.state.ttlDays);
		w.flow.setPassword(false);
		w.flow.setLimit(null);
		w.flow.setMessage('');
		expect(w.flow.state.phase).toBe('error');
		expect(w.net.aborted).toEqual([]);
	});

	it('a refusal of one way of sending is cleared when the other is chosen', async () => {
		const w = await make({ refuseLink: true });
		w.flow.addFiles([file('a.txt')]);
		await w.flow.send();
		expect(w.flow.state.error?.message).toBe('Not by link here.');
		w.flow.setMode('people');
		expect(w.flow.state.error).toBeNull();
		expect(w.flow.state.phase).toBe('ready');
	});

	it('a finished upload nobody was asked to publish is deleted from storage', async () => {
		const w = await make();
		w.flow.addFiles([file('a.txt')]);
		w.rec.fail = true;
		await w.flow.send();
		expect(w.flow.state.error?.kind).toBe('notRecorded');
		w.flow.setMessage('another');
		expect(w.flow.state.phase).toBe('ready');
		expect(w.net.aborted).toEqual([]);
		await vi.waitFor(() => expect(w.net.deleted.length).toBeGreaterThan(0));
		expect(w.flow.state.earlier).toEqual([]);
	});

	it('a continued send whose files are no longer here asks for them again', async () => {
		const first = await stopped();
		let kept: ResumedSend | null = {
			sealed: await mockEngine({ maxMockBytes: 1000 }).seal({
				files: [file('a.txt')],
				mode: 'link',
				people: [],
				ttlDays: 7,
				downloadLimit: null
			}),
			request: {
				mode: 'link',
				people: [],
				ttlDays: 7,
				downloadLimit: null,
				message: '',
				files: [file('a.txt')]
			},
			upload: null,
			savedAt: 0
		};
		const resume = {
			load: async () => kept,
			clear: async () => void (kept = null),
			canHold: async () => false
		} as unknown as ResumeStore;
		const w = await make({ resume });
		w.net.down = true;
		await w.flow.continueSaved();
		expect(w.flow.state.phase).toBe('error');
		w.flow.setMode('people');
		expect(w.flow.state.files).toEqual([]);
		expect(w.flow.state.phase).toBe('empty');
		expect(w.flow.state.fileError).toBe(sendErrors.chooseAgain);
		await vi.waitFor(() => expect(kept).toBeNull());
		w.flow.addFiles([file('a.txt')]);
		expect(w.flow.state.fileError).toBeNull();
		expect(first.flow.state.phase).toBe('error');
	});
});
