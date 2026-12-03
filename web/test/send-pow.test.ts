// The hosted storage service admits an anonymous upload only with a proof of work. The page's send must solve it.
import { mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { mockEngine } from '../src/lib/send/engine.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';

describe('uploading to a service that asks for proof of work', () => {
	it('the test double asks for it unless told otherwise, and refuses an upload without it', async () => {
		const gateway = mockGateway();
		expect((await gateway.config()).powRequired).toBe(true);
		await expect(
			gateway.initUpload({ blobs: [{ role: 'body', size: 10, deleteVerifier: 'a'.repeat(64) }] })
		).rejects.toMatchObject({ code: 'POW_REQUIRED' });
	});

	it('a send solves it and goes through', async () => {
		const gateway = mockGateway({ config: { powRequired: true, partSize: 64 * 1024 } });
		const asked: Array<unknown> = [];
		const init = gateway.initUpload.bind(gateway);
		gateway.initUpload = (req) => {
			asked.push(req.pow);
			return init(req);
		};
		const flow = new SendFlow({
			gateway,
			engine: mockEngine({ maxMockBytes: 1000 }),
			cursor: memoryCursor(),
			sleep: async () => {}
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 10 }]);
		await flow.send();
		expect(flow.state.error).toBeNull();
		expect(flow.state.phase).toBe('done');
		expect(asked).toHaveLength(1);
		expect(asked[0]).toMatchObject({ challenge: expect.any(String), x: expect.any(String) });
	});

	it('a cancel while it is being solved opens no upload', async () => {
		const gateway = mockGateway();
		let opened = 0;
		const init = gateway.initUpload.bind(gateway);
		gateway.initUpload = (req) => (opened++, init(req));
		const pow = gateway.pow.bind(gateway);
		let cancel: () => void = () => {};
		gateway.pow = async (n) => {
			const c = await pow(n);
			cancel();
			return c;
		};
		const flow = new SendFlow({
			gateway,
			engine: mockEngine({ maxMockBytes: 1000 }),
			cursor: memoryCursor(),
			sleep: async () => {}
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 10 }]);
		cancel = () => void flow.cancel();
		await flow.send();
		expect(opened).toBe(0);
		expect(flow.state.phase).toBe('ready');
	});
});
