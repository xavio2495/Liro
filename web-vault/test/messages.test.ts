import { describe, expect, it } from 'vitest';
import {
	acceptHello,
	MAX_ENVELOPE_BYTES,
	parseRequest,
	PROTOCOL_VERSION
} from '../src/lib/messages.ts';

const APP = 'https://app.example';
const opener = { name: 'the opener' };
const hello = { type: 'hello', version: PROTOCOL_VERSION };
const bytes = (n: number) => new Uint8Array(n);

describe('who may open the channel', () => {
	it('only the app origin, from the window that opened the vault, with the right hello', () => {
		expect(acceptHello({ origin: APP, source: opener, data: hello }, APP, opener)).toBe(true);
		expect(
			acceptHello({ origin: 'https://evil.example', source: opener, data: hello }, APP, opener)
		).toBe(false);
		expect(
			acceptHello({ origin: APP + '.evil.example', source: opener, data: hello }, APP, opener)
		).toBe(false);
		expect(acceptHello({ origin: APP, source: { other: 1 }, data: hello }, APP, opener)).toBe(
			false
		);
		expect(acceptHello({ origin: APP, source: opener, data: hello }, APP, null)).toBe(false);
		expect(acceptHello({ origin: APP, source: null, data: hello }, APP, null)).toBe(false);
		expect(
			acceptHello({ origin: APP, source: opener, data: { type: 'hello', version: 2 } }, APP, opener)
		).toBe(false);
		expect(acceptHello({ origin: APP, source: opener, data: { type: 'open' } }, APP, opener)).toBe(
			false
		);
		expect(acceptHello({ origin: APP, source: opener, data: null }, APP, opener)).toBe(false);
		expect(acceptHello({ origin: APP, source: opener, data: 'hello' }, APP, opener)).toBe(false);
	});
});

describe('requests are parsed strictly', () => {
	it('accepts each type with exactly its fields', () => {
		expect(parseRequest({ id: 1, type: 'status' })).toEqual({
			ok: true,
			id: 1,
			req: { type: 'status' }
		});
		expect(parseRequest({ id: 2, type: 'enrol-begin' }).ok).toBe(true);
		expect(parseRequest({ id: 3, type: 'reset' }).ok).toBe(true);
		const open = parseRequest({ id: 4, type: 'open', docId: 'ab'.repeat(32), envelope: bytes(10) });
		expect(open.ok).toBe(true);
		expect(
			parseRequest({
				id: 5,
				type: 'sign-receipt',
				roomId: bytes(32),
				docId: bytes(32),
				contentId: bytes(16),
				kind: 1,
				ts: 5n
			}).ok
		).toBe(true);
		expect(
			parseRequest({
				id: 6,
				type: 'enrol-finish',
				wrappedSeed: bytes(1628),
				deviceCard: bytes(300),
				cardHash: bytes(32),
				deviceList: bytes(300),
				listSeq: 1n,
				sealKeyHash: bytes(32),
				expiresAt: 9n
			}).ok
		).toBe(true);
	});

	it('refuses everything else with a reason, never throwing', () => {
		const bad: unknown[] = [
			null,
			undefined,
			'status',
			42,
			[],
			{},
			{ id: 'x', type: 'status' },
			{ id: -1, type: 'status' },
			{ id: 1.5, type: 'status' },
			{ id: 1 },
			{ id: 1, type: 'launch-missiles' },
			{ id: 1, type: '__proto__' },
			{ id: 1, type: 'constructor' },
			{ id: 1, type: 'status', extra: 1 },
			{ id: 1, type: 'open', docId: 'AB'.repeat(32), envelope: bytes(10) },
			{ id: 1, type: 'open', docId: 'ab'.repeat(31), envelope: bytes(10) },
			{ id: 1, type: 'open', docId: 'ab'.repeat(32), envelope: bytes(0) },
			{ id: 1, type: 'open', docId: 'ab'.repeat(32), envelope: new Array(10).fill(0) },
			{ id: 1, type: 'open', docId: 'ab'.repeat(32), envelope: bytes(MAX_ENVELOPE_BYTES + 1) },
			{
				id: 1,
				type: 'sign-receipt',
				roomId: bytes(31),
				docId: bytes(32),
				contentId: bytes(16),
				kind: 1,
				ts: 5n
			},
			{
				id: 1,
				type: 'sign-receipt',
				roomId: bytes(32),
				docId: bytes(32),
				contentId: bytes(16),
				kind: 3,
				ts: 5n
			},
			{
				id: 1,
				type: 'sign-receipt',
				roomId: bytes(32),
				docId: bytes(32),
				contentId: bytes(16),
				kind: 1,
				ts: 5
			},
			{
				id: 1,
				type: 'sign-receipt',
				roomId: bytes(32),
				docId: bytes(32),
				contentId: bytes(16),
				kind: 1,
				ts: -1n
			},
			{
				id: 1,
				type: 'enrol-finish',
				wrappedSeed: bytes(1627),
				deviceCard: bytes(1),
				cardHash: bytes(32),
				deviceList: bytes(1),
				listSeq: 1n,
				sealKeyHash: bytes(32),
				expiresAt: 1n
			},
			{
				id: 1,
				type: 'enrol-finish',
				wrappedSeed: bytes(1628),
				deviceCard: bytes(16_385),
				cardHash: bytes(32),
				deviceList: bytes(1),
				listSeq: 1n,
				sealKeyHash: bytes(32),
				expiresAt: 1n
			}
		];
		for (const b of bad) {
			const r = parseRequest(b);
			expect(
				r.ok,
				JSON.stringify(b, (_k, v) =>
					typeof v === 'bigint' ? String(v) : v instanceof Uint8Array ? `bytes(${v.length})` : v
				)
			).toBe(false);
		}
	});
});
