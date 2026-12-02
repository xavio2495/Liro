// A bridge in memory, built from the signer's own transcript functions: it checks what the page sent (proofs, MACs, the
// order of sequence numbers) and signs what it answers. Routes are supplied by the test.
import { mlkemDecapsulate, sealKeysFromSeed } from '@qorechain/qoreseal';
import { b64u, unb64u } from '../../src/lib/bridge/crypto.ts';
import * as sc from '../../../packages/signer/src/bridge/crypto.ts';
import * as st from '../../../packages/signer/src/bridge/transcript.ts';

export const CODE = 'abandon ability able about above absent absorb abstract';
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export interface RouteAnswer {
	status?: number;
	result?: unknown;
	error?: { code: string; message: string };
}
/** What a route may need beyond the request body: its place in the session and a way to seal a field of its answer. */
export interface RouteMeta {
	path: string;
	seq: bigint;
	reqMac: Uint8Array;
	/** A sealed field of this answer: key per (s2c, seq), bound to the path and the request MAC. */
	seal(value: unknown): string;
}
export type Route = (
	body: Record<string, unknown>,
	meta: RouteMeta
) => Promise<RouteAnswer> | RouteAnswer;

export function bridgeDouble(o: {
	address: string;
	routes?: Record<string, Route>;
	origin?: string;
}) {
	const origin = o.origin ?? 'https://app.example';
	const seal = sealKeysFromSeed(rnd(32));
	const nb = rnd(32);
	let np: Uint8Array = new Uint8Array(0);
	let key: Uint8Array | null = null;
	let lastSeq = 0n;
	/** In the order the bridge SAW them: sequence number, path, and whether an earlier request was still in flight. */
	const seen: Array<{ seq: bigint; path: string; overlapped: boolean }> = [];
	let inFlight = 0;
	const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
	const f = (async (url: string, init: RequestInit) => {
		const path = new URL(url).pathname;
		const headers = Object.fromEntries(
			Object.entries((init.headers ?? {}) as Record<string, string>).map(([k, v]) => [
				k.toLowerCase(),
				v
			])
		);
		const bytes = init.body ? new Uint8Array(init.body as Uint8Array) : new Uint8Array(0);
		const text = new TextDecoder().decode(bytes);
		if (path === '/v2/pair/start') {
			np = unb64u(JSON.parse(text).Np, 32);
			return json(200, {
				ok: true,
				result: { pairingId: 'p', Nb: b64u(nb), pk: b64u(seal.mlkemPublicKey), bridgeId: 'b1' }
			});
		}
		if (path === '/v2/pair/finish') {
			const b = JSON.parse(text);
			const ct = unb64u(b.ct, 1568);
			const k0 = st.pairKey(CODE, np, nb, seal.mlkemPublicKey, origin);
			if (!sc.equalCt(st.pageProof(k0, ct, np, nb), unb64u(b.proofP, 32)))
				return json(403, {
					ok: false,
					error: {
						code: 'PAIRING_FAILED',
						message: 'the pairing proof did not verify (wrong code)'
					}
				});
			key = st.sessionKeyOf(k0, mlkemDecapsulate(seal.mlkemSecretKey, ct), ct, np, nb);
			const reply = {
				sessionId: 'sess',
				expiresAt: 99999n,
				network: 'diana',
				address: o.address,
				bridgeId: 'b1'
			};
			return json(200, {
				ok: true,
				result: {
					...reply,
					expiresAt: '99999',
					proofB: b64u(st.bridgeProof(key, reply, unb64u(b.proofP, 32), np, nb))
				}
			});
		}
		const k = key as Uint8Array;
		const seq = BigInt(headers['x-liro-seq'] ?? '0');
		const mac = sc.requestMac(k, { method: init.method as string, path, seq, body: bytes, origin });
		const sign = (status: number, body: unknown) => {
			const out = new TextEncoder().encode(JSON.stringify(body));
			return new Response(out, {
				status,
				headers: { 'x-liro-rmac': b64u(sc.responseMac(k, mac, status, out)) }
			});
		};
		if (!sc.equalCt(mac, unb64u(headers['x-liro-mac'], 32)) || seq <= lastSeq)
			return sign(401, {
				ok: false,
				error: { code: 'BAD_TOKEN', message: 'out of order or forged' }
			});
		lastSeq = seq;
		seen.push({ seq, path, overlapped: inFlight > 0 });
		inFlight++;
		try {
			const route = o.routes?.[path];
			if (!route)
				return sign(404, { ok: false, error: { code: 'NOT_FOUND', message: 'no such route' } });
			if (init.signal?.aborted) throw new DOMException('aborted', 'AbortError');
			const a = await route(JSON.parse(text || '{}'), {
				path,
				seq,
				reqMac: mac,
				seal: (v) =>
					sc.sealField(
						k,
						's2c',
						seq,
						sc.aadResponse(path, seq, mac),
						new TextEncoder().encode(JSON.stringify(v))
					)
			});
			if (a.error) return sign(a.status ?? 400, { ok: false, error: a.error });
			return sign(a.status ?? 200, { ok: true, result: a.result });
		} finally {
			inFlight--;
		}
	}) as unknown as typeof fetch;
	return { f, seen, origin };
}
