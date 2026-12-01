// The services the Send and download screens talk to. While the real gateway, sealing engine and verifier are not
// deployed, this is a set of in-memory test doubles, and the pages say so on screen (DemoBanner). Switching to the real
// ones is this file only: `USING_MOCK` becomes false and the three factories below return the real implementations.
import { policyFetch } from '@liro/envelope';
import { type GatewayClient, httpGateway, mockGateway } from '@liro/gateway-client';
import { mockDocSource } from './download/mockSource.ts';
import type { DocSource } from './download/model.ts';
import { MockLibrary } from './mock/library.ts';
import { mockEngine, type SendEngine } from './send/engine.ts';

const env = import.meta.env as Record<string, string | undefined>;

/** True until the real services exist. A build can force the real gateway with VITE_LIRO_GATEWAY=<url>. */
export const USING_MOCK = !env.VITE_LIRO_GATEWAY;

let gateway: GatewayClient | undefined;
const library = new MockLibrary();
let docSource: DocSource | undefined;
let engine: SendEngine | undefined;

export function getGateway(): GatewayClient {
	gateway ??= USING_MOCK
		? mockGateway({ config: { partSize: 1024 * 1024 } })
		: httpGateway(env.VITE_LIRO_GATEWAY as string, policyFetch());
	return gateway;
}

export function getEngine(): SendEngine {
	// The real sealing engine arrives after gate G1; until then even a "real" gateway gets only the mock's random bytes.
	engine ??= mockEngine({ recordDelayMs: 900, library });
	return engine;
}

export function getDocSource(): DocSource {
	// The real source (gateway resolve + the page's own chain read + verifyEnvelopePublic v2) arrives after gate G1.
	docSource ??= mockDocSource({ gateway: getGateway(), library });
	return docSource;
}
