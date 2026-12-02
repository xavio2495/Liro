import { mount } from 'svelte';
import App from './App.svelte';
import { createApprovals } from './lib/approvals.ts';
import { vaultChain } from './lib/chain/live.ts';
import { openDoor } from './lib/channel.ts';
import { VaultService } from './lib/service.ts';
import { indexedDbStore } from './lib/store.ts';
import { Vault } from './lib/vault.ts';
import { browserAuthenticator } from './lib/webauthn.ts';
import './app.css';

// The one origin this vault serves is fixed when it is built. A build without it opens no door at all.
const appOrigin = (import.meta.env.VITE_LIRO_APP_ORIGIN as string | undefined) || undefined;
const chain = vaultChain();

const vault = new Vault({
	auth: browserAuthenticator(),
	store: indexedDbStore(),
	origin: location.origin,
	now: () => Math.floor(Date.now() / 1000)
});
const approvals = createApprovals();
let setFingerprint: (v: string) => void = () => {};
const service = new VaultService({
	vault,
	// the vault's own chain reads, never the page's: a missing deployment is a refusal, not a guess
	chain: async () => {
		if (!chain) throw new Error('no deployment');
		return chain.verifyContext();
	},
	approve: (a) => approvals.ask(a),
	now: () => Math.floor(Date.now() / 1000),
	notice: (n) => setFingerprint(n.value)
});

openDoor({ appOrigin, opener: window.opener, service, target: window });

mount(App, {
	target: document.getElementById('app') as HTMLElement,
	props: {
		vault,
		approvals,
		appOrigin,
		bindFingerprint: (f: (v: string) => void) => (setFingerprint = f)
	}
});
