// Argon2id for a passphrase link takes seconds and 64 MiB: off the main thread, so the page keeps responding. The input is
// the link key, the passphrase bytes and the signed parameters; the reply is the link secret. Nothing is stored here.
import { type DeriveInput, runDerive } from './argon-run.ts';

self.onmessage = (e: MessageEvent<DeriveInput>) => {
	const reply = runDerive(e.data);
	self.postMessage(reply);
};
