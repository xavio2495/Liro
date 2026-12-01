// What the demo knows about the documents "sent" in this page session, so a link made on the Send screen can be opened
// on the download screen. In-memory only: a reload forgets everything, which is what a demo should do. The real
// implementation has no library: everything comes from the gateway and the chain.
import type { Sender } from '../download/model.ts';

export interface LibraryEntry {
	docId: string;
	sender: Sender | null;
	recordedAt: number;
	availableUntil: number;
	files: Array<{ name: string; size: number }>;
	message?: string;
	/** Normalised passphrase, when the link has one. */
	passphrase?: string;
	bodyBlobId: string;
	/** The mock's link secret IS the fetch token (the real one derives it). */
	fetchToken: string;
	sharedWith: number | null;
}

export class MockLibrary {
	private m = new Map<string, LibraryEntry>();
	add(e: LibraryEntry) {
		this.m.set(e.docId, e);
	}
	get(docId: string) {
		return this.m.get(docId);
	}
	/** For tests and the demo's "make it expire" control. */
	patch(docId: string, patch: Partial<LibraryEntry>) {
		const e = this.m.get(docId);
		if (e) this.m.set(docId, { ...e, ...patch });
	}
	get size() {
		return this.m.size;
	}
}
