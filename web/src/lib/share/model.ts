// The share dialog's logic, without a framework: who can open a document, the link and its options. Changes to the
// link go to the gateway with the document's delete token (it also authorises changing or withdrawing a blob), so
// "Stop sharing" really stops new downloads; changes to people are the sender's own list (the chain shows only
// commitments in a hidden-roster room). Removing a person is a new version of the document; the real engine does that
// (rotation), and the dialog says plainly what it can and cannot take back.
import type { GatewayClient } from '@liro/gateway-client';

export interface Person {
	id: string;
	name?: string;
	/** Days until this person's access ends; null = never. */
	expiresInDays: number | null;
}

export interface LinkState {
	on: boolean;
	ttlDays: number;
	/** Download sessions allowed, or null for no limit. */
	limit: number | null;
}

export interface ShareState {
	people: Person[];
	link: LinkState;
	busy: boolean;
	error: string | null;
}

export interface ShareDeps {
	gateway: GatewayClient;
	/** The blob ids and the delete token of the document being shared. */
	blobIds: string[];
	deleteToken: string;
	ttlChoices: number[];
	initial?: Partial<ShareState>;
	/** The real engine re-seals for the new member set; the demo records the change only. */
	onPeopleChanged?: (people: Person[]) => Promise<void> | void;
}

export class ShareModel {
	private s: ShareState;
	private listeners = new Set<() => void>();

	constructor(private readonly deps: ShareDeps) {
		this.s = {
			people: [],
			link: { on: true, ttlDays: 7, limit: null },
			busy: false,
			error: null,
			...deps.initial
		};
	}
	get state(): Readonly<ShareState> {
		return this.s;
	}
	subscribe(fn: () => void) {
		this.listeners.add(fn);
		return () => void this.listeners.delete(fn);
	}
	private set(p: Partial<ShareState>) {
		this.s = { ...this.s, ...p };
		for (const l of this.listeners) l();
	}

	async addPerson(id: string, name?: string) {
		const v = id.trim();
		if (!v || this.s.people.some((p) => p.id === v)) return;
		const people = [...this.s.people, { id: v, ...(name ? { name } : {}), expiresInDays: null }];
		this.set({ people });
		await this.deps.onPeopleChanged?.(people);
	}

	async removePerson(id: string) {
		const people = this.s.people.filter((p) => p.id !== id);
		this.set({ people });
		await this.deps.onPeopleChanged?.(people);
	}

	async setPersonExpiry(id: string, days: number | null) {
		const people = this.s.people.map((p) => (p.id === id ? { ...p, expiresInDays: days } : p));
		this.set({ people });
		await this.deps.onPeopleChanged?.(people);
	}

	/** Apply a change to every blob of the document, one at a time. A failure leaves the screen as it was. */
	private async patchAll(body: {
		ttlDays?: number;
		downloadLimit?: number | null;
		withdraw?: true;
	}) {
		this.set({ busy: true, error: null });
		try {
			for (const id of this.deps.blobIds)
				await this.deps.gateway.patchBlob(id, this.deps.deleteToken, body);
			return true;
		} catch (e) {
			this.set({
				error:
					(e as { code?: string }).code === 'CONFLICT'
						? 'This file has already expired, so it cannot be changed.'
						: "We couldn't save that change. Try again."
			});
			return false;
		} finally {
			this.set({ busy: false });
		}
	}

	async setLinkTtl(days: number) {
		if (!this.deps.ttlChoices.includes(days)) return;
		if (await this.patchAll({ ttlDays: days }))
			this.set({ link: { ...this.s.link, ttlDays: days } });
	}

	async setLinkLimit(limit: number | null) {
		if (await this.patchAll({ downloadLimit: limit }))
			this.set({ link: { ...this.s.link, limit } });
	}

	/** Stop sharing the link: the gateway refuses every later download for it. Turning it back on needs a new link. */
	async stopLink() {
		if (await this.patchAll({ withdraw: true })) this.set({ link: { ...this.s.link, on: false } });
	}
}
