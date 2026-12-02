// What a send to specific people needs besides the files: the paired signer, the room, and each recipient's card. The page
// keeps no key. Cards are files the recipients (or their signer's `keys card`) produced: raw card v2 bytes, checked here only for
// being a card for this chain; the signer verifies every one against the chain itself before it signs anything.
import { v2 } from '@liro/envelope';
import type { RoomsViews } from '../chain/views.ts';
import type { SignerSession } from './signerSession.ts';

export interface PickedCard {
	account: string;
	displayName: string;
	bytes: Uint8Array;
}

export const MAX_RECIPIENTS = 256;
const HEX64 = /^(?:0x)?([0-9a-fA-F]{64})$/;
const fromHex = (h: string) =>
	Uint8Array.from(h.match(/../g) as string[], (x) => Number.parseInt(x, 16));

export interface PeopleSetupDeps {
	session: SignerSession;
	/** The chain the cards must be for. */
	chainId: string;
	/** Whether a real gateway is configured for uploads; without one a people send would anchor a document nobody can fetch. */
	hasRealGateway: boolean;
	/** The page's own read of the chain, to confirm what the signer anchored. */
	views: Pick<RoomsViews, 'getDocument'> | null;
}

export class PeopleSetup {
	room: Uint8Array | null = null;
	roomText = '';
	cards: PickedCard[] = [];
	/** Which step the person is being asked to confirm at the signer's terminal right now. */
	waiting: 'seal' | 'anchor' | null = null;
	private listeners = new Set<() => void>();

	constructor(private readonly deps: PeopleSetupDeps) {
		deps.session.subscribe(() => this.emit());
	}
	subscribe(f: () => void): () => void {
		this.listeners.add(f);
		return () => this.listeners.delete(f);
	}
	private emit() {
		for (const f of this.listeners) f();
	}

	get session(): SignerSession {
		return this.deps.session;
	}
	get views(): PeopleSetupDeps['views'] {
		return this.deps.views;
	}

	setWaiting(step: 'seal' | 'anchor' | null) {
		if (this.waiting === step) return;
		this.waiting = step;
		this.emit();
	}

	/** Accepts a room id as 64 hex characters (with or without 0x). Returns an error sentence, or null. */
	setRoom(text: string): string | null {
		this.roomText = text.trim();
		const m = HEX64.exec(this.roomText);
		if (!m) {
			this.room = null;
			this.emit();
			return this.roomText === '' ? null : 'A room id is 64 hexadecimal characters.';
		}
		this.room = fromHex((m[1] as string).toLowerCase());
		this.emit();
		return null;
	}

	/** Adds a recipient from a card file. Returns an error sentence, or null. */
	addCard(bytes: Uint8Array): string | null {
		let card: ReturnType<typeof v2.decodeCardV2>;
		try {
			card = v2.decodeCardV2(bytes);
		} catch {
			return 'This is not a Liro recipient card.';
		}
		if (card.chainId !== this.deps.chainId)
			return `This card is for ${card.chainId}, not ${this.deps.chainId}.`;
		if (this.cards.some((c) => c.account === card.account)) return null; // the same person twice is one person
		if (this.cards.length >= MAX_RECIPIENTS) return `At most ${MAX_RECIPIENTS} people at a time.`;
		this.cards = [
			...this.cards,
			{ account: card.account, displayName: card.displayName, bytes: bytes.slice() }
		];
		this.emit();
		return null;
	}
	removeCard(account: string) {
		this.cards = this.cards.filter((c) => c.account !== account);
		this.emit();
	}

	/** What is still missing before a real send can start, in the order the person would do it. */
	blockers(): string[] {
		const out: string[] = [];
		if (!this.deps.hasRealGateway)
			out.push('This page has no storage service set up for real sends.');
		if (!this.deps.views) out.push('This page cannot read the chain.');
		if (this.deps.session.state.phase !== 'paired') out.push('Connect your signer.');
		if (!this.room) out.push('Enter the room.');
		if (this.cards.length === 0) out.push('Add a card for each person.');
		return out;
	}
	get ready(): boolean {
		return this.blockers().length === 0;
	}
}
