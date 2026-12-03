// Carries what the signer's setup panel says into the send. The room and the cards go into what is sealed, so a change to
// them after a failed attempt gives that attempt up (SendFlow.revise). Setting up is not changing: a send continued from the
// browser keeps its saved room and people while the signer is connected and the cards are chosen again.
import type { SendFlow } from './flow.ts';
import type { PeopleSetup } from './peopleSetup.ts';

const text = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export function followSetup(
	setup: PeopleSetup,
	flow: SendFlow,
	changed: () => void = () => {}
): () => void {
	const cardsNow = () => new Map(setup.cards.map((c) => [c.account, text(c.bytes)]));
	let cards = cardsNow();
	let room = setup.room ? text(setup.room) : null;
	return setup.subscribe(() => {
		changed();
		// another room than the one sealed for, or than the one set before; an emptied field is not yet another room
		const next = setup.room ? text(setup.room) : null;
		if (next !== null) {
			const was = flow.sealedRoom ?? room;
			if (was !== null && next !== was && flow.state.mode === 'people') flow.revise();
			room = next;
		}
		const before = cards;
		cards = cardsNow();
		for (const [account, bytes] of before) {
			const now = cards.get(account);
			if (now === undefined) flow.removePerson(account);
			else if (now !== bytes) flow.revise();
		}
		for (const account of cards.keys()) if (!before.has(account)) flow.addPerson(account);
		// with nothing sealed, the people of the send are exactly the cards chosen
		if (flow.holdsSealed) return;
		for (const account of cards.keys()) flow.addPerson(account);
		for (const person of flow.state.people) if (!cards.has(person)) flow.removePerson(person);
	});
}
