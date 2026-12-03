// What Liro does not do. Shown verbatim on the Limits page. Plain words
// in the default view: anything technical is under `details`. An item with `when` is shown only where its condition holds.
export interface Limit {
	title: string;
	body: string;
	/** Technical detail, collapsed by default. */
	details?: string;
	/** The condition the item applies under; shown with it, so nobody reads it as true everywhere. */
	when?: string;
}

export const LIMITS: ReadonlyArray<Limit> = [
	{
		title: 'Someone who can read a document can copy it',
		body: 'Anyone who can open a document can save it, photograph it or pass it on, and Liro cannot stop that. In rooms that require receipts, every download through Liro’s storage is signed by the person who made it, so there is a record of who fetched what. A receipt shows a device fetched it, not that anyone read it.'
	},
	{
		title: 'Removing someone is not instant, and it does not take back what they saved',
		body: 'Removing someone takes effect when it is recorded on QoreChain. Until the new version is recorded, someone who still holds the old access token can fetch the old version through Liro. Anything they already downloaded stays readable to them.'
	},
	{
		title: 'Some things are visible, and some are permanent',
		body: 'The chain shows that a room exists, who runs it, who may add documents, roughly how many members it has, how big documents are (rounded up) and when they change. In the default rooms it does not show who the members are or who opened what. Liro’s storage and mail services see network addresses, timing and sizes. Records on a public chain cannot be deleted, so the room’s administrator and the fact that a document was recorded stay public for good. Proof that someone opened a document goes through signed receipts, which are combined so the chain shows only the room, a combined fingerprint, a count and a time window, never a name. A room with a public member list can also offer an opening record that shows your address, and it is labelled “public: shows your address”.'
	},
	{
		title: 'Authenticity depends on the on-chain record',
		body: 'Who sent a document, which version is current and what it was recorded as all come from the room’s contract on QoreChain, never from the file itself. If the owner’s key or the contract is compromised, so is the room.'
	},
	{
		title: 'The encryption is standard, not custom',
		body: 'Liro uses well known encryption and adds checks on top, so a file cannot be quietly swapped for another one under a different key. It does not invent its own encryption.',
		details:
			'The body is AES-256-GCM in 1 MiB chunks under a key derived with KMAC256, and a commitment to that key and the document’s context is checked before any chunk is decrypted, so the ciphertext cannot be presented under two keys. Each recipient’s copy of the key is wrapped with QoreSeal’s ML-KEM-1024 and X25519 hybrid, with Liro’s context bound in. Liro does not use HPKE because no standard HPKE key exchange matches the chain’s ML-KEM-1024 and X25519 keys.'
	},
	{
		title: 'You have to trust the page you load',
		body: 'Whoever serves the Liro web page could ship a modified page that reads what you open. Keys never live in the page: they stay in your signer or a separate vault. Each release is reproducible, with a published fingerprint you can check, but using the web app means trusting the page you load. The command line, or a copy of the site you run yourself, removes that trust. Whatever displays a document can see it, so a compromised browser or extension can read what you open.'
	},
	{
		title: 'Recipient cards expire, but a card already used is already used',
		body: 'A card, which tells a sender how to encrypt for you, expires after 7 days by default (a sender can choose from 1 to 30) and can be revoked straight away. A sender who sealed a document before the revocation was recorded has already encrypted it to the old card.'
	},
	{
		title: 'Quantum-safe signing, classical write access',
		body: 'Who wrote a document is proved with a quantum-safe signature. Permission to change a room on the chain still rests on ordinary keys that can only act inside short windows opened by a quantum-safe signature. A stolen ordinary key inside an open window could pause a room or record junk, which readers flag as unsigned. It could not forge a document.',
		details:
			'Authorship rests on the uploader’s ML-DSA-87 key. Write access to the room contract rests on classical secp256k1 keys, usable only inside windows that an ML-DSA-signed transaction opens. Team rooms use a k-of-n council with a timelock. QoreChain mainnet has no post-quantum signature check inside contracts, so none of this is claimed for mainnet.'
	},
	{
		title: 'Facts from the chain come from one operator',
		body: 'The pages read QoreChain through one public node. On the Verify page you can also check a file’s chain records against the chain’s signed block headers, so a node that lies about them is caught. That check is something you ask for, covers what the chain stores and not its event history, and is not quantum-safe, because the validators sign with ordinary keys. The other pages still believe the node. One operator runs the public endpoints and the page cannot yet ask a second one, so a node that is wrong and consistent with itself would go unnoticed.',
		details:
			'The header check starts from a checkpoint pinned in the page (14-day trusting period; the newest verified header is then kept in the browser), requires Ed25519 commit signatures from more than two thirds of the validators’ voting power, and proves contract storage, the contract’s code hash and registered keys against the app hash. Events and logs are not committed in a header. No independent witness is configured. A checkpoint that has gone stale needs a new page release.'
	},
	{
		title: 'A link is a secret',
		body: 'Anyone who has a link (and its password, if there is one) can read the file until it expires or the link is stopped. A file sent by link from someone with no account shows “sender unverified”.'
	},
	{
		title: 'The storage service can withhold a file, not change it',
		body: 'The storage service holds only encrypted files and never has the keys. It can see sizes, timing and download counts, and it can withhold a file but not change it unnoticed. It cannot tell when a person’s access ends, because that is hidden inside the sealed member list, so the page checks it.'
	},
	{
		title: 'A host can take a link down',
		body: 'Whoever runs the storage can remove a link, and can be asked to by anyone who reports it. It cannot read what is in it, and it cannot remove the record of the document on QoreChain.'
	},
	{
		title: 'Previews are made from the sender’s file, in the sender’s browser',
		body: 'A preview is a small image of a picture or of a PDF’s first page, sealed for the same people as the document, so anyone who may open the document sees it. A PDF is read by a bundled copy of Mozilla’s pdf.js in a worker; the extra content policy that keeps that worker off the network is a header, which only a host that serves the site’s header file applies. Encrypted PDFs and pages that use JPEG 2000 or JBIG2 images get no preview or a partial one.'
	},
	{
		title: 'If you lose or leak your keys',
		body: 'Opening a document needs your seal key, held in your signer’s encrypted keystore. Your recovery phrase is only needed to restore the account and to sign as it. If a key leaks, changing it protects documents sealed afterwards. Documents sealed to the old key before it leaked stay exposed.'
	},
	{
		title: 'The passkey vault shares your encryption key',
		when: 'You open documents with the passkey vault instead of the signer.',
		body: 'The vault, a separate page that keeps a key behind your passkey, can open your documents but cannot sign as you. It holds the same encryption key your signer uses, so if the vault is compromised it can read every document sealed to that key. Changing to a new key protects documents sealed afterwards, not the ones already sealed.',
		details:
			'The vault holds a decrypt-only copy of the seal seed of the account’s current KEM generation, wrapped by a key that only a WebAuthn PRF passkey assertion releases. x/pqc registers one ML-KEM key per account, so the vault cannot have its own. It holds no mnemonic and no account ML-DSA key, and cannot sign manifests; it signs only receipts, with a device key certified by the account.'
	},
	{
		title: 'A second copy on a mirror',
		when: 'A room has a mirror turned on.',
		body: 'A second copy of the encrypted files is kept by the mirror’s provider. Liro deletes it at the same time as the main copy, but the provider may keep encrypted remnants for a period it does not publish. Removing a member re-encrypts files from then on, and the older encrypted copy on a mirror can still be opened by anyone who held the old key.'
	},
	{
		title: 'A warning about an earlier send lasts only as long as the page',
		body: 'If a send to people fails after your signer may have been asked to record it, and you then change it, the page says that the earlier send may still be recorded for the earlier recipients, and offers to check QoreChain and to delete its files. The warning is held only in the open page: after a reload it is gone, although the earlier send may still be recorded and its files stay in storage until they expire.'
	},
	{
		title: 'Testnet only',
		body: 'Liro runs on the QoreChain test network until an outside audit is done. Nothing here has been reviewed for the main network, where some of the chain’s features do not exist.'
	}
];
