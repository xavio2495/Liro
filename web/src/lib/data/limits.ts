// What Liro does not do. Shown verbatim on the Limits page; the README lists the same eleven items.
export const LIMITS: ReadonlyArray<{ title: string; body: string; details?: string }> = [
	{
		title: 'Someone who can read a document can leak it',
		body: 'A member can copy what they decrypted, or the key they hold.'
	},
	{
		title: 'Revocation does not reach copies already downloaded',
		body: "Removing a member moves the room to a new epoch and later documents are sealed without them. What they already hold stays readable to them. The checks only stop a replay being passed off as the room's current document."
	},
	{
		title: 'Membership and activity are visible',
		body: 'Member addresses, key hashes, the body size and its location (uri) are in the manifest in the clear. The contract log shows who was granted access and who reported fetching a document, and when; a fetch is only logged if the member chooses to report it. There is no hidden-participation mode.'
	},
	{
		title: 'Authenticity depends on the on-chain record',
		body: "Uploader, manifest hash and epoch come from the room contract, never from the file. If the owner's key or the contract is compromised, so is the room. A caller that takes those values from the envelope loses every guarantee above."
	},
	{
		title: 'The encryption is standard, not custom',
		body: 'Liro uses well known encryption and adds checks on top, so a file cannot be quietly swapped for another one under a different key. It does not invent its own encryption. The extra checks are tested, but the attack they guard against is not shown in the demo.',
		details:
			"The file itself is still encrypted with AES-256-GCM. Liro commits to the key (a hash of it in the signed manifest) and pins the ciphertext hash, but it does not replace GCM with a fully committing cipher, and it relies on QoreSeal's key exchange construction rather than its own HPKE transcript. Defence against key-equivocation is built in and unit-tested; the attack itself is not demonstrated in the demo."
	},
	{
		title: 'You have to trust the page you load',
		body: 'Whoever serves the Liro web page could ship a modified page that reads what you open. Keys never live in the page: they stay in your signer or a separate vault. Each release is reproducible, with a published fingerprint you can check, but using the web app means trusting the page you load. The command line, or a copy of the site you run yourself, removes that trust. The page can check who signed a document and for whom; only a member using the local signer can open it.'
	},
	{
		title: 'Recipient cards have no expiry',
		body: 'Only an issue date. Liro enforces a 30-day maximum age, but a card cannot be revoked inside that window.'
	},
	{
		title: 'One gateway, no light client',
		body: "Every on-chain fact (the contract record, the key registry, the contract's code hash) comes from one HTTPS gateway, with no light client and no second source. A compromised gateway could serve a matching forged key and record. Pinning the contract's code hash and the owner's key fingerprint stops a different contract or a different owner key being substituted; it does not make the gateway's answers independent."
	},
	{
		title: "Previews are made from the sender's file, in the sender's browser",
		body: "A preview is a small image of a picture or of a PDF's first page, sealed for the same people as the document, so anyone who may open the document sees it. A PDF is read by a bundled copy of Mozilla's pdf.js in a worker; the extra content policy that keeps that worker off the network is a header, which only a host that serves the site's header file applies. Encrypted PDFs and pages that use JPEG 2000 or JBIG2 images get no preview or a partial one."
	},
	{
		title: 'A host can take a link down',
		body: 'The storage service holds only encrypted files and never has the keys. It can see sizes, timing and download counts, and it can withhold a file but not change it unnoticed. Whoever runs it can remove a link, and can be asked to by anyone who reports it. It cannot read what is in it, and it cannot remove the record of the document on QoreChain.'
	},
	{
		title: 'Testnet only',
		body: 'Nothing has been reviewed for mainnet, where custom precompiles and the qor_ RPC namespace do not exist.'
	}
];
