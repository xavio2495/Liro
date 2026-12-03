// Every sentence a person sees on the Send, download and share screens, in one place, so the plain-language rules
// can be tested over all of them (strings.test.ts). Rules (UX-TEARDOWN §3.0): say what happened and what the reader
// can do; none of the internal nouns outside `proof`; dates come from the chain, never the sender's clock; if a check
// could not run, say so instead of "verified"; a verdict always carries a word, never colour alone.
// The `proof` group is the one exception: it sits behind "Show proof" and may use the technical names.

export const FORBIDDEN_OUTSIDE_PROOF = [
	'envelope',
	'manifest',
	'epoch',
	'hash',
	'ml-dsa',
	'kem',
	'anchor',
	'commitment',
	'merkle',
	'code hash',
	'gas',
	'ciphertext',
	'keypair'
] as const;

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export const sendCopy = {
	title: 'Send a file that proves who sent it',
	lede: 'Anyone you share it with can check it was not changed. Only they can open it.',
	drop: 'Drop files here',
	choose: 'Choose files',
	chooseFolder: 'or a folder',
	limits: (maxGb: string, days: number) => `Up to ${maxGb} · kept ${plural(days, 'day', 'days')}`,
	sendDisabled: 'Add a file first',
	sendDisabledPeople: 'Add at least one person',
	send: 'Send',
	remove: (name: string) => `Remove ${name}`,
	who: 'Who can open it',
	anyoneWithLink: 'Anyone with the link',
	specificPeople: 'Specific people',
	people: 'People',
	addPerson: 'Add by name or Liro ID',
	moreOptions: 'More options',
	expires: 'Available for',
	expiresOption: (d: number) => plural(d, 'day', 'days'),
	password: 'Password',
	passwordNone: 'No password',
	passwordGenerate: 'Add a password',
	passwordNote: 'We make a password of words for you. Send it separately from the link.',
	downloadLimit: 'Limit download sessions',
	downloadLimitNote: 'Counts people opening it, not how much they download.',
	downloadLimitNone: 'No limit',
	message: 'Message',
	messageNote: 'Optional. Only people who can open the file will see it.',
	sending: (n: number, size: string) => `Sending ${plural(n, 'file', 'files')} · ${size}`,
	progress: (pct: number) => `${pct} %`,
	timeLeft: (s: number) =>
		s < 60 ? `about ${Math.max(1, Math.round(s))} s left` : `about ${Math.round(s / 60)} min left`,
	keepOpen: 'Keep this tab open. If it closes, reopen this page and it continues.',
	keepOpenNoResume:
		'Keep this tab open until it finishes. This browser cannot keep your upload safe if the page closes.',
	resumeTitle: 'Finish an earlier send',
	resumeBody: (n: number, size: string) =>
		`You started sending ${plural(n, 'file', 'files')} (${size}) and it did not finish. It is already encrypted on this device.`,
	resumeContinue: 'Continue as sent',
	resumeDiscard: 'Start over',
	sealedFor: (names: string) => `This send was sealed for: ${names}`,
	sealedRoom: (room: string) => `Room ${room}`,
	asSealedBlocker: 'Load exactly the cards named above and enter that room, or start over.',
	cancel: 'Cancel',
	recording: 'Recording on QoreChain…',
	ready: 'Ready to share',
	copyLink: 'Copy link',
	copied: 'Copied',
	copyPassword: 'Copy password',
	passwordOnce: 'Send this separately. We cannot show it again.',
	recordedOn: (date: string) => `Recorded on QoreChain · ${date}`,
	availableUntil: (date: string) => `Available until ${date}`,
	shareMore: 'Share with more people',
	stopSharing: 'Stop sharing',
	notifyByEmail: 'Notify by email',
	notifyNote: 'We send the link only. The password is never in the email.',
	notifyOnlyPassword: 'Only links with a password can be sent by email.',
	notifyEmailLabel: 'Your email address',
	notifyEmailNote:
		'We send you a code to check it is yours. Replies and notices come to this address.',
	notifySendCode: 'Send code',
	notifyCodeLabel: 'The 6-digit code we emailed you',
	notifyVerify: 'Check code',
	notifyRecipientsLabel: 'Who should get the link? (up to 20 email addresses, separated by commas)',
	notifyWatch: 'Tell me when someone opens it',
	notifyPrivacy:
		"To send this, we give the Liro mail service the document's address and these email addresses. It uses them to send the mail and to tell you when it is opened, and keeps only a scrambled copy of the recipients' addresses for up to 30 days to stop abuse.",
	notifySend: 'Send the link',
	notifyDone: (n: number) =>
		`The link was sent to ${n === 1 ? '1 address' : `${n} addresses`}. Send the password separately.`,
	notifyWatching: 'We will tell you when someone opens it, and before it expires.',
	notifyDemo: 'Demo: the code is 000000 and nothing is really sent.',
	soleSender: 'Sender not identified',
	tryDemo: 'Try it without a signer (demo, nothing is uploaded)',
	sendForReal: 'Leave the demo and send for real',
	demoLinkOnly:
		'The demo sends by link. Sending to named people is a real send and needs your signer.',
	recordedDemo: (date: string) => `Recorded by the demo’s stand-in, not on QoreChain · ${date}`,
	openDemoLink: 'Open the demo link',
	earlierMaybe: 'Your earlier send may still be recorded for the earlier recipients.',
	earlierCheck: 'Check QoreChain',
	earlierChecking: 'Checking…',
	earlierRecorded: 'It is recorded on QoreChain for the earlier recipients.',
	earlierAbsent: 'It is not on QoreChain now. It can still appear later.',
	earlierUnread: 'QoreChain could not be read. Try again.',
	earlierDelete: 'Delete its files from storage',
	earlierDeleting: 'Deleting…',
	earlierDeleted:
		'Its files are deleted from storage. Anyone who already downloaded them keeps them.',
	earlierDeleteFailed: 'Its files could not all be deleted. Try again.',
	demoLinkNote: 'This link works only in this tab, until you reload.',
	createId: 'Create your Liro ID',
	createIdNote: 'Optional. It lets people see who sent this.'
} as const;

export const sendErrors = {
	tooLarge: (maxGb: string) =>
		`This is larger than the ${maxGb} limit. Split it or send fewer files.`,
	unreachable:
		"We couldn't reach the upload service. Your files haven't left this device. Try again.",
	paused: (pct: number) => `Upload paused at ${pct} %. Reopen this page to continue.`,
	notAsSealed:
		'This send was sealed for other people or another room than what is set up here, so nothing was asked. Load exactly its cards and enter its room, or start over.',
	notMarked:
		'This browser could not note that the send was about to be recorded, so your signer was not asked. Press Send to try again.',
	notRecorded:
		'Your files are uploaded but not recorded on QoreChain yet. Press Send to try again. Changing anything first starts a new send.',
	signerForgot:
		'Your signer no longer holds this send: it was restarted, or another one is connected. Press Send to seal it again.',
	busy: 'A send is in progress. Choose files again when it is over.',
	tooMany: 'Too many sends from this network. Try again later.',
	badName: (name: string) =>
		`“${name}” can’t be sent under that name. A name may not hold invisible or direction-changing characters. Rename the file and choose it again.`,
	sameName: (name: string) =>
		`Two of these files would look like they have the same name: “${name}”. Rename one and choose it again.`,
	generic: 'Something went wrong. Nothing was sent. Try again.',
	chooseAgain: 'The earlier send was set aside. Choose the files again to send them.',
	resumeStale:
		'An earlier send from an older version of this page could not be finished, so it was removed. Choose the files again to send them.'
} as const;

export const downloadCopy = {
	checking: 'Checking this file…',
	fromSender: (name: string) => `A file from ${name}`,
	fileFromAnonymous: 'A file',
	authentic: 'Authentic',
	partialBadge: 'Could not finish checking',
	notVerifiedBadge: 'Not verified',
	sentBy: (name: string, shortId: string) => `Sent by ${name} · ${shortId}`,
	sentByAddress: (shortId: string) => `Sent by ${shortId}`,
	senderUnknown: 'Sender not identified',
	recordedOn: (date: string) => `Recorded on QoreChain on ${date}`,
	recordedDemo: (date: string) => `Recorded by the demo’s stand-in, not on QoreChain, on ${date}`,
	namesAlike:
		'Some files here have names that look the same. Check their sizes before you rely on one.',
	namesWritten: 'Some names hold hidden characters. They are written out, between ⟨ and ⟩.',
	notChanged: 'Not changed since then',
	previewNote: 'Small previews, made by the sender. They are not checked against the files.',
	saveOne: 'Save',
	savedOneNote: "This file's check passed. The other files were not downloaded.",
	chooseAnother: 'Choose another file',
	showProof: 'Show proof',
	hideProof: 'Hide proof',
	whyTrust: 'Why can I trust this?',
	whyTrustBody:
		'The sender signed this file. The signature and the record on QoreChain are checked in your browser. If anything had been changed, the check would fail.',
	passwordTitle: 'This link needs a password',
	passwordField: 'Password',
	passwordContinue: 'Continue',
	passwordWrong: "That password didn't work.",
	download: 'Download',
	downloadAll: 'Download all',
	downloading: (pct: number) => `Downloading… ${pct} %`,
	finishing: 'Finishing checks…',
	downloadFailed: 'Something is wrong with this download. We deleted it.',
	availableUntil: (date: string) => `Available until ${date}`,
	sharedWith: (n: number) => `Shared with ${plural(n, 'person', 'people')}`,
	openWithSigner: 'Open with your Liro signer',
	expiredTitle: 'This link has expired or was withdrawn by the sender.',
	changedBy: (name: string) => `Changed by ${name}`,
	senderChangedTitle: 'Sender changed: not verified',
	senderChangedBody:
		'A newer version was recorded by someone other than the original sender. Showing the last version from the original sender.',
	rightsUnchecked: "The signer's upload rights couldn't be checked.",
	rightsRemoved:
		'The signer no longer has upload rights. This version was recorded while they did.',
	incompleteTitle: 'This link is incomplete. Ask the sender for the whole link.',
	mismatchTitle: "This file doesn't match the record on QoreChain. Do not trust it.",
	unreachableTitle: "We couldn't reach QoreChain to check this file. Try again.",
	tryAgain: 'Try again',
	olderVersion: (n: number) =>
		`A newer version was recorded on QoreChain but is not validly signed. Showing version ${n}.`,
	expiryNote: 'Expiry hides the file. It does not erase a copy someone already saved.'
} as const;

export const shareCopy = {
	title: (name: string) => `Share "${name}"`,
	people: 'People',
	add: 'Add',
	canOpen: 'can open',
	expires: 'expires',
	never: 'never',
	remove: 'Remove',
	onlyYouSee: 'Only you see this list.',
	link: 'Link',
	linkOn: 'On',
	linkOff: 'Off',
	copyLink: 'Copy link',
	stopLink: 'Stop sharing this link',
	removeNote:
		'Removing someone stops new downloads and new copies. It cannot take back a file they already saved.',
	done: 'Done'
} as const;

/** Behind "Show proof" only: the technical names are allowed here. */
export const proofCopy = {
	demoWorld:
		'Checked against the demonstration world in this browser tab, not against the live chain.',
	table: 'The public checks, in order',
	block: 'Recorded in block',
	contract: 'Room contract',
	codeHash: 'Contract code hash',
	signer: 'Signer key fingerprint',
	history: 'Version history'
} as const;

/** Sending to specific people through the local signer: the connection, the room, the cards. */
export const peopleCopy = {
	heading: 'Send through your signer',
	intro:
		'Your signer is a small program on this computer that holds your keys. This page never sees them. You confirm each step in the signer’s terminal.',
	signer: 'Your signer',
	connect: 'Connect to my signer',
	connecting: 'Waiting for you at the signer’s terminal. Answer “show a code?” with y.',
	enterWords: 'The eight words the signer shows',
	wordsHint: 'Type them with spaces between. Then confirm the pairing in the terminal.',
	pair: 'Pair',
	finishing: 'Waiting for you to accept the pairing in the signer’s terminal.',
	connected: (address: string) => `Connected as ${address}`,
	disconnect: 'Disconnect',
	portLabel: 'Signer port',
	room: 'Room',
	roomHint: 'The room this goes into: 64 letters and digits.',
	cards: 'Who it is for',
	cardsHint: 'Choose the card file of each person. A card is made by that person’s signer.',
	addCards: 'Choose card files',
	removeCard: (name: string) => `Remove ${name}`,
	missing: 'Still needed',
	realNote:
		'This sends for real on the QoreChain test network. The file is uploaded, and each step is recorded on the chain. Nothing is sent until you confirm it in the signer’s terminal.',
	linkPairing: 'Pairing with your signer',
	linkConfirming:
		'Your terminal should now ask you to accept, and show four digits. Type them here. If it shows nothing, or other digits, do not go on: something else may be listening on this computer.',
	digitsLabel: 'The four digits your terminal shows',
	digitsCheck: 'Check',
	linkBad: 'This pairing link is not valid. Make a new one in your signer’s terminal.',
	memberTitle: 'This was shared with you',
	memberNote:
		'It opens with your signer, which holds your key. This page never sees the key, and nothing opens until you confirm in the signer’s terminal.',
	openWithSigner: 'Open with my signer',
	waitingOpen:
		'Look at the signer’s terminal: it shows the document and what it checked. Confirm to open it.',
	waitingSeal:
		'Look at the signer’s terminal: it shows who this is for and what it contains. Confirm only if it is right.',
	waitingAnchor:
		'Look at the signer’s terminal: it shows the room, the document and the fee. Confirm to record it on QoreChain.'
} as const;

/** The page a mail's "report this" link opens: four choices, no free text, no account. */
export const abuseCopy = {
	title: 'Report this link',
	lede: 'You were sent a link and something is wrong with it. Tell the operator what kind of problem it is.',
	noDoc: 'This report link does not name a document. Open it again from the mail you received.',
	legend: 'What is wrong with it?',
	options: {
		illegal: 'It is something illegal',
		spam: 'It is unwanted, like junk mail',
		phishing: 'It is a scam, trying to trick me',
		other: 'It is something else'
	},
	pick: 'Choose one',
	send: 'Send the report',
	sending: 'Sending…',
	thanks: 'Thank you, the operator will look at it.',
	failed: 'The report could not be sent just now. Please try again.',
	cannot: 'The operator cannot read the file. It can only decide whether to take the link offline.',
	honest:
		'A host can take a link down. It cannot read what is in it, and it cannot remove the record of the document on QoreChain.',
	unavailable: 'Reports cannot be sent from this page.'
} as const;

/** The paid-access page: an offer, a person's purchases and sales. Reading only; nothing on it holds a key or moves money. */
export const payCopy = {
	title: 'Paid access',
	lede: 'Look up an offer before you pay for it, or see where your own orders stand.',
	offerHeading: 'An offer',
	offerLabel: 'Offer id',
	offerGo: 'Look up',
	accountHeading: 'Your orders',
	accountLabel: 'Your account address (0x…)',
	accountGo: 'Show my orders',
	badOffer: 'That is not an offer id (0x followed by 64 hex characters).',
	badAccount: 'That is not an account address (0x followed by 40 hex characters).',
	loading: 'Reading the chain…',
	failed: 'The chain could not be read just now. Nothing was changed. Try again in a moment.',
	refused:
		'This page could not set up payments for the network it was built for, so nothing is shown. Nothing was changed.',
	notReviewed:
		'This is not the reviewed escrow contract, so nothing here can be trusted. Do not pay.',
	seller: 'Seller',
	arbiter: 'Arbiter',
	price: 'Price',
	none: 'none named',
	ordersPaid: (n: number) => `${n} ${n === 1 ? 'order' : 'orders'} paid so far`,
	checkoutHeading: 'If you pay',
	purchases: 'Things you bought',
	sales: 'Things you sold',
	sellerPayee:
		'To receive access requests, the account you are paid to must be a person’s account with a registered key. A council cannot collect them: set a payout account.',
	trust:
		'These answers come from the network’s public node and the escrow contract’s own records. They are not yet checked against block headers the way a document’s record is.',
	disclaimer:
		'A payment is made from your own signer or wallet. This page only reads, and never holds a key or sends money.'
} as const;

/** The passkey vault on a document shared with the person. */
export const vaultCopy = {
	open: 'Open with my passkey vault',
	setUp: 'Set up my passkey vault',
	note: 'The vault is a separate window with its own address. It asks you there before it opens anything. It can open documents shared with you, and it cannot sign as you.',
	setUpNeedsSigner: 'Setting it up needs your signer once: connect it above.',
	waiting: 'Answer in the vault window.',
	code: (c: string) =>
		`Compare this code with your signer’s terminal before you say yes there: ${c}`,
	done: 'The vault is set up. You can open with it now.',
	failed: 'That did not work. Nothing was changed.'
} as const;

/** The block-header check on the Verify page. */
export const headerCopy = {
	lede: 'The checks above ask a public node for the chain’s records. You can check those records against signed block headers instead, so a node that lies about them is caught.',
	button: 'Check against block headers',
	running: 'Checking block headers…',
	against: 'with the chain’s records proven from block headers',
	notCovered: 'What this does not cover:',
	failed: 'The block headers could not be checked. Nothing was checked against headers.'
} as const;
