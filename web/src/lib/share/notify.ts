// "Notify by email" for a password link, without a framework. Steps: prove the sender's address with a code, then mail the
// document address (never the password, and no key: a password link has none) to up to 20 recipients, and optionally ask the
// relay to tell the sender when it is opened. Everything is best effort: the link can always be copied instead.
import { type RelayClient, RelayError } from '../relay/client.ts';

export type NotifyStep = 'email' | 'code' | 'recipients' | 'sent';

export interface NotifyState {
	step: NotifyStep;
	email: string;
	busy: boolean;
	error: string | null;
	accepted: number;
	watching: boolean;
}

export interface NotifyDeps {
	relay: RelayClient;
	/** The site's origin, for the address in the mail. */
	origin: string;
	docId: string;
	bodyBlobId: string;
	watchToken: string;
	/** Only a password link can be mailed. */
	passwordLink: boolean;
	maxRecipients?: number;
}

export const notifyErrors = {
	notPassword: 'Only links with a password can be sent by email.',
	badEmail: "That email address doesn't look right.",
	badCode: "That code isn't right. Check the email and try again.",
	noRecipients: 'Add at least one email address.',
	tooMany: (n: number) => `You can email up to ${n} people at once.`,
	limited: 'Too many tries. Wait a while and try again.',
	unreachable: "We couldn't reach the email service. Copy the link instead.",
	generic: 'That did not work. Copy the link instead.'
} as const;

const plain = (e: unknown): string => {
	if (e instanceof RelayError) {
		if (e.status === 429) return notifyErrors.limited;
		if (e.status === 0 || e.status >= 500) return notifyErrors.unreachable;
		if (e.code === 'BAD_CODE' || /code/i.test(e.message)) return notifyErrors.badCode;
		if (/email/i.test(e.message)) return notifyErrors.badEmail;
	}
	return notifyErrors.generic;
};

export function parseRecipients(text: string): string[] {
	return [
		...new Set(
			text
				.split(/[\s,;]+/)
				.map((x) => x.trim().toLowerCase())
				.filter(Boolean)
		)
	];
}

export class NotifyModel {
	private s: NotifyState = {
		step: 'email',
		email: '',
		busy: false,
		error: null,
		accepted: 0,
		watching: false
	};
	private token: string | null = null;
	private listeners = new Set<() => void>();
	constructor(private readonly d: NotifyDeps) {}

	get state(): Readonly<NotifyState> {
		return this.s;
	}
	subscribe(fn: () => void) {
		this.listeners.add(fn);
		return () => void this.listeners.delete(fn);
	}
	private set(p: Partial<NotifyState>) {
		this.s = { ...this.s, ...p };
		for (const l of this.listeners) l();
	}
	private async run(f: () => Promise<void>) {
		if (this.s.busy) return;
		this.set({ busy: true, error: null });
		try {
			await f();
		} catch (e) {
			this.set({ error: plain(e) });
		} finally {
			this.set({ busy: false });
		}
	}

	/** The address a recipient is mailed: the document, with no fragment. */
	get linkUrl(): string {
		return `${this.d.origin}/d/${this.d.docId}`;
	}

	async sendCode(email: string) {
		if (!this.d.passwordLink) return this.set({ error: notifyErrors.notPassword });
		const e = email.trim().toLowerCase();
		await this.run(async () => {
			await this.d.relay.requestCode(e);
			this.set({ email: e, step: 'code' });
		});
	}

	async confirm(code: string) {
		await this.run(async () => {
			const r = await this.d.relay.confirm(this.s.email, code.trim());
			this.token = r.senderToken;
			this.set({ step: 'recipients' });
		});
	}

	/** Mails the recipients; when `watch`, also asks for a notice when the file is opened. */
	async notify(recipientsText: string, watch: boolean) {
		const token = this.token;
		if (!token) return this.set({ step: 'email' });
		const recipients = parseRecipients(recipientsText);
		const max = this.d.maxRecipients ?? 20;
		if (recipients.length === 0) return this.set({ error: notifyErrors.noRecipients });
		if (recipients.length > max) return this.set({ error: notifyErrors.tooMany(max) });
		await this.run(async () => {
			const r = await this.d.relay.notify(token, { recipients, linkUrl: this.linkUrl });
			let watching = false;
			if (watch) {
				// the notices are a courtesy: if they cannot be set up, the mails have still gone out
				try {
					await this.d.relay.watch(token, {
						blobId: this.d.bodyBlobId,
						watchToken: this.d.watchToken,
						events: ['download', 'expiring']
					});
					watching = true;
				} catch {
					watching = false;
				}
			}
			this.set({ step: 'sent', accepted: r.accepted, watching });
		});
	}
}
