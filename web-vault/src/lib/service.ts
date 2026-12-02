// The vault's request handler: parsed requests in, answers out, and every secret-releasing step behind the person's approval.
// The window around it (the UI) supplies `approve`: it shows the lines in the vault's own window and resolves true only when
// the person pressed the button there. Nothing here talks to a page directly.
import { approveOpen, type ChainCtx, OpenError, prepareOpen } from './open.ts';
import { describeReceipt, ReceiptError, signApproved } from './receipt.ts';
import type { VaultRequest } from './messages.ts';
import { PasskeyError } from './webauthn.ts';
import { Vault, VaultError } from './vault.ts';

export interface Approval {
	title: string;
	lines: string[];
}

export interface ServiceDeps {
	vault: Vault;
	/** the vault's own chain reads, built from its own endpoints: never from the page */
	chain(): Promise<ChainCtx>;
	approve(a: Approval): Promise<boolean>;
	now(): number;
	/** Something the person should see in the vault's own window that is not a question (the code to compare with the signer). */
	notice?(n: Notice): void;
}

export type Notice = { kind: 'fingerprint'; value: string };

/** What goes back over the channel. Errors carry a stable code and one plain sentence, never a stack. */
export type VaultResponse =
	| { ok: true; type: VaultRequest['type']; result: unknown }
	| { ok: false; code: string; message: string };

const fail = (code: string, message: string): VaultResponse => ({ ok: false, code, message });

function toError(e: unknown): VaultResponse {
	if (
		e instanceof VaultError ||
		e instanceof PasskeyError ||
		e instanceof OpenError ||
		e instanceof ReceiptError
	)
		return fail(e.code, e.message);
	return fail('INTERNAL', 'the vault could not do that');
}

export class VaultService {
	constructor(private readonly d: ServiceDeps) {}

	async handle(req: VaultRequest): Promise<VaultResponse> {
		const { vault, approve, now } = this.d;
		try {
			switch (req.type) {
				case 'status': {
					const s = await vault.status();
					return { ok: true, type: req.type, result: s };
				}
				case 'enrol-begin': {
					// the person sees the origin and the fingerprint they will compare with their terminal, then taps
					const prior = await vault.status();
					if (
						!(await approve({
							title: 'set up this vault',
							lines: [
								'your signer will ask you to confirm the same code',
								prior.state === 'enrolled'
									? 'this replaces the keys now held here'
									: 'a passkey will be created for this vault'
							]
						}))
					)
						return fail('DECLINED', 'you declined');
					const r = await vault.beginEnrol();
					this.d.notice?.({ kind: 'fingerprint', value: r.fingerprint });
					return { ok: true, type: req.type, result: r };
				}
				case 'enrol-finish': {
					const { type: _t, ...answer } = req;
					const done = await vault.finishEnrol(answer);
					return { ok: true, type: req.type, result: done };
				}
				case 'open': {
					const st = await vault.status();
					if (st.state !== 'enrolled')
						return toError(new VaultError('NOT_ENROLLED', 'this vault is not set up yet'));
					const ctx = await this.d.chain();
					const r = { docId: req.docId, envelope: req.envelope };
					// verify against the chain BEFORE asking: a document the chain does not back is refused without a prompt
					const prompt = await prepareOpen(ctx, st.account, r);
					if (!(await approve({ title: 'open a document', lines: prompt.lines })))
						return fail('DECLINED', 'you declined');
					return { ok: true, type: req.type, result: await approveOpen(vault, ctx, prompt, r) };
				}
				case 'sign-receipt': {
					const st = await vault.status();
					if (st.state !== 'enrolled')
						return toError(new VaultError('NOT_ENROLLED', 'this vault is not set up yet'));
					const r = {
						roomId: req.roomId,
						docId: req.docId,
						contentId: req.contentId,
						kind: req.kind,
						ts: req.ts
					};
					const lines = describeReceipt(r, st.account, now());
					if (!(await approve({ title: 'sign a receipt', lines })))
						return fail('DECLINED', 'you declined');
					return { ok: true, type: req.type, result: await signApproved(vault, r, now()) };
				}
				case 'reset': {
					if (
						!(await approve({
							title: 'delete this vault',
							lines: ['this deletes the keys held here; your signer is not affected']
						}))
					)
						return fail('DECLINED', 'you declined');
					await vault.reset();
					return { ok: true, type: req.type, result: null };
				}
			}
		} catch (e) {
			return toError(e);
		}
	}
}
