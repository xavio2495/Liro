// The envelope's chain reader built over the light client (`@liro/lightproof`): every fact the verifier asks for is read from the
// chain's state and checked against an app hash from a block header whose validator signatures were checked, never taken
// from a gateway. A mirror of the signer's light reader, without any gateway fallback: what cannot be proven is not asked.
import { qorToEvmAddress, type v2 } from '@liro/envelope';
import {
	ChainTrustError,
	type HeaderWarning,
	type LightClient,
	ProofError,
	rooms,
	TxProofError
} from '@liro/lightproof';
import type { VerifyContextV2 } from '../verify/v2page.ts';

const hex = (b: Uint8Array): string =>
	Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h: string): Uint8Array =>
	Uint8Array.from((h.replace(/^0x/, '').match(/../g) ?? []) as string[], (x) => parseInt(x, 16));
const evm = (account20: Uint8Array): string => `0x${hex(account20)}`;
const malformed = (e: unknown) => e instanceof TxProofError && e.code === 'MALFORMED';
const account20Of = (address: string): Uint8Array => unhex(qorToEvmAddress(address));

export interface LightReaderOptions {
	client: Pick<LightClient, 'reader'>;
	/** the state height every read is made at (`client.latestStateHeight()`) */
	height: number;
	roomsAddress: string;
	keyStatusAddress: string;
	pinnedCodeHashes: readonly string[];
	expected: VerifyContextV2['expected'];
	/** Confirms a key-rotation transaction from verified headers; absent: such a change is "unverifiable". */
	rotation?: (cert: {
		account: string;
		rotationTxHash: Uint8Array;
		rotationHeight: bigint;
	}) => Promise<{ fields: Uint8Array[] }>;
}

export interface LightContext {
	ctx: VerifyContextV2;
	header: { stateHeight: number; blockTime?: string; warnings: readonly HeaderWarning[] };
	/**
	 * Every error a read raised. The verifier turns some failed reads into "not checked"; a result that rested on a read that
	 * FAILED to prove must never be shown as checked against headers, so the caller refuses the whole run when this is not empty.
	 */
	failures: unknown[];
}

export async function lightContext(o: LightReaderOptions): Promise<LightContext> {
	const h = o.height;
	const failures: unknown[] = [];
	const guard =
		<A extends unknown[], R>(f: (...a: A) => Promise<R>) =>
		async (...a: A): Promise<R> => {
			try {
				return await f(...a);
			} catch (e) {
				failures.push(e);
				throw e;
			}
		};
	const read = o.client.reader.slotReader(o.roomsAddress, h);
	const statusRead = o.client.reader.slotReader(o.keyStatusAddress, h);
	const r32 = (b: Uint8Array) => `0x${hex(b)}`;

	const reader: v2.ChainReaderV2 = {
		room: guard(async (roomId: Uint8Array) => {
			const r = await rooms.getRoom(read, r32(roomId));
			return r ? { flags: r.flags } : null;
		}),
		getDocument: guard(async (roomId: Uint8Array, docId: Uint8Array) => {
			const r = await rooms.getDocument(read, r32(roomId), r32(docId));
			if (r.status === 0) return null;
			return {
				manifestHash: unhex(r.manifestHash),
				epoch: BigInt(r.epoch),
				formatVersion: r.formatVersion,
				status: r.status,
				anchoredAt: BigInt(r.anchoredAt),
				anchoredBlock: BigInt(r.anchoredBlock),
				registeredAt: BigInt(r.registeredAt),
				registeredBlock: BigInt(r.registeredBlock)
			};
		}),
		anchorAt: guard(async (roomId: Uint8Array, docId: Uint8Array, epoch: bigint) => {
			const r = await rooms.anchorAt(read, r32(roomId), r32(docId), Number(epoch));
			if (r.status === 0) return null;
			return {
				manifestHash: unhex(r.manifestHash),
				anchoredAt: BigInt(r.anchoredAt),
				anchoredBlock: BigInt(r.anchoredBlock),
				status: r.status
			};
		}),
		uploaderInterval: guard(async (roomId: Uint8Array, account20: Uint8Array) => {
			const r = await rooms.roleInterval(read, r32(roomId), evm(account20));
			// an account that never held any role here has no interval at all (the same rule as the other readers)
			if (r.mask === 0 && r.grantedAt === 0 && r.revokedAt === 0 && r.compromisedSince === 0)
				return null;
			return {
				grantedAt: BigInt(r.grantedAt),
				revokedAt: BigInt(r.revokedAt),
				compromisedSince: BigInt(r.compromisedSince),
				regranted: r.regranted
			};
		}),
		cardsNotBefore: guard(async (account20: Uint8Array) =>
			BigInt(await rooms.cardsNotBefore(statusRead, evm(account20)))
		),
		kemKeyOf: guard(async (account20: Uint8Array) => {
			const r = await o.client.reader.pqcKem(evm(account20), h);
			if (!r.value) return null;
			if (r.value.registeredHeight === null)
				throw new Error('the height the encryption key was registered at cannot be proven');
			return { publicKey: r.value.publicKey, registeredHeight: BigInt(r.value.registeredHeight) };
		})
	};
	const rotation = o.rotation;
	if (rotation) {
		reader.rotationConfirmed = async (cert) => {
			const wanted = (cert as { newKey?: Uint8Array }).newKey;
			try {
				const facts = await rotation(cert);
				// the confirmed message must carry the certificate's new key, or it confirms some other rotation
				const carries = !!wanted && facts.fields.slice(0, 2).some((f) => hex(f) === hex(wanted));
				return carries ? 'confirmed' : 'not-confirmed';
			} catch (err) {
				// too far back to prove, or a node that did not answer: unverifiable, and the run goes on as partial
				if (
					err instanceof ChainTrustError &&
					(err.code === 'TOO_OLD' || err.code === 'LIMIT' || err.code === 'SOURCE')
				)
					return 'unverifiable';
				// the chain itself says this transaction is not that key change
				if (err instanceof TxProofError && err.code !== 'SOURCE' && err.code !== 'MALFORMED')
					return 'not-confirmed';
				// headers or proofs that do not verify (the node is lying or broken): the whole run is refused, like any other read
				if (err instanceof ChainTrustError || err instanceof ProofError || malformed(err))
					failures.push(err);
				return 'unverifiable';
			}
		};
	} else {
		reader.rotationConfirmed = async () => 'unverifiable';
	}

	const keys: v2.SignerKeysV2 = {
		resolve: guard(async (ref: Parameters<v2.SignerKeysV2['resolve']>[0]) => {
			if (ref.kind === 3) return ref.publicKey;
			if (ref.kind === 2) return null; // a device's key comes from its card, judged by the verifier
			const r = await o.client.reader.pqcAccount(evm(account20Of(ref.account)), h);
			return r.value ? r.value.publicKey : null;
		}),
		account20: account20Of
	};

	// the contract's identity: its code hash, proven; the verifier compares it with the pin
	const code = await o.client.reader.codeHash(o.roomsAddress.toLowerCase(), h);
	const codeHash = code.value && code.value.length > 0 ? `0x${hex(code.value)}` : null;
	return {
		ctx: {
			reader,
			keys,
			contract: {
				address: unhex(o.roomsAddress),
				codeHash,
				pinnedCodeHashes: o.pinnedCodeHashes
			},
			expected: o.expected
		},
		header: {
			stateHeight: code.stateHeight,
			...(code.blockTime ? { blockTime: code.blockTime } : {}),
			warnings: code.warnings
		},
		failures
	};
}
