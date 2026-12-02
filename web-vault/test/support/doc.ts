import { LIRO, qorToEvmAddress, v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { recipientOf, sealKeysFromSeed } from '@qorechain/qoreseal';
import type { ChainCtx } from '../../src/lib/open.ts';
import { ACCOUNT, rnd } from './signerSide.ts';

const NOW = 1_800_000_000n;
const CONTRACT = rnd(20);
const CODE_HASH = `0x${'6d'.repeat(32)}`;

/**
 * A real, signed version-2 document sealed to `memberSeed`'s account, and a chain double that backs it. `chain.epoch` lets a
 * test make a newer version "appear" and `chain.known` lets it make the chain forget the document.
 */
export async function document(memberSeed: Uint8Array, member = ACCOUNT) {
	const uploader = { kp: mldsa87.keygen(), a20: rnd(20) };
	const roomId = rnd(32);
	const ctx = {
		chainId: LIRO.chainId,
		evmChainId: 9800,
		contract: CONTRACT,
		roomId,
		appId: LIRO.appId,
		purpose: LIRO.purpose
	};
	const d = await v2.sealDocumentV2({
		ctx,
		signer: { ref: { kind: 1, account: member }, secretKey: uploader.kp.secretKey },
		privacy: 1,
		recipients: [
			{
				address: member,
				recipient: recipientOf(sealKeysFromSeed(Uint8Array.from(memberSeed))),
				cardHash: rnd(32),
				cardBytes: rnd(80),
				expiresAt: 0n
			}
		],
		bodyUris: [],
		fileIndex: true,
		bundle: {
			title: 't',
			message: 'm',
			files: [
				{ name: 'a.txt', mime: 'text/plain', mtime: 1n, data: new TextEncoder().encode('hello') }
			]
		}
	});
	const docId = v2.docIdEpoch0(roomId, d.manifestHash);
	const chain = { known: true, epoch: 0n };
	const record = () => ({
		manifestHash: d.manifestHash,
		epoch: chain.epoch,
		formatVersion: 2,
		status: 17,
		anchoredAt: NOW,
		anchoredBlock: 450n,
		registeredAt: NOW,
		registeredBlock: 440n
	});
	const reader: v2.ChainReaderV2 = {
		room: async () => ({ flags: 0 }),
		getDocument: async () => (chain.known ? record() : null),
		anchorAt: async () => ({
			manifestHash: d.manifestHash,
			anchoredAt: NOW,
			anchoredBlock: 450n,
			status: 1
		}),
		uploaderInterval: async () => ({
			grantedAt: 1n,
			revokedAt: 0n,
			compromisedSince: 0n,
			regranted: false
		})
	};
	const keys: v2.SignerKeysV2 = {
		resolve: async () => uploader.kp.publicKey,
		account20: () => uploader.a20
	};
	const chainCtx: ChainCtx = {
		reader,
		keys,
		contract: { address: CONTRACT, codeHash: CODE_HASH, pinnedCodeHashes: [CODE_HASH] },
		expected: { chainId: LIRO.chainId, evmChainId: 9800, appId: LIRO.appId, purpose: LIRO.purpose }
	};
	return {
		d,
		docIdHex: Array.from(docId, (b) => b.toString(16).padStart(2, '0')).join(''),
		docId,
		roomId,
		envelope: d.envelopeBytes,
		chain,
		chainCtx,
		qorToEvm: qorToEvmAddress
	};
}
