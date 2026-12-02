# AI usage

## Tools

- **Claude Code** (Anthropic's agentic coding CLI), running Claude models.
- Several Claude Code sessions ran in parallel on one machine, each with a fixed role, and coordinated by messages:

| Session | Role |
|---|---|
| product-head | Turned the developer's goals into plans and specs, assigned work, accepted or rejected results, and kept the list of decisions that needed the human |
| dev-1 | Signer CLI, keys, local bridge, contract tooling, README |
| dev-2 | Envelope library and the SvelteKit web app, passkey vault |
| dev-3 | Off-chain services: blob gateway, indexer, relay, gas sponsor, Cloud Run deployment |
| dev-4 | Solidity contracts (V2 rooms, key status, council, escrow) and the light-client proofs |
| dev-tester | Independent review, adversarial tests, CI, and the go/no-go before anything was deployed |

## QoreChain tooling used by the agents

- **The official SDK packages, as code dependencies:** `@qorechain/sdk` 0.14.0, `@qorechain/pqc` 0.2.3, `@qorechain/qoresign` 0.1.0 and `@qorechain/qoreseal` 0.1.0. These cover:
  - ML-DSA-87 signing and hybrid transactions;
  - x/pqc key registration;
  - QoreSeal's ML-KEM-1024 + X25519 key wrapping.
- **QoreChain's documentation**, read and summarised by the agents before design decisions. Behaviour marked "described, not run" in the docs was not relied on until it had been checked on the chain.
- **Read-only queries against the live networks**, over the public endpoints:
  - EVM JSON-RPC: `eth_call`, `eth_getProof`, logs and code hashes;
  - Cosmos REST: x/pqc keys, EVM windows and account state;
  - CometBFT RPC: block headers, commits and validator sets, for the light client.
  These were used to confirm chain facts (for example the 128 KiB RPC body limit, how EVM windows are charged, and that the custom precompiles are absent on mainnet). On mainnet (qorechain-vladi) the agents only ever read.
- **Testnet transactions** on qorechain-diana, from the project's own demo accounts, built by the project's signer on top of the SDKs. Each kind was approved by the human beforehand: key registration, EVM windows, contract deployment, room creation and document anchoring.

## What the AI did

- Wrote most of the code, tests, deployment scripts and documentation in this repository.
- Probed the live testnet read-only before relying on any chain behaviour.
- Reviewed its own work across sessions. Every developer session's work was reviewed by a different session (usually dev-tester) before it was accepted, and security-relevant changes got adversarial tests.

## How the AI's work was checked

- **Tests:** unit, property, fuzz and invariant tests (Vitest and Foundry), plus a nightly run in random order. A fresh clone must install, build and pass the suite.
- **Live chain:** contract code hashes are pinned and checked after deployment, and the first real document anchor and an end-to-end recipient open were done on qorechain-diana with a human approving each signer prompt.
- **Gates:** nothing was deployed to the cloud without a reviewed plan, a dry run, a real image build and a written GO from the review session, and then only by the human.
- **Honesty:** claims in the README are limited to what was run and checked. Its "Honest limitations" section is checked by CI against the app.