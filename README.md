<div align="center">
<img width="120" alt="Liro" src="./web/static/favicon.svg" />

# Liro

### **A post-quantum confidential document room on QoreChain: sealed to named people, checkable by anyone, with no secret**

<br>

[![Built on QoreChain](https://build.qorechain.io/badge/liro.svg)](https://build.qorechain.io/p/liro)
[![License: MIT](https://img.shields.io/badge/License-MIT-3fcfaa?style=flat-square)](./LICENSE)
[![Network: qorechain-diana 9800](https://img.shields.io/badge/Network-qorechain--diana_9800-222222?style=flat-square)](#where-it-lives)
[![ML-KEM-1024](https://img.shields.io/badge/KEM-ML--KEM--1024-222222?style=flat-square)](#qorechain-integration)
[![ML-DSA-87](https://img.shields.io/badge/Signatures-ML--DSA--87-222222?style=flat-square)](#qorechain-integration)
[![Node 24](https://img.shields.io/badge/Node-24-5FA04E?style=flat-square&logo=nodedotjs&logoColor=white)](#development)
[![Foundry](https://img.shields.io/badge/Contracts-Foundry-222222?style=flat-square)](#repository-layout)

<br>

**[QoreChain integration](#qorechain-integration)** · **[Background](#the-background)** · **[What it does](#what-it-does)** · **[How to use](#how-to-use-liro)** · **[Run it yourself](#run-it-yourself)** · **[Architecture](#architecture)** · **[Document flow](#document-flow)** · **[What is verified](#what-is-verified)** · **[Where it lives](#where-it-lives)** · **[Develop](#development)** · **[Limitations](https://liro.xavio.dev/limits)** · **[License](#license)**

**Live page:** <https://liro.xavio.dev> · **Source:** <https://github.com/xavio2495/Liro> (MIT)

<br>
</div>

**Liro** is a confidential, post-quantum document room for [QoreChain](https://qorechain.io). An owner seals a file to a set of people so that only those people can read it, and anyone can check, with no secret, **who** signed it, **for which members** and **at which epoch**. Keys are ML-KEM-1024 (hybridised with X25519) and ML-DSA-87; the room, its members and every document's anchor live in smart contracts on QoreChain's EVM lane.

> ### ⚠️ testnet · prototype · unaudited
> Hackathon prototype on the QoreChain testnet `qorechain-diana` (EVM chain id 9800) only. The v2 cryptography has been reviewed internally by the team; an external review is pending. Nothing here has been audited by a third party, and nothing runs on mainnet.

---

<p align="center"><img src="docs/screenshots/home.png" alt="The Liro landing page: the room picture behind the title" width="860"></p>

---

## QoreChain integration

| Kit | Version | Used for | In Liro |
| --- | --- | --- | --- |
| `@qorechain/pqc` | 0.2.3 | ML-DSA-87 signing and verification | [`packages/envelope`](./packages/envelope), [`packages/signer`](./packages/signer), [`web`](./web), [`web-vault`](./web-vault), [`services/gateway`](./services/gateway), [`services/sponsor`](./services/sponsor) |
| `@qorechain/qoreseal` | 0.1.0 | ML-KEM-1024 + X25519 hybrid sealing, seal keys and recipient cards | [`packages/envelope/src/v2/entries.ts`](./packages/envelope/src/v2/entries.ts), [`packages/signer/src/card-v2.ts`](./packages/signer/src/card-v2.ts), [`packages/signer/src/pay-request.ts`](./packages/signer/src/pay-request.ts) |
| `@qorechain/sdk` | 0.14.0 | account derivation, key registration and rotation messages, EVM windows, broadcast | [`packages/signer/src/keys.ts`](./packages/signer/src/keys.ts), [`flow.ts`](./packages/signer/src/flow.ts), [`window.ts`](./packages/signer/src/window.ts) |
| `@qorechain/qoresign` | 0.1.0 | `qor1` address parsing | [`packages/envelope/src/encoding.ts`](./packages/envelope/src/encoding.ts) |
| `@qorechain/evm` | not a direct dependency | contract calls are made with viem | [`packages/signer/src/evm-call.ts`](./packages/signer/src/evm-call.ts) |

| Network feature | Used for | In Liro |
| --- | --- | --- |
| Hybrid ML-DSA-87 transactions | once an account has its PQC key, its Cosmos transactions (opening a window, sending) are hybrid-signed | [`packages/signer/src/flow.ts`](./packages/signer/src/flow.ts) |
| `x/pqc` key registration | the ML-DSA key is registered with a proof of possession; the ML-KEM key is registered next, and both can be rotated | [`flow.ts`](./packages/signer/src/flow.ts), [`rotate-mldsa.ts`](./packages/signer/src/rotate-mldsa.ts), [`rotate-kem.ts`](./packages/signer/src/rotate-kem.ts) |
| Scoped EVM windows | classical EVM transactions are admitted only inside a short window opened by a PQC-signed one, sized and scoped per operation | [`window.ts`](./packages/signer/src/window.ts), [`window-plan.ts`](./packages/signer/src/window-plan.ts) |
| QoreSeal and the on-chain KEM registry | senders seal to the key the chain holds for an account (`/qorechain/pqc/v1/kem/{address}`), never to one a server hands out | [`resolver.ts`](./packages/signer/src/resolver.ts), [`card-v2.ts`](./packages/signer/src/card-v2.ts) |

---

## The background

Why post-quantum matters here: a document copied today can be decrypted later by whoever has a quantum computer. Liro is built so that without ML-KEM and ML-DSA there would be no product. It is a hardened layer over QoreSeal and the chain's key registry. It does not invent any primitive and hand-rolls no key derivation.

### Why not raw QoreSeal

A QoreSeal envelope encrypts one data key to every recipient. Anyone who opens it holds that key. These are real attacks, most by a legitimate member, reproduced offline by `pnpm run demo`:

| Scene | Attack | Raw QoreSeal | Liro |
| --- | --- | --- | --- |
| 1. Co-recipient forgery | bob rebuilds the body around alice's untouched entry | alice opens bob's text with no error | refused: body hash, uploader, signature |
| 2. Set malleability | bob swaps his slot for an outsider's | opens cleanly; the outsider reads it too | refused: bad signature, manifest not anchored |
| 3. Context confusion | open on the wrong chain or purpose | a generic decryption failure | `CONTEXT_MISMATCH` naming the field |
| 4. Outsider | a non-member tries | not a recipient (unsigned hint) | refused, and a key mismatch if posing as a member |
| 5. Replay | a removed member shows the old envelope | opens, with no signal it is stale | `MANIFEST_NOT_ANCHORED` |

---

## What it does

| What | State (2026-12-03) |
| --- | --- |
| Sealing, opening and the five attacks it refuses | Works; the attack demo runs offline (`pnpm run demo`). |
| V2 contracts on diana | Deployed, with a demo room and a real anchored document (below). |
| A recipient opening that document end to end | Done on diana: the recipient paired the web page (served locally) with their own signer, the local gateway released the file only after checking their member token against the chain, and the file opened with 12 checks passing. Two things were reported as not checked: the member list and whether it is the current version. |
| Checking a document | `verify-document` in the signer works against diana, read only; with `--light` against block headers. The web app's verify page checks a real version-2 envelope against the live chain and labels demo files as demo. Checked on <https://liro.xavio.dev> in Chrome on 2026-12-02 with the anchored demo document: **authentic** (signed by `qor14nmulrthfhgzslrk49z2v6wyf7yny8tl5mthwu`, version 0; the member list is hidden, so not checked), with the page's requests going only to diana's public endpoints. Its "Check against block headers" button then answered authentic with the chain's records proven from block headers at height 11169387 (21:47:21 UTC), signed by more than two thirds of the validator voting power. What that does not give, as the page says itself: validator signatures are classical Ed25519, so it is not post-quantum; the pinned checkpoint is taken on trust and goes stale; events and logs are not covered; and there is no independent witness. |
| The hosted web page | Static site at <https://liro.xavio.dev>. It is built to send through the hosted gateway with your own signer, and since 2026-12-03 the page's own send code solves the gateway's proof of work and uploads to it: checked by running that code against the hosted gateway (upload completed, then deliberately not recorded and deleted). A full send by a person with their signer through this page has not been done yet. The labelled demo at [`/send/demo/`](https://liro.xavio.dev/send/demo/) sends and opens a file inside the tab and uploads nothing. Sending by link answers "not set up on this network yet". To send and open for real today, run the whole system yourself (path 2 below). |
| Removing someone | Built in the signer (revoke, then record a re-keyed version) and tested; not yet run on diana, and the web app has no dialog for it. |
| Paid access | The `LiroEscrow` contract is built, was attacked by our own tests and fixed, and is **not deployed**: two facts about payments on this chain need test transactions first. The signer's bridge can offer, pay, deliver, confirm, dispute, claim, refund and withdraw, tested against a local chain only. The web page only reads (it says payments are not available yet) and has no buttons that pay. There is no service yet that lets buyers in automatically. The relay has a mailbox that can carry a sealed access request to the seller, but nothing in the page or a service calls it yet; it is off by default, the relay is not hosted, and a production relay refuses to switch the mailbox on until it checks orders on chain. |
| Passkey vault | The vault app, the signer's one-time enrolment and "open with the vault" on the document page are in the repository. They show only in a build that names a vault (`VITE_LIRO_VAULT_ORIGIN`; the vault build names the app with `VITE_LIRO_APP_ORIGIN`; the signer needs `--vault-origin`). Tested with a stand-in for the passkey only, never with a real authenticator in a browser. No vault is hosted. |
| Not in the web app yet | Removing people, previewing a bundle file by file, and sending by link (it needs a room that accepts anonymous drops). |
| Services | `gateway` and `indexer` run locally (`pnpm liro:up`, reading diana only) and are hosted on Google Cloud (next row); the gateway's Postgres store passes its suite on a real PostgreSQL 15. `relay` and `sponsor` run from source with tests, are not hosted, and no mail provider is set up. |
| Services on Google Cloud | **Live.** The [gateway](https://liro-gateway-177420827020.europe-west1.run.app/v1/config) and the indexer (`https://liro-indexer-177420827020.europe-west1.run.app`) are public on Cloud Run in europe-west1, scaling to zero; the operations service is private. The deployment's own check passed against real Cloud Storage, multipart upload included, and a hand-written script run from the web page's origin took a small random test file through proof of work, upload, completion and deletion. That was not a send by a person: no real send between people has gone through the hosted gateway yet, and no document has been downloaded from it. The monthly export step is pending a fix. |

### Paid access, plainly

An owner offers access for a price; the payer pays into `LiroEscrow`, which holds the money until access is delivered and confirmed. The chain enforces the money rules (a refund if nothing is delivered by the deadline, release on confirmation or after a window, a dispute with a named arbiter or a 50/50 split). It cannot check that a delivered document opens, and a buyer who has read it can still dispute. The payment itself is public (who paid whom how much, not which document), and the keys that move money are classical, not post-quantum. In this repository: the contract and its Foundry suite (`contracts/src/v2/LiroEscrow.sol`), the signer's `/v2/pay/*` bridge routes with a sealed access request, and a read-only page. With no escrow pinned in the network profile, every one of those routes answers that payments are not available. To try the routes against a local chain (needs Foundry): `pnpm install && pnpm setup:contracts && (cd contracts && FOUNDRY_PROFILE=v2 forge build)`, then `pnpm vitest run packages/signer/test/pay-anvil.test.ts` (it starts its own `anvil`).

---

## How to use Liro

The four things a person does with Liro, in order. On the hosted page today, checking a document works and sending can be tried in the labelled demo; sending for real through the hosted gateway needs your own signer, and a full send by a person through it has not been done yet. To do every step for real now, run the whole system yourself ([Run it yourself](#run-it-yourself), path 2).

**1. Seal a file to named people.** Open **Send**, drop the files and choose who may open them. The page encrypts the files in your browser and asks your own signer (a small program on your computer that holds your keys) to approve. You confirm in its window; the page never sees a key or a recovery phrase. The document's record is then written to QoreChain, and the encrypted file goes to the storage service.

<p align="center"><img src="docs/screenshots/send.png" alt="Send: drop files, then choose who may open them" width="760"></p>

**2. Share the link.** You get a link of the form `liro.xavio.dev/d/<document id>`. Send it however you like; it is useless to anyone who is not a member.

**3. A member opens it.** The member opens the link, connects their own signer and approves. Their signer unwraps their copy of the key and the page checks the document before it is saved: who signed it and that it matches the record on the chain.

**4. Anyone can check it.** Under **Advanced → check a file**, drop the document. Without opening it, the page shows who signed it, for which room and version, and whether the chain's record agrees. **Check against block headers** proves the chain's records from the validators' signed block headers, in your browser, instead of taking a node's word for them (those signatures are classical, and the starting checkpoint is pinned in the page).

<p align="center"><img src="docs/screenshots/verify.png" alt="Verify: drop a file to check who signed it" width="760"></p>

**And a room's history.** **Rooms** reads the first-version demo room contract straight from the chain: each document, its current version, the grants made on it, and an audit log. The v2 rooms described above keep their members hidden by default, and this page does not list them.

<p align="center"><img src="docs/screenshots/rooms.png" alt="Rooms: documents and members per version, read from the chain" width="760"></p>

---

## Run it yourself

You need **Node 24**, **pnpm 11**, and about 1.5 GB of free memory for installing. Optional: [Foundry](https://getfoundry.sh) (only to build or test the contracts), `gcloud` (only for the cloud path). Linux, macOS or WSL.

### Path 1: read-only, no accounts (a few minutes)

```bash
pnpm install        # about 1 GB of memory at peak. Normal on the first run: one "Failed to create bin ... liro-signer" warning (the signer is not built yet, pnpm builds nothing) and one quiet line about the web app
pnpm build          # builds every package (about 20 s once the store is warm)
pnpm run demo       # the five attack scenes above, offline, a few seconds; exit code 1 if any defence fails
pnpm test           # the core suites (envelope, chain readers), no Foundry needed; builds anything it needs first
```

`pnpm test` takes about 40 seconds. `pnpm test:all` runs every suite: it needs about 3 GB of memory and about 2 minutes, and it needs Foundry: it builds the V2 contract artifacts itself, or stops with one sentence telling you to install Foundry. Reading the live testnet needs no key:

```bash
node packages/signer/dist/cli.js status --address qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94   # alice, our demo account: which keys it has on chain, read-only
```

### Path 2: the whole system on your machine (about 5 minutes, about 300 MB of memory, no docker)

Everything here uses our deployed contracts on the QoreChain diana testnet, so you deploy nothing, and you need no wallet or account to read, explore and verify. Chain access is read only.

```bash
pnpm install
pnpm -r --workspace-concurrency=1 build      # once, a few minutes
VITE_LIRO_GATEWAY=http://localhost:8787 pnpm --filter @liro/site build   # the web app, pointed at your local gateway
                                             # (without the variable the page's send flow stays on the built-in demo;
                                             # with it, the demo stays reachable at /send/demo/)
                                             # a gateway that keeps files in a bucket needs the bucket's origin too, e.g.
                                             # VITE_LIRO_STORAGE=https://storage.googleapis.com
pnpm liro:up                                 # gateway :8787, indexer :8790, web :4173 (if built)
pnpm liro:status
pnpm liro:down                               # add --purge to remove the data in .liro-local/
```

`pnpm liro:up` checks Node 24+, pnpm, installed dependencies and free memory first, and says what to fix. Files are kept on disk and metadata in SQLite.

**To make your own identity and send your first documents** (this is the only part that needs an account; it is optional):

```bash
node packages/signer/dist/cli.js init --generate-passphrase   # 24 recovery words, a keystore, your qor1 address and the faucet link
# fund the address at https://dashboard.qorechain.io/faucet (100 QOR per 24 hours), then:
node packages/signer/dist/cli.js register                      # a dry run; add --broadcast to register both keys
node packages/signer/dist/cli.js keys backup my-backup.json    # a verified encrypted copy of your keys
node packages/signer/dist/cli.js serve --origin http://localhost:4173 --dev   # the local bridge the page pairs with
```

To pair your signer with the hosted page instead, start it with `serve --origin https://liro.xavio.dev`.

**Connecting the page.** The signer keeps your keys and asks you to confirm every action in its own terminal. To connect the page you can read the 8-word code the signer shows when the page asks to pair, and type it into the page. Or type `p` in the signer's terminal: it prints a one-click link for the page. Open it, answer the one prompt in the terminal, and type the four digits the terminal shows into the page; the digits prove the link came from your own terminal. The link carries a one-time secret, works once, and lasts two minutes.

`init` writes only the encrypted keystore (default `~/.config/liro/keystore.json`). The recovery words and any generated passphrase are shown once on the screen and never saved to a file. No `.env` editing is needed.

### Path 3: on Google Cloud (about 15 minutes, about 14 to 22 USD a month; about 4 to 12 with your own Postgres)

Our own hosting is split: the website is a static site on Vercel, and the gateway and indexer run on Google Cloud Run ([where it lives](#where-it-lives)).

You need the gcloud CLI logged in (`gcloud auth login`) and a project with billing linked. No local docker.

```bash
deploy/gcp/liro-gcp.sh plan   --project YOUR_PROJECT   # what it creates and what it costs; calls nothing
deploy/gcp/liro-gcp.sh up     --project YOUR_PROJECT --web-origin https://app.example.com   # builds, deploys, checks, publishes
deploy/gcp/liro-gcp.sh status --project YOUR_PROJECT
deploy/gcp/liro-gcp.sh down   --project YOUR_PROJECT   # removes everything it created, after you type the project id
```

`up` deploys everything private, runs a check against the real storage bucket, learns the proxy range, and only then makes the gateway and the indexer's read API public; if the check fails nothing is public. Options (see `--help`): `--database external` to use your own Postgres (set `LIRO_DATABASE_URL`) and skip Cloud SQL, the main cost; `--indexer off`; `--exports on` (or only that step: `liro-gcp.sh exports`); `--web-origin` (where your web app is served from: the only origin the gateway and the bucket accept; required unless `--web-image REF` is given); `--region`; `--prefix`; `--dry-run` prints every gcloud call without making it. Our own settings are in `deploy/gcp/liro-testnet.env` (`--config`).

**Running `up` again over a live deployment** keeps the public services serving the old revision: the new one gets no traffic until the storage check has passed on it, and if the check fails nothing moves.

**Database rule: expand, then contract.** Because the old revision serves while the new code has already migrated the shared database, a release may only add tables and columns (nullable, or with a default). Dropping, renaming or tightening something waits one release after the last code that used it. `deploy/gcp/test-migrations.sh` (needs docker) runs the released gateway against the new schema.

**What it does not include:** no mail relay and no gas sponsor are hosted by this setup. The first request after idle takes a few seconds (scale to zero). Prices are estimates.

### Optional: your own contracts

Build them (needs Foundry), deploy them with the signer, then point the services at them.

```bash
pnpm setup:contracts && pnpm build:contracts          # builds the V1 and V2 contracts
node packages/signer/dist/cli.js deploy --contract LiroKeyStatus    # a dry run first; --broadcast sends
```

Deploying needs an unscoped EVM window on your account, which the dry run explains. The signer accepts a deployment only if its runtime code hash matches the pin, and refuses a second `LiroRooms` on the same network. Make your own room afterwards with `create-room --label <text> --admin <qor1>`. To point the services at your contracts, put `CHAIN_RPC_URLS`, `ROOMS_ADDRESS`, `ROOMS_CODE_HASHES` and `START_BLOCK` (and the `KEYSTATUS_*` ones) in the config file, or in the environment for `pnpm liro:up`.

---

## Architecture

```mermaid
flowchart TB
    subgraph User["The user's machine"]
        Page["Web page (static)<br/>holds no key"]
        Signer["liro-signer bridge on 127.0.0.1<br/>encrypted keystore, one terminal prompt per operation"]
        Vault["Passkey vault (separate origin)<br/>opens only; none hosted yet"]
    end
    subgraph Services["Services (gateway and indexer also hosted; relay and sponsor not)"]
        Gateway["gateway<br/>encrypted files, chain-gated access"]
        Indexer["indexer"]
        Relay["relay"]
        Sponsor["sponsor"]
    end
    subgraph Chain["qorechain-diana"]
        PQC["x/pqc key registry"]
        Rooms["LiroRooms · LiroKeyStatus · LiroCouncil"]
        Escrow["LiroEscrow<br/>not deployed"]
    end
    Page <-->|"paired session"| Signer
    Page <-.->|"build that names a vault"| Vault
    Page <-->|"encrypted files"| Gateway
    Page -->|"reads"| Chain
    Signer -->|"reads; sends only after a yes"| Chain
    Gateway -->|"reads: who may fetch"| Rooms
    Indexer -->|"reads events"| Rooms
```

## Document flow

```mermaid
sequenceDiagram
    actor S as Sender
    participant P as Web page
    participant K as Sender's signer
    participant G as Gateway
    participant C as diana
    participant R as Recipient's page and signer

    S->>P: Drop a file, add recipient cards
    P->>K: Seal (cards)
    K->>C: Check every card against the registered keys
    K-->>P: After a yes: signed manifest and body keys
    P->>G: Upload the encrypted body
    P->>K: Anchor
    K->>C: After a yes: record the manifest hash in LiroRooms
    R->>G: Fetch the envelope
    R->>C: Verify signer, members commitment and current record
    R->>G: Fetch the encrypted body with a member token from the recipient's signer
    G->>C: Is this version current, the member listed and not revoked?
    G-->>R: Encrypted body, decrypted in the page
```

---

## What is verified

**Check a document without trusting the gateway.** `verify-document` checks a published V2 document with no key and decrypts nothing:

```bash
node packages/signer/dist/cli.js verify-document my.envelope           # chain facts from the gateway; the report says so
node packages/signer/dist/cli.js verify-document my.envelope --light   # each fact checked against block headers
```

With `--light` the signer reads the chain's state and checks every value against a block header that more than two thirds of the validators signed, starting from a pinned checkpoint. It proves the contract's code hash, the room, the document's record and anchor history, the uploader's role, the signer's and recipients' registered keys, the card watermark, and key-rotation transactions that are not too far behind the checkpoint (an older rotation is reported as "unverifiable", never as confirmed). The report lists each fact as proven, from the gateway, or not checked, and a failed proof, an expired checkpoint or an unanswering `--witness` is a failure (exit 1), never a quiet fall back. What it does **not** give: the validators sign with classical keys, so this is not post-quantum; events and logs are not in a header; the checkpoint itself is taken on trust (see the release checklist); and without a `--witness <rpc>` (a node you run) one public operator is the only source. `verify-envelope` is for V1 documents only.

---

## Where it lives

### Hosted

| What | Where |
| --- | --- |
| Web page (static, Vercel) | <https://liro.xavio.dev> |
| Gateway (Cloud Run, europe-west1) | `https://liro-gateway-177420827020.europe-west1.run.app` |
| Indexer read API (Cloud Run, europe-west1) | `https://liro-indexer-177420827020.europe-west1.run.app` |

### Deployed on diana

| Contract | Address |
| --- | --- |
| `LiroRooms` | `0xad586c2d03d6e077483e208228511a9c1e0a2c7c` |
| `LiroKeyStatus` | `0x1cd2ff669be522e7594c3bae6a1ea89764bd2500` |
| `LiroCouncil` (2 of 3 owners, 48 h) | `0x9198aa824f59a5db0ed31aacbd522882706067f2` |

`LiroEscrow` has no address: it is not deployed. A first demo room (`liro-demo-room-1`, id `0xa668280a5700cc958d8a146ae8747c4682ce53ad90c2fe8ff7d81f74bb17f062`) holds a real anchored document: transaction `0x016e736d764f2077062a79d7951a7f199d995492bd7440934c7f52a79a31a764`, block 11150973. The signer checks each contract's runtime code hash against a pin before it trusts it.

### In the code

| Capability | Code |
| --- | --- |
| Envelope format v2 and the five-attack demo | [`packages/envelope`](./packages/envelope) |
| The signer's bridge: pairing, seal, open, anchor, remove | [`packages/signer/src/bridge`](./packages/signer/src/bridge) |
| Checking a published document (`verify-document`) | [`packages/signer/src/verify-document.ts`](./packages/signer/src/verify-document.ts) |
| Light client: state proofs against block headers | [`packages/lightproof`](./packages/lightproof), [`web/src/lib/light`](./web/src/lib/light) |
| Contracts V2, including the escrow | [`contracts/src/v2`](./contracts/src/v2) |
| Paid access: signer routes, access request, read-only page | [`routes-pay.ts`](./packages/signer/src/bridge/routes-pay.ts), [`pay-request.ts`](./packages/signer/src/pay-request.ts), [`web/src/lib/pay`](./web/src/lib/pay) |
| Passkey vault and its enrolment | [`web-vault`](./web-vault), [`routes-vault.ts`](./packages/signer/src/bridge/routes-vault.ts) |
| Chain-gated file access | [`services/gateway`](./services/gateway) |
| Google Cloud deployment | [`deploy/gcp`](./deploy/gcp) |

---

## Repository layout

| Part | Where | What it does |
| --- | --- | --- |
| Envelope library | `packages/envelope` | Seal and open (format v2): a signed canonical manifest, a transcript bound into every key wrap, member leaves in a Merkle root, and the attack demo. |
| Signer | `packages/signer` (`liro-signer`) | The only place secrets live: an encrypted keystore, key registration and rotation, recipient cards, contract deployment, and a localhost **bridge** (`liro-signer serve`) the web page talks to. Dry-run by default. |
| Contracts | `contracts` (Foundry) | `LiroRooms` (rooms, roles, document anchors, an event log), `LiroKeyStatus` (key and card status), `LiroCouncil` (a multi-owner guard), `LiroEscrow` (payment-gated access; not deployed). |
| Web app | `web` (SvelteKit, static) | The page to send, open and verify documents. It never holds a key: it asks the local signer (or the passkey vault, for opening). |
| Passkey vault | `web-vault` | A separate static app on its own origin that can open documents with a passkey; it cannot sign as you. |
| Light client | `packages/lightproof` | Reads chain state and checks it against block headers from a pinned checkpoint. |
| Services | `services/*` | `gateway` (stores encrypted blobs and serves them only to members the chain names), `relay` (email notices, a directory, abuse reports and takedown), `sponsor` (pays gas within a budget), `indexer` (follows the contracts), plus shared libraries. All read the chain; none holds user keys. |
| ABI and addresses | `packages/abi` | Generated ABIs and the pinned code hashes of the deployed contracts. |

```
packages/   envelope (format v2), signer (CLI and bridge), lightproof (light client), abi (ABIs and pins)
services/   gateway, relay, sponsor, indexer; chain-reader, gateway-client, receipt-check, service-kit
contracts/  Foundry: the frozen V1 contract and the V2 contracts
web/        the static web app (SvelteKit)
web-vault/  the passkey vault, a separate static app
deploy/     the Google Cloud scripts
scripts/    local run, CI helpers
```

---

## Development

**Prerequisites:** Node 24, pnpm 11 and about 1.5 GB of free memory; [Foundry](https://getfoundry.sh) for the contracts.

```bash
pnpm install
pnpm build            # every package
pnpm test             # core suites, no Foundry needed
pnpm test:all         # every suite (about 3 GB; builds the V2 contract artifacts, so it needs Foundry)
pnpm run demo         # the five attacks, offline
```

### Release checklist

Before a release, refresh the light-client checkpoints (the one thing the light client takes on trust):

```bash
node packages/lightproof/scripts/capture-checkpoint.mjs --network diana --rpc <cometbft rpc> --rest <rest> --compare <a second rpc>
```

Copy the four values it prints (height, block hash, block time, chain id) into the network's profile in `packages/envelope/src/profiles.ts`. Today every public endpoint is run by the same operator, so `--compare` against a second public node is not an independent check: **a person must compare the pinned block hash with a second channel** (a node you run, a block explorer, or the QoreChain team) before shipping. CI refuses a release whose pin is older than 10 days, and the nightly job opens a "refresh the pinned checkpoints" issue once a pin is older than 7 days.

---

What Liro does not protect: <https://liro.xavio.dev/limits>

---

## License

MIT, see [LICENSE](LICENSE).

> **Prototype software:** provided "as is", without warranty of any kind. Liro has not been audited by a third party.
