export const USAGE = `liro-signer: local signer for Liro (testnet qorechain-diana only)

The mnemonic is read from the QORE_MNEMONIC environment variable only.
  node --env-file=packages/signer/.env.<persona> packages/signer/dist/cli.js <command>

Commands that send a transaction are DRY-RUN BY DEFAULT: they sign offline, print the tx and send
nothing. Add --broadcast to send it live. Unknown or misspelled flags are an error.

  init [--generate-passphrase] [--keystore <path>]
                        START HERE: a new identity in one command. Makes the encrypted keystore (default
                        ~/.config/liro/keystore.json), shows your 24 recovery words once and asks 3 back, prints your qor1
                        address, the faucet link and the next steps. --generate-passphrase makes a random passphrase and
                        shows it once beside the words (otherwise you type one, 12 characters or more). Nothing secret is
                        saved to a file but the encrypted keystore. No .env files are needed.
  register [--broadcast] [--keystore <path>]
                        after funding: registers both keys (ML-DSA, then ML-KEM) in order, skipping what is already
                        done, with ONE passphrase prompt. A dry run unless --broadcast; an unfunded account is told where
                        the faucet is.
  init-persona <name>   generate a mnemonic into packages/signer/.env.<name> (mode 600), print addresses
  keys <init|import-env|status|backup|allow-send> [--keystore <path>]
                        the encrypted keystore (default ~/.config/liro/keystore.json, mode 600): the passphrase is typed
                        at a terminal with echo off, never given on a command line.
                        init [--allow-send <network>]  new identity: 24 recovery words shown ONCE (you type 3 back), a
                          random seal key, an encrypted keystore. Then run keys backup: the words restore your identity,
                          the backup file restores your access to documents sent to you.
                        import-env <file> [--allow-send <network>]  one-time import of a persona env file (a legacy account);
                          deletes nothing. It may NOT send on any network unless you say so here or with allow-send later.
                        status                public facts only: address, key generations, networks it may send on
                        backup <file>         a verified encrypted copy (mode 600, never over an existing file)
                        allow-send <network>  let this keystore send live transactions on that network
                        card [--ttl-days <1-30, default 7>] [--display-name <name>] [--out <file>] [--wait]
                          issue a card v2 for this keystore's account: your seal key, signed by your ML-DSA key and
                          bound to the height of your KEM registration (so a rotation retires old cards). Refuses when
                          the chain does not show exactly these keys. Needs a registered ML-DSA and KEM key. With
                          LIRO_KEY_STATUS_ADDRESS set it also reads your cards watermark and refuses to issue a card below
                          it (--wait waits up to 5 minutes for a watermark that is a few seconds ahead).
                        rotate-mldsa [--reason normal|compromised] [--backup <file>] [--broadcast] [--no-reopen-window] [--reopen-unscoped]
                          replace your ML-DSA signing key on chain (costs about 52k uqor). The chain DELETES your EVM
                          window when the key rotates: this reads it first and opens an equivalent one with the new key
                          afterwards. Same pending/backup/resume safety as rotate-kem, and it issues a rotation
                          certificate signed by BOTH keys so documents signed with the old key stay verifiable.
                        rotate-kem --fresh [--backup <file>] [--broadcast]  register a new RANDOM seal key (dry run by
                          default, writes nothing). Live: the new key is recorded as pending, a verified backup is made
                          first (--backup is required), the chain replaces the old KEM key, then the new key becomes
                          active and the old one retired (it still opens old documents). Run it again after an
                          interruption: it resumes. Protects documents sealed AFTER it; old copies stay readable by
                          whoever already holds the old key.
  address               print the qor1 and 0x addresses
  status [--address <qor1>]   read-only: which keys are registered on chain (--address needs no mnemonic)
  register-pqc          step 1: register the ML-DSA-87 key (classical-signed, the account's first tx)
  register-kem          step 2: register the ML-KEM-1024 key (hybrid-signed, needs step 1)
  send --to <persona qor1> --amount-uqor <n>
                        bank send to alice, bob, outsider or devtest only; at most 20 QOR per tx
  open-window --blocks <n> --max-txs <n> --max-value-uqor <n> (--targets 0xA,0xB | --unscoped)
                        open an EVM window; scoped to the given contracts, or --unscoped (only to deploy)
  close-window [--broadcast]
                        close this account's EVM window now (takes effect in the same block). The dry run prints
                        the window it would close; every EVM tx still allowed under it is lost, and a new window
                        costs another Cosmos tx. Needs the ML-DSA key on chain.
  deploy [--broadcast] [--force] [--fee-mode eip1559|legacy]  deploy LiroDataRoom (needs a live UNSCOPED window sized for it; see the dry run)
  create-room --label <text> --admin <0x|qor1> [--delay s] [--flags n] [--uploaders a,b] [--grantors a,b] [--guardians a,b]
              [--relayers a,b] [--broadcast]
                        create a V2 room on the deployed LiroRooms (a dry run unless --broadcast). The room id is derived from
                        your account and the label, so the same label is the same room. Needs your EVM window scoped to the
                        LiroRooms address to broadcast; the dry run prints the room id, the gas and the fee.
  revoke-leaves --room <hex64> --doc <hex64> --leaves <hex64,hex64> [--broadcast]
                        step 1 of removing someone from a document (a dry run unless --broadcast): from the moment it is
                        recorded the leaf is refused for every version. Anything already downloaded stays readable to them.
                        Needs GRANTOR or GUARDIAN of the room, or its admin, and your window scoped to LiroRooms.
  serve --origin <https origin> [--origin ...] [--port 41763] [--keystore <file>] [--idle-lock 15m] [--dev] [--pair-link] [--vault-origin <https origin> ...]
                        run the localhost bridge in this terminal so a web page can ask this signer for signatures and
                        keys without ever holding them. Pairing, every confirmation and every key stay here; it locks
                        itself after the idle time and when you quit (q, or Ctrl-C). --dev allows http://localhost origins.
                        p (or --pair-link at start) prints a one-click pairing link for a configured origin: open it and
                        answer one prompt instead of typing eight words. It works once, for 2 minutes.
                        --vault-origin lists the exact origins of passkey vaults this bridge may enrol (none by default).
                        Paid access (offer, pay, confirm, dispute, claim, withdraw) is asked for by the page and confirmed
                        here, one prompt per transaction; it needs an escrow pinned in the network profile (none is yet).
  deploy --contract LiroRooms|LiroKeyStatus|LiroCouncil [--owners 0x..,0x.. --threshold k --delay seconds] [--broadcast] [--force]
                        deploy a V2 contract. A dry run by default. After a broadcast the code at the new address must equal
                        the build's runtime code and every read-back of its descriptor must agree, or the deploy is reported
                        as failed. LiroRooms and LiroKeyStatus are one per network (LIRO_ROOMS_ADDRESS / LIRO_KEY_STATUS_ADDRESS
                        already holding code refuses a second one unless --force). A council has no defaults: you name its
                        owners, threshold and delay.
  verify-document <envelope> [--light] [--witness <rpc> ...] [--json]
                        KEYLESS check of a V2 document (nobody decrypts anything): the signature, the anchor, the uploader's
                        role and the recipients' keys against the chain. By default the chain facts come from the gateway and
                        the report SAYS so. --light reads each fact from chain state and checks it against block headers
                        (from a pinned checkpoint; more than two thirds of the validators' voting power must have signed them), and lists fact by
                        fact what was proven and what still came from the gateway. A failed proof is a FAILED check (exit 1),
                        never a quiet fall back to the gateway. --witness <rpc> (repeatable, with --light) cross-checks every
                        header against a node you run. Header signatures are classical Ed25519 (not post-quantum), and
                        without a witness one public operator is the only source. Exit 0 authentic, 1 a check failed,
                        3 partially verified.
  verify-envelope <envelope> [--doc <id>] [--body <file>] [--cards <dir>] [--contract <0x>] [--expect-codehash <0x..>] [--json]
                        for V1 documents only (the old LiroDataRoom contract); a V2 document is checked with verify-document.
                        KEYLESS: needs no mnemonic and decrypts nothing. Checks the signature against the uploader's
                        on-chain key, the contract's code hash and record, the member set and the epoch.
                        Exit 0 authentic, 1 a check failed, 3 partially verified (not authentic).
  check-access --doc <id> --who <qor1> [--contract <0x>] [--expect-codehash <0x..>]
                        read-only: does the contract list a live grant? Another contract needs --expect-codehash.
  window-status         read-only: the account's EVM window
  card [--out <file>]   step 3: issue a signed recipient card (needs steps 1 and 2)
  verify-card <file> [--max-age-days <n>]   check a card against the chain keys and its age
Contract calls (--contract or LIRO_DATAROOM_ADDRESS; dry-run by default, --broadcast sends; need a live window scoped to the
contract). Like open/check-access/verify-envelope, the contract's runtime code must hash to the pin BEFORE anything is
planned or signed: built in for the shipped contract, --expect-codehash for any other.
EVM fees: the dry run prints expectedFeeUqor (what it should cost at today's quote) and windowCostUqor (the ceiling).
--fee-mode eip1559 (default) pays the base fee + a 1 wei tip and refunds the rest of its ceiling; legacy pays the node's
price +12.5% in full (about 27% more) and is the fallback if a node refuses type-2 txs. Every buffer is in src/gas.ts.
  register-doc (--seal <seal-output.json> | --doc <id> --manifest-hash <0x..> --body-hash <0x..>
                --member-set-digest <0x..> --epoch <n> --uri <uri>) [--contract <0x>] [--expect-codehash <0x..>] [--fee-mode eip1559|legacy]  owner only
  grant --doc <id> --to <qor1,qor1> --expiry <unix-seconds|0> [--contract <0x>] [--expect-codehash <0x..>] [--fee-mode ..]   owner only
  revoke --doc <id> --to <qor1> [--contract <0x>] [--expect-codehash <0x..>] [--fee-mode ..]   owner only
  record-access --doc <id> [--contract <0x>] [--expect-codehash <0x..>] [--fee-mode ..]   run as a granted recipient
  seal <file> --doc <id> --to <qor1,qor1,...> --epoch <n> [--out <dir>] [--cards <dir>] [--uri <uri>] [--max-age-days <n>]
                        seal a file to the members and sign the envelope with your ML-DSA-87 key. Sends NO
                        transaction. Writes <out>/doc-*.envelope and .body, prints docId, manifestHash,
                        bodyHash, memberSetDigest, epoch and uri: exactly registerDocument's arguments.
                        --doc is 0x + 64 hex (bytes32) or a label [a-z0-9._-]; --cards holds each
                        member's card (default ./cards); --out defaults to ./liro-out; a card older than 30 days is
                        refused unless --max-age-days (at most 365) allows it.
  open <envelope> --doc <id> [--contract <0x>] [--body <file>] [--out <file>] [--expect-codehash <0x..>]
                        open a document you are a member of. Uploader, manifest hash and epoch come from
                        LiroDataRoom.getDocument (--contract or LIRO_DATAROOM_ADDRESS), never from the
                        envelope. Writes the plaintext (mode 600) and prints a summary. Sends NO transaction.
Flags on register-pqc, register-kem, send, open-window, close-window, deploy: [--broadcast]
--fee-granter <qor1> (register-pqc, register-kem, send, open-window, close-window): the fee is paid by that account's
x/feegrant allowance (the tx is still signed by you). The signer reads the allowance first and refuses, with the reason,
when there is none, it expired, it is smaller than the fee, or it is restricted to other message types (exact URLs).
Network: --network diana|vladi (or LIRO_NETWORK; default diana). vladi is mainnet: selecting it needs
LIRO_I_UNDERSTAND_MAINNET=1 and its endpoints from QORE_REST/QORE_RPC/QORE_EVM_RPC; it has no pinned Liro deployment, so
every --broadcast on it is refused (NETWORK_REFUSED) whatever else is set.
Sending is limited, for now, to the demo personas (owner, alice, bob, outsider) and accounts made by init-persona on this
machine: --broadcast from any other mnemonic is refused (NOT_A_PERSONA, exit 2) before the network is touched. Dry runs
and reads work with any account.
Exit codes (every command): 0 done, 1 failed (the chain, the contract or a check said no; network trouble),
2 usage or input error (nothing was sent or verified), 3 verify-envelope and verify-document only: partially verified.
A Cosmos tx is simulated first and is NEVER sent if the node refuses it or cannot be asked (a node without the
simulate endpoint cannot be used for register-pqc, register-kem, send or open-window of an existing account).
Network: every request times out after 15 s; idempotent reads are tried 3 times (400 ms, 800 ms backoff); a send is never retried.
--force (deploy) deploys even if LIRO_DATAROOM_ADDRESS already has code.
`;

/** Every command the CLI dispatches. A test checks each has a help block. */
export const COMMANDS = [
  "init-persona",
  "keys",
  "address",
  "status",
  "register-pqc",
  "register-kem",
  "send",
  "open-window",
  "close-window",
  "deploy",
  "serve",
  "create-room",
  "revoke-leaves",
  "window-status",
  "check-access",
  "card",
  "verify-card",
  "verify-envelope",
  "verify-document",
  "seal",
  "open",
  "register-doc",
  "grant",
  "revoke",
  "record-access",
] as const;

/** Commands that can send a transaction: dry-run unless --broadcast. */
const BROADCASTING = new Set([
  "register-pqc",
  "register-kem",
  "send",
  "open-window",
  "close-window",
  "deploy",
  "register-doc",
  "grant",
  "revoke",
  "record-access",
]);

/** The usage lines of one command (its line plus continuation lines), or null if it has none. */
export function commandHelp(cmd: string): string | null {
  const lines = USAGE.split("\n");
  const start = lines.findIndex((l) => l.startsWith(`  ${cmd} `) || l === `  ${cmd}`);
  if (start < 0) return null;
  const block = [lines[start] as string];
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i] as string;
    if (!l.startsWith("    ")) break; // continuation lines are indented deeper than command lines
    block.push(l);
  }
  const foot = BROADCASTING.has(cmd)
    ? ["", "Dry-run by default: it signs offline and prints the tx. Add --broadcast to send it."]
    : [];
  return [`liro-signer ${cmd}`, "", ...block, ...foot].join("\n");
}

/**
 * `--help` / `-h` anywhere in the arguments. Returns what to print and the exit code, or null when
 * help was not asked for. No command (or help first) prints the global usage; a known command prints
 * its own; an unknown command prints the global usage and exits 2 (a typo is still a failure).
 */
export function helpRequest(argv: readonly string[]): { text: string; exitCode: 0 | 2 } | null {
  if (!argv.includes("--help") && !argv.includes("-h")) return null;
  const cmd = argv[0];
  if (cmd === undefined || cmd.startsWith("-")) return { text: USAGE, exitCode: 0 };
  const text = commandHelp(cmd);
  return text ? { text, exitCode: 0 } : { text: USAGE, exitCode: 2 };
}
