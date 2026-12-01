/** Shown verbatim in the "Honest limits" tab. Keep in step with the project's stated limitations. */
export const LIMITS: ReadonlyArray<{ title: string; body: string }> = [
  {
    title: "Someone who can read a document can leak it",
    body: "Liro makes the member list and the document unforgeable and attributable. It cannot stop a member from copying what they decrypted, or the key they hold.",
  },
  {
    title: "Revocation does not reach copies already downloaded",
    body: "Removing a member moves the room to a new epoch and later documents are sealed without them. A copy they already hold stays readable to them. The checks here stop a replay being passed off as the room's current document, nothing more.",
  },
  {
    title: "Membership and activity are visible",
    body: "Member addresses and key hashes sit in the manifest, and the contract log shows who was granted, who fetched and when. There is no hidden-participation mode.",
  },
  {
    title: "Authenticity depends on the on-chain record",
    body: "Uploader, manifest hash and epoch come from the room contract, never from the file. If the owner's contract key is compromised, so is the room.",
  },
  {
    title: "The body cipher is still AES-256-GCM",
    body: "Liro commits to the key (a hash of it in the signed manifest) and pins the ciphertext hash. It does not replace GCM with a fully committing AEAD, and it relies on QoreSeal's KEM construction rather than a hand-built HPKE transcript.",
  },
  {
    title: "This page can verify, not decrypt",
    body: "It never holds a seed or a signing key. It proves who signed what for which members; it cannot show that an entry unwraps. Only a member, using the local signer, can open the document.",
  },
  {
    title: "Recipient cards carry no expiry",
    body: "Only an issue date. Liro enforces a maximum age (30 days) but a card cannot be revoked inside that window.",
  },
  {
    title: "One gateway, no light client",
    body: "Every on-chain fact this page and the CLI use (the contract record, the key registry, the code hash) comes from one HTTPS gateway, with no light client and no second source. A compromised gateway could serve a matching forged key and record.",
  },
  {
    title: "Testnet only",
    body: "qorechain-diana. Nothing here has been reviewed for mainnet; custom precompiles and the qor_ RPC namespace do not exist there.",
  },
];
