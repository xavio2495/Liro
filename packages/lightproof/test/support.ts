import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fromHex, type ProofSource, type StoreProof, type TrustedHeader } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));

export interface Entry {
  name: string;
  via: "abci_query" | "eth_getProof";
  store: string;
  address: string;
  slot?: string;
  key: string;
  value: string | null;
  proofs: [string, string];
}

export interface Capture {
  chainId: string;
  stateHeight: number;
  header: { height: number; chainId: string; appHash: string };
  entries: Entry[];
}

export const capture: Capture = JSON.parse(
  readFileSync(join(here, "fixtures", "diana-proofs.json"), "utf8"),
);

export const header: TrustedHeader = {
  chainId: capture.header.chainId,
  height: capture.header.height,
  appHash: fromHex(capture.header.appHash),
};

export function entry(name: string): Entry {
  const e = capture.entries.find((x) => x.name === name);
  if (!e) throw new Error(`no fixture entry: ${name}`);
  return e;
}

export function storeProofOf(e: Entry): StoreProof {
  return {
    store: e.store,
    key: fromHex(e.key),
    value: e.value === null ? null : fromHex(e.value),
    proofs: [fromHex(e.proofs[0]), fromHex(e.proofs[1])],
  };
}

/** A proof source that answers from the capture, as the network would. */
export function fixtureSource(): ProofSource {
  return {
    async storeProof(store, key, height) {
      if (height !== capture.stateHeight) throw new Error("fixture holds one height only");
      const hexKey = Buffer.from(key).toString("hex");
      const e = capture.entries.find((x) => x.store === store && x.key === hexKey);
      if (!e) throw new Error(`fixture has no proof for ${store}/${hexKey}`);
      return storeProofOf(e);
    },
  };
}
