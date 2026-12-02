import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { SignedHeader, ValidatorSet } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));

export interface RealBlock {
  signedHeader: SignedHeader;
  validators: ValidatorSet["validators"];
  nextValidators: ValidatorSet["validators"];
}

export interface RealHeaders {
  chainId: string;
  capturedAt: string;
  checkpoint: number;
  heights: number[];
  blocks: Record<string, RealBlock>;
}

export const real: RealHeaders = JSON.parse(
  readFileSync(join(here, "fixtures", "diana-headers.json"), "utf8"),
);

export const block = (h: number): RealBlock => {
  const b = real.blocks[String(h)];
  if (!b) throw new Error(`no captured block ${h}`);
  return b;
};

/** deep copy, so a test can tamper with it */
export function clone<T>(x: T): T {
  return JSON.parse(JSON.stringify(x)) as T;
}
