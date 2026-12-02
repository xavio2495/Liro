import { closeSync, openSync, readFileSync, unlinkSync, writeSync } from "node:fs";
import { SignerError } from "../config.js";

/**
 * While the bridge runs it holds `<keystore>.bridge` (its process id). The bridge saves counters (device-list and card
 * sequence numbers) into the keystore as it signs; a CLI command that rewrote the keystore at the same time could silently
 * roll one of them back. So a CLI write refuses while a LIVE bridge holds the file, and a second bridge refuses to start.
 * A file left by a process that no longer exists is stale and is replaced.
 */
const lockPath = (keystorePath: string): string => `${keystorePath}.bridge`;

function alive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM"; // exists, not ours
  }
}

function holder(keystorePath: string): number | undefined {
  try {
    const pid = Number(readFileSync(lockPath(keystorePath), "utf8").trim());
    return alive(pid) ? pid : undefined;
  } catch {
    return undefined;
  }
}

/** Refuse when a live bridge holds this keystore (used by every CLI write). */
export function assertNoBridge(keystorePath: string): void {
  const pid = holder(keystorePath);
  if (pid !== undefined && pid !== process.pid) {
    throw new SignerError(
      "KEYSTORE_IN_USE",
      `the bridge (process ${pid}) holds this keystore: stop it (q in its terminal) before changing the keystore, or its counters could be rolled back`,
    );
  }
}

/** Take the keystore for the bridge; returns the release function. */
export function acquireBridgeLock(keystorePath: string): () => void {
  const path = lockPath(keystorePath);
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(path, "wx", 0o600);
      writeSync(fd, `${process.pid}\n`);
      closeSync(fd);
      return () => {
        try {
          unlinkSync(path);
        } catch {
          // already gone
        }
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      const pid = holder(keystorePath);
      if (pid !== undefined) {
        throw new SignerError(
          "KEYSTORE_IN_USE",
          `another bridge (process ${pid}) already holds this keystore`,
        );
      }
      try {
        unlinkSync(path); // stale: its process is gone
      } catch {
        // someone else cleaned it
      }
    }
  }
  throw new SignerError("KEYSTORE_IN_USE", "could not take the keystore for the bridge");
}
