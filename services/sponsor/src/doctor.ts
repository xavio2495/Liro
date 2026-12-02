// `liro-sponsor doctor`: checks everything about a deployment that can be checked without sending anything. It never prints a
// path's content, a passphrase or a key; it says what is wrong and how to fix it.
import { accessSync, constants, readFileSync, statSync } from "node:fs";
import { read } from "@liro/service-kit";
import { parseSponsorConfig } from "./config.js";

export interface Check {
  name: string;
  status: "ok" | "warn" | "fail";
  detail: string;
}

const ok = (name: string, detail: string): Check => ({ name, status: "ok", detail });
const warn = (name: string, detail: string): Check => ({ name, status: "warn", detail });
const fail = (name: string, detail: string): Check => ({ name, status: "fail", detail });

function secretFile(name: string, path: string | undefined): Check {
  if (!path) return fail(name, "not set");
  try {
    const st = statSync(path);
    if (!st.isFile()) return fail(name, "is not a regular file");
    if (st.mode & 0o077) return fail(name, "is readable by group or others: chmod 600 it");
    if (st.size === 0) return fail(name, "is empty");
    readFileSync(path); // readable by this user
    return ok(name, "present, owner-only, not empty");
  } catch {
    return fail(name, "cannot be read by this user");
  }
}

export async function runDoctor(
  env: Record<string, string | undefined>,
  deps: { verifyChain?: () => Promise<void> } = {},
): Promise<Check[]> {
  const out: Check[] = [];
  let config: ReturnType<typeof parseSponsorConfig> | undefined;
  try {
    config = parseSponsorConfig(env);
    out.push(ok("configuration", `profile ${config.profile}`));
  } catch (e) {
    out.push(fail("configuration", e instanceof Error ? e.message : "invalid"));
    return out;
  }
  out.push(secretFile("keystore", read(env, "SPONSOR_KEYSTORE")));
  out.push(secretFile("passphrase file", read(env, "SPONSOR_PASSPHRASE_FILE")));
  try {
    accessSync(config.dataDir, constants.W_OK);
    out.push(ok("data directory", "writable"));
  } catch {
    out.push(fail("data directory", "does not exist or is not writable by this user"));
  }
  if (config.profile === "production" && config.trustedCidrs.length === 0) {
    out.push(
      warn(
        "trusted proxies",
        "none set: every client will look like the proxy, or like itself without one",
      ),
    );
  }
  if (config.profile === "production" && config.onboard.maxSpendPerDayUqor <= 0) {
    out.push(fail("onboarding budget", "no daily ceiling"));
  } else {
    out.push(ok("onboarding budget", `${config.onboard.maxSpendPerDayUqor} uqor per day`));
  }
  if (!config.anchor) {
    out.push(
      warn("anchoring", "off (no ROOMS_ADDRESS): the sponsor only does fee-grant onboarding"),
    );
  } else {
    out.push(
      config.anchor.maxSpendPerDayUqor > 0
        ? ok("anchoring budget", `${config.anchor.maxSpendPerDayUqor} uqor per day`)
        : warn("anchoring budget", "no daily ceiling (development only)"),
    );
    if (config.anchor.voucherIssuers) {
      out.push(
        ok("vouchers", `only ${config.anchor.voucherIssuers.length} named issuer(s) are honoured`),
      );
    } else if (config.anchor.voucherOpen) {
      out.push(
        warn(
          "vouchers",
          "OPEN: vouchers of any room admin or uploader are taken. Accounts and rooms are cheap to make, so open mode is Sybil-able; only the daily ceiling for all unnamed issuers bounds it. Name the issuers (ANCHOR_VOUCHER_ISSUERS) to avoid it",
        ),
      );
    } else {
      out.push(ok("vouchers", "off (production without named issuers or ANCHOR_VOUCHER_OPEN=1)"));
    }
    if (deps.verifyChain) {
      try {
        await deps.verifyChain();
        out.push(ok("contract identity", "chain, code hash and version are the pinned ones"));
      } catch (e) {
        out.push(
          fail("contract identity", e instanceof Error ? e.message.slice(0, 200) : "failed"),
        );
      }
    }
  }
  return out;
}

export const worst = (checks: Check[]): Check["status"] =>
  checks.some((c) => c.status === "fail")
    ? "fail"
    : checks.some((c) => c.status === "warn")
      ? "warn"
      : "ok";

export const render = (checks: Check[]): string =>
  checks
    .map(
      (c) =>
        `${c.status === "ok" ? "ok  " : c.status === "warn" ? "warn" : "FAIL"}  ${c.name}: ${c.detail}`,
    )
    .join("\n");
