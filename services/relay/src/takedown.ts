// The operator's commands (SPEC-SERVICES §3.4): `liro-relay takedown <docId> <kind>`, `restore <docId>`, `reports`, `audit-verify`
// and `transparency <YYYY-MM>`. A human runs them; nothing here fires on a count of reports. Order matters: the document is
// BLOCKED at the relay and the action is WRITTEN to the audit log first, then the gateway is asked, so an attempt that
// failed halfway is still on record and can simply be run again (every step is idempotent).
import { hmacHex } from "@liro/service-kit";
import { AuditLog } from "./audit.js";
import type { RelayConfig } from "./config.js";
import type { RelayStore } from "./store.js";
import { REPORT_KINDS } from "./validate.js";

export interface TakedownDeps {
  config: Pick<RelayConfig, "gatewayAdmin">;
  store: RelayStore;
  now: () => number;
  operator: string;
  fetchImpl?: typeof fetch;
}

async function askGateway(
  d: TakedownDeps,
  body: { docId: string; action: "withdraw" | "restore"; kind?: string },
): Promise<{ blobs: number; docs: number }> {
  const admin = d.config.gatewayAdmin;
  if (!admin) throw new Error("GATEWAY_ADMIN_URL and GATEWAY_ADMIN_SECRET are not set");
  const raw = JSON.stringify(body);
  const ts = String(d.now());
  const res = await (d.fetchImpl ?? fetch)(`${admin.url}/v1/admin/takedown`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-liro-timestamp": ts,
      "x-liro-signature": hmacHex(admin.secret, `${ts}.${raw}`),
    },
    body: raw,
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`the gateway answered ${res.status}`);
  return (await res.json()) as { blobs: number; docs: number };
}

export interface TakedownResult {
  /** The hash of the audit line that records the action. */
  audit: string;
  gateway: { blobs: number; docs: number } | { error: string };
}

export async function takedown(
  d: TakedownDeps,
  docId: string,
  kind: string,
): Promise<TakedownResult> {
  if (!REPORT_KINDS.includes(kind))
    throw new RangeError(`kind must be one of ${REPORT_KINDS.join(", ")}`);
  AuditLog.check({ docId, kind, operator: d.operator }); // before anything is blocked or written
  const now = d.now();
  d.store.blockDoc(docId, kind, now);
  const line = new AuditLog(d.store).append({
    at: now,
    action: "withdraw",
    docId,
    kind,
    operator: d.operator,
  });
  try {
    return { audit: line.hash, gateway: await askGateway(d, { docId, action: "withdraw", kind }) };
  } catch (e) {
    return { audit: line.hash, gateway: { error: e instanceof Error ? e.message : "failed" } };
  }
}

export async function restore(d: TakedownDeps, docId: string): Promise<TakedownResult> {
  AuditLog.check({ docId, kind: "other", operator: d.operator });
  const now = d.now();
  const was = d.store.blockedKind(docId) ?? "other";
  const line = new AuditLog(d.store).append({
    at: now,
    action: "restore",
    docId,
    kind: was,
    operator: d.operator,
  });
  try {
    const gateway = await askGateway(d, { docId, action: "restore" });
    d.store.unblockDoc(docId); // mails for it may go out again only once the gateway has put it back
    return { audit: line.hash, gateway };
  } catch (e) {
    return { audit: line.hash, gateway: { error: e instanceof Error ? e.message : "failed" } };
  }
}
