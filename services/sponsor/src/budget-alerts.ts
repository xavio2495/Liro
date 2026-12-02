// Tells the operators (through the relay) when the day's fee budget is nearly used up and when it has stopped anchoring.
// Each level is told once a UTC day; a send that fails is tried again on the next check. Public numbers only.
import { type AlertPayload, type Clock, systemClock } from "@liro/service-kit";
import type { AnchorBudget } from "./anchor.js";

export interface BudgetAlertOptions {
  sink: { send(alert: AlertPayload): Promise<void> };
  /** The share of the day's budget at which the warning is sent (percent). */
  warnPct?: number;
  clock?: Clock;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export class BudgetAlerts {
  private told = new Set<string>();
  private day = -1;
  constructor(private readonly o: BudgetAlertOptions) {}

  async check(b: AnchorBudget): Promise<number> {
    if (b.limitUqor <= 0) return 0; // no limit (development): nothing to warn about
    const today = Math.floor((this.o.clock ?? systemClock).now() / 86_400);
    if (today !== this.day) {
      this.day = today;
      this.told.clear();
    }
    const level = b.stopped
      ? "stopped"
      : b.ratio * 100 >= (this.o.warnPct ?? 80)
        ? "warning"
        : null;
    if (level === null) return 0;
    // a stop includes the warning: say only the stronger one
    if (this.told.has(level) || (level === "warning" && this.told.has("stopped"))) return 0;
    const alert: AlertPayload =
      level === "stopped"
        ? {
            kind: "sponsor_budget_stopped",
            severity: "critical",
            message: `The sponsor used up today's fee budget (${b.spentUqor} of ${b.limitUqor} uqor): anchoring and receipts wait for the next UTC day.`,
          }
        : {
            kind: "sponsor_budget_warning",
            severity: "warning",
            message: `The sponsor has used ${Math.round(b.ratio * 100)}% of today's fee budget (${b.spentUqor} of ${b.limitUqor} uqor).`,
          };
    try {
      await this.o.sink.send(alert);
    } catch {
      this.o.log?.("alert_delivery_failed", { kind: alert.kind });
      return 0;
    }
    this.told.add(level);
    return 1;
  }
}
