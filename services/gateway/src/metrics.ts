// Prometheus text exposition, deliberately tiny. Labels are fixed small sets (route templates, status classes, error
// codes): never a blob id, token, address or size, so the endpoint cannot become a side channel.
type Labels = Record<string, string>;

const esc = (v: string): string =>
  v.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
const keyOf = (name: string, labels?: Labels): string =>
  labels && Object.keys(labels).length
    ? `${name}{${Object.entries(labels)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}="${esc(v)}"`)
        .join(",")}}`
    : name;

export class Metrics {
  private readonly counters = new Map<string, number>();
  private readonly gauges = new Map<string, number>();
  private readonly help = new Map<string, { type: "counter" | "gauge"; text: string }>();

  describe(name: string, type: "counter" | "gauge", text: string): void {
    this.help.set(name, { type, text });
  }

  inc(name: string, labels?: Labels, by = 1): void {
    const k = keyOf(name, labels);
    this.counters.set(k, (this.counters.get(k) ?? 0) + by);
  }

  set(name: string, value: number, labels?: Labels): void {
    this.gauges.set(keyOf(name, labels), value);
  }

  render(): string {
    const lines: string[] = [];
    const byName = new Map<string, string[]>();
    for (const [k, v] of [...this.counters, ...this.gauges]) {
      const name = k.split("{")[0] as string;
      byName.set(name, [...(byName.get(name) ?? []), `${k} ${v}`]);
    }
    for (const [name, samples] of [...byName].sort(([a], [b]) => a.localeCompare(b))) {
      const h = this.help.get(name);
      if (h) lines.push(`# HELP ${name} ${h.text}`, `# TYPE ${name} ${h.type}`);
      lines.push(...samples.sort());
    }
    return `${lines.join("\n")}\n`;
  }
}

export const nullMetrics = new Metrics();

export function describeGatewayMetrics(m: Metrics): void {
  m.describe(
    "liro_gateway_http_requests_total",
    "counter",
    "HTTP requests by route template and status class",
  );
  m.describe("liro_gateway_errors_total", "counter", "API errors by code");
  m.describe("liro_gateway_uploads_started_total", "counter", "Uploads accepted at init");
  m.describe("liro_gateway_blobs_completed_total", "counter", "Blobs that reached ready");
  m.describe("liro_gateway_downloads_total", "counter", "Counted download sessions");
  m.describe("liro_gateway_blobs_expired_total", "counter", "Blobs deleted by the sweeper");
  m.describe(
    "liro_gateway_docs_anchored_total",
    "counter",
    "docId registrations that flipped to anchored",
  );
  m.describe("liro_gateway_outbox_delivered_total", "counter", "Events delivered to the relay");
  m.describe(
    "liro_gateway_outbox_failures_total",
    "counter",
    "Failed delivery attempts to the relay",
  );
  m.describe("liro_gateway_outbox_pending", "gauge", "Events waiting for delivery");
  m.describe("liro_gateway_sweep_seconds", "gauge", "Duration of the last background pass");
  m.describe("liro_gateway_stored_bytes", "gauge", "Bytes held, by lifecycle class");
}
