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
