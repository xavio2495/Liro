import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { parseAlert } from "../../relay/src/validate.js";
import { IndexerStore } from "../src/store.js";
import { type Alert, type AlertSink, Watcher } from "../src/watcher.js";

// The relay refuses an alert whose message is not one line of plain text (it would be mailed). The text the watcher builds
// from an error can carry what the failing node or library wrote, and a refused alert is never delivered. These pin that
// every alert the watcher makes passes the relay's own check.
class Sink implements AlertSink {
  sent: Alert[] = [];
  async send(a: Alert) {
    this.sent.push(a);
  }
}
const status = (over = {}) => ({
  cursor: 100,
  latest: 100,
  lagBlocks: 0,
  suspectRooms: [] as string[],
  lastError: null as string | null,
  verifyErrors: 0,
  getLogsErrors: 0,
  ...over,
});
const watcher = (sink: Sink) =>
  new Watcher({
    store: new IndexerStore(":memory:"),
    sink,
    rooms: "all",
    clock: new ManualClock(1_800_000_000),
    maxLagBlocks: 10,
  });
const accepted = (a: Alert) => {
  try {
    parseAlert(a);
    return true;
  } catch {
    return false;
  }
};

describe("watcher text and the relay's one-line rule", () => {
  it("plain health alerts pass", async () => {
    const sink = new Sink();
    await watcher(sink).checkHealth(
      status({ lagBlocks: 50, lastError: "boom", suspectRooms: ["a".repeat(64)] }),
    );
    expect(sink.sent.length).toBe(3);
    for (const a of sink.sent) expect(accepted(a), a.message).toBe(true);
  });

  // ALR-1: the library that talks to the node writes multi-line error messages ("HTTP request failed.\n\nStatus: 503\n...").
  // The ingestor keeps them as they are in `lastError`; the alert about it is then refused by the relay with a 400, so the
  // operator is never told that ingestion stopped. A node can also write what it likes into its error text.
  it.fails("an ingestion error that spans several lines is still delivered as one line", async () => {
    const sink = new Sink();
    await watcher(sink).checkHealth(
      status({ lastError: "HTTP request failed.\n\nStatus: 503\nDetails: upstream unavailable" }),
    );
    expect(sink.sent).toHaveLength(1);
    expect(accepted(sink.sent[0] as Alert), sink.sent[0]?.message).toBe(true);
  });

  it.fails("a failure text with a bidi override or a line separator is delivered as one line", async () => {
    const sink = new Sink();
    await watcher(sink).checkHealth(status({ lastError: "bad‮ news second line" }));
    expect(accepted(sink.sent[0] as Alert), sink.sent[0]?.message).toBe(true);
  });

  it.fails("the contract-identity alert from a multi-line error is delivered as one line", async () => {
    const sink = new Sink();
    await watcher(sink).checkIdentity(async () => {
      throw new Error("the chain id is wrong\nexpected 9800\ngot 1");
    });
    expect(sink.sent).toHaveLength(1);
    expect(accepted(sink.sent[0] as Alert), sink.sent[0]?.message).toBe(true);
  });
});
