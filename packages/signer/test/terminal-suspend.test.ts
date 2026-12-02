import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { Terminal } from "../src/bridge/terminal.js";
import { readHiddenLine } from "../src/keystore/sources.js";

// Found in a real terminal: after `u`, the passphrase line went to the prompt AND to the command reader (pause() stops the
// stream, not the reader's listener), so it was also run as a command. Two readers on one input, as in `serve`.
const tick = () => new Promise((r) => setTimeout(r, 20));
const rig = () => {
  const input = Object.assign(new PassThrough(), { isTTY: true, setRawMode: () => undefined });
  const output = new PassThrough();
  let text = "";
  output.on("data", (d) => (text += d.toString()));
  const calls: string[] = [];
  const term = new Terminal({ input, output });
  term.commands = {
    sessions: () => [],
    kill: () => true,
    lock: () => calls.push("lock"),
    unlock: async () => {
      calls.push("unlock");
      term.suspend();
      try {
        calls.push(`passphrase:${await readHiddenLine(input, "Keystore passphrase: ", output)}`);
      } finally {
        term.resume();
      }
    },
    quit: () => calls.push("quit"),
  };
  return { input, calls, text: () => text, term };
};

describe("the terminal while a passphrase prompt owns the input", () => {
  it("the passphrase line is read by the prompt only, never run as a command, never printed", async () => {
    const r = rig();
    r.input.write("u\n");
    await tick();
    r.input.write("l\n"); // looks like the lock command; it is the passphrase here
    await tick();
    expect(r.calls).toEqual(["unlock", "passphrase:l"]);
    expect(r.text()).not.toContain("commands:"); // an unknown line would have printed the help
    expect(r.text()).not.toContain("locked:");
  });

  it("commands work again afterwards", async () => {
    const r = rig();
    r.input.write("u\n");
    await tick();
    r.input.write("a long enough passphrase\n");
    await tick();
    r.input.write("l\n");
    await tick();
    expect(r.calls).toEqual(["unlock", "passphrase:a long enough passphrase", "lock"]);
  });
});
