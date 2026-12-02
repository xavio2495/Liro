import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { readHiddenLine } from "../src/keystore/sources.js";

// The real prompt had a bug no injected reader could show: closing the interface after the line emitted "close" first, which
// rejected the promise before the line was passed on. These tests give the real function a terminal-shaped input.
const fakeTty = () =>
  Object.assign(new PassThrough(), { isTTY: true, setRawMode: () => undefined });
const sink = () => {
  const out = new PassThrough();
  let text = "";
  out.on("data", (d) => (text += d.toString()));
  return { out, text: () => text };
};

describe("the passphrase prompt on a terminal-shaped input", () => {
  it("returns the typed line, writes the prompt and a newline, and echoes nothing", async () => {
    const input = fakeTty();
    const o = sink();
    const p = readHiddenLine(input, "Keystore passphrase: ", o.out);
    input.write("correct horse battery staple\n");
    expect(await p).toBe("correct horse battery staple");
    expect(o.text()).toBe("Keystore passphrase: \n"); // the typed characters never reach the output
  });

  it("a pasted line followed at once by the end of input still returns the line", async () => {
    const input = fakeTty();
    const p = readHiddenLine(input, "p: ", sink().out);
    input.write("pasted passphrase here\n");
    input.end();
    expect(await p).toBe("pasted passphrase here");
  });

  it("end of input without a line (Ctrl-D, a closed pipe) is the refusal", async () => {
    const input = fakeTty();
    const p = readHiddenLine(input, "p: ", sink().out);
    input.end();
    await expect(p).rejects.toMatchObject({ code: "NO_TTY" });
  });

  it("two prompts in a row on the same input each get their own line", async () => {
    const input = fakeTty();
    const first = readHiddenLine(input, "one: ", sink().out);
    input.write("first line here\n");
    expect(await first).toBe("first line here");
    const second = readHiddenLine(input, "two: ", sink().out);
    input.write("second line here\n");
    expect(await second).toBe("second line here");
  });
});
