// Who is the client? The socket address, unless the peer is a configured trusted proxy, in which case the right-most
// X-Forwarded-For hop that is not itself a trusted proxy. An empty list means the header is ignored (fail closed): a
// client that sends its own X-Forwarded-For gains nothing.
import { isIP } from "node:net";

export interface ClientId {
  /** Normalised address (IPv4 dotted, IPv6 compressed lower-case). */
  ip: string;
  /** Quota key: an IPv4 address, or the /64 of an IPv6 address. */
  key: string;
  /** Wider groups: the IPv4 /24, or the IPv6 /48. */
  aggregate: string;
}

interface Parsed {
  v: 4 | 6;
  bytes: number[];
}

function parseV4(s: string): number[] | null {
  const p = s.split(".");
  if (p.length !== 4) return null;
  const out: number[] = [];
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x) || Number(x) > 255) return null;
    out.push(Number(x));
  }
  return out;
}

function parseV6(input: string): number[] | null {
  const s = input.split("%")[0] as string;
  let tail: number[] = [];
  let head = s;
  const dot = s.lastIndexOf(":");
  if (s.includes(".")) {
    const v4 = parseV4(s.slice(dot + 1));
    if (!v4) return null;
    tail = [
      (v4[0] as number) * 256 + (v4[1] as number),
      (v4[2] as number) * 256 + (v4[3] as number),
    ];
    head = s.slice(0, dot + 1) + (tail.length ? "0:0" : "");
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const groups = (t: string): number[] | null => {
    if (t === "") return [];
    const out: number[] = [];
    for (const g of t.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };
  const a = groups(halves[0] as string);
  const b = halves.length === 2 ? groups(halves[1] as string) : [];
  if (!a || !b) return null;
  let words: number[];
  if (halves.length === 2) {
    const fill = 8 - a.length - b.length;
    if (fill < 1) return null;
    words = [...a, ...new Array<number>(fill).fill(0), ...b];
  } else {
    words = a;
  }
  if (tail.length) words = [...words.slice(0, 6), ...tail];
  if (words.length !== 8) return null;
  return words.flatMap((w) => [w >> 8, w & 255]);
}

/** Proxies sometimes append a port: "1.2.3.4:5555" or "[2001:db8::1]:443". */
function stripPort(raw: string): string {
  const v4 = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/.exec(raw);
  if (v4) return v4[1] as string;
  const v6 = /^\[([^\]]+)\]:\d{1,5}$/.exec(raw);
  return v6 ? (v6[1] as string) : raw;
}

export function parseIp(raw: string): Parsed | null {
  const s = stripPort(raw.trim()).replace(/^\[|\]$/g, "");
  const kind = isIP(s.split("%")[0] as string);
  if (kind === 4) {
    const b = parseV4(s);
    return b ? { v: 4, bytes: b } : null;
  }
  if (kind === 6) {
    const b = parseV6(s);
    if (!b) return null;
    // IPv4-mapped (::ffff:a.b.c.d) is the same client as the IPv4 address
    if (b.slice(0, 10).every((x) => x === 0) && b[10] === 255 && b[11] === 255)
      return { v: 4, bytes: b.slice(12) };
    return { v: 6, bytes: b };
  }
  return null;
}

const hex4 = (b: number[], i: number): string =>
  ((b[i] as number) * 256 + (b[i + 1] as number)).toString(16);

function render(p: Parsed): string {
  if (p.v === 4) return p.bytes.join(".");
  return Array.from({ length: 8 }, (_, i) => hex4(p.bytes, i * 2)).join(":");
}

export type Cidr = { v: 4 | 6; bytes: number[]; bits: number };

export function parseCidr(s: string): Cidr | null {
  const [addr, len] = s.split("/");
  const p = parseIp(addr ?? "");
  if (!p) return null;
  const max = p.v === 4 ? 32 : 128;
  const bits = len === undefined ? max : Number(len);
  if (!Number.isInteger(bits) || bits < 0 || bits > max) return null;
  return { v: p.v, bytes: p.bytes, bits };
}

export function inCidr(p: Parsed, c: Cidr): boolean {
  if (p.v !== c.v) return false;
  let left = c.bits;
  for (let i = 0; left > 0; i++, left -= 8) {
    const mask = left >= 8 ? 255 : (255 << (8 - left)) & 255;
    if (((p.bytes[i] as number) & mask) !== ((c.bytes[i] as number) & mask)) return false;
  }
  return true;
}

export function toClientId(p: Parsed): ClientId {
  const ip = render(p);
  if (p.v === 4) {
    return { ip, key: ip, aggregate: `4/24:${p.bytes.slice(0, 3).join(".")}` };
  }
  return {
    ip,
    key: `6/64:${[0, 2, 4, 6].map((i) => hex4(p.bytes, i)).join(":")}`,
    aggregate: `6/48:${[0, 2, 4].map((i) => hex4(p.bytes, i)).join(":")}`,
  };
}

/** Unknown or unparseable addresses all share one bucket, so they cannot dodge a limit by being odd. */
const UNKNOWN = toClientId({ v: 4, bytes: [0, 0, 0, 0] });

export function resolveClient(
  peer: string | undefined,
  forwardedFor: string | undefined,
  trusted: Cidr[],
): ClientId {
  const p = peer ? parseIp(peer) : null;
  if (!p) return UNKNOWN;
  if (trusted.length === 0 || !trusted.some((c) => inCidr(p, c)) || !forwardedFor)
    return toClientId(p);
  const hops = forwardedFor.split(",").map((h) => h.trim());
  for (let i = hops.length - 1; i >= 0; i--) {
    const hop = parseIp(hops[i] as string);
    if (!hop) return toClientId(p); // a malformed hop: do not guess, fall back to the proxy
    if (!trusted.some((c) => inCidr(hop, c))) return toClientId(hop);
  }
  return toClientId(p);
}
