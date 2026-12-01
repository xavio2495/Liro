import { BIP39_ENGLISH } from "./bip39-words.js";

/**
 * Error text and reports are copy-pasted into chats, issues and videos. They must never carry what lets someone
 * else spend our quota or read our keys, however the text was produced (a SignerError, an envelope error, a viem
 * or fetch error, a gateway's own error body). `redact` is applied where an error becomes visible: when a
 * SignerError is built, where the CLI prints any error, and where a failure is stored into a report.
 *
 *  - URLs keep scheme and host only: the path (RPC providers put API keys there: /v2/<key>), the query, the fragment
 *    and any user:password@ are dropped.
 *  - Credential-looking assignments (api_key=..., token: ..., Authorization: Bearer ...) lose their value.
 *  - A mnemonic is removed both as the exact words held in QORE_MNEMONIC and as any run of 8 or more BIP-39 words.
 *  - Control characters are made visible (see `escapeControl`): a gateway, a card or an envelope must not be able to
 *    move the cursor, recolour the screen, set the window title or reorder the text with escape sequences.
 */
const URL_RE =
  /\b([a-z][a-z0-9+.-]*):\/\/(?:[^\s/@"'<>]*@)?([^\s/?#"'<>)\]},;]+)[^\s"'<>)\]},;]*/gi;
// name, an optional closing quote (JSON: "apiKey":"..."), the separator, an optional scheme word (Bearer, Basic, ...), the value
const CREDENTIAL_RE =
  /\b(api[_-]?key|apikey|access[_-]?token|auth(?:orization)?|bearer|token|secret|password|passwd|key)(["']?\s*[=:]\s*(?:(?:bearer|basic|digest|token)\s+)?)("[^"]*"|'[^']*'|[^\s,;&"'<>}\]]+)/gi;
// A host with a path but no scheme: rpc.example.com/v2/<key>, 127.0.0.1:8545/<key>, localhost:8545/<key>
const SCHEMELESS_URL_RE =
  /\b((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(:\d{1,5})?\/[^\s"'<>)\]},;]+/gi;
const WORD_TOKEN_RE = /[A-Za-z]+/g;
/**
 * Fewer words than this is not treated as a mnemonic. BIP-39 has 12, 15, 18, 21 or 24, but a truncated copy (a pasted
 * fragment, a cut log line) is still most of one, so 8 consecutive wordlist words are removed.
 */
const MNEMONIC_MIN_WORDS = 8;
/** Longest gap between two words of one mnemonic: a space, a comma and a space, a quote and a bracket, CRLF... */
const MNEMONIC_MAX_SEPARATOR = 6;

const REDACTED = "[redacted]";

/** The first four letters identify a BIP-39 word, and wallets accept them alone ("aban aban ..."). */
const BIP39_PREFIXES: ReadonlySet<string> = new Set([...BIP39_ENGLISH].map((w) => w.slice(0, 4)));
const isMnemonicWord = (w: string): boolean =>
  BIP39_ENGLISH.has(w) || (w.length === 4 && BIP39_PREFIXES.has(w));

/**
 * Replace every run of 8 or more consecutive BIP-39 words by a marker, whatever the case and whatever separates them
 * (spaces, no-break spaces, newlines, commas, quotes, a JSON array). Matching the real wordlist, not "any twelve short
 * words", keeps ordinary error prose readable.
 */
function redactMnemonicRuns(text: string): string {
  const words = [...text.matchAll(WORD_TOKEN_RE)];
  const spans: Array<[number, number]> = [];
  let runStart = -1;
  let runLen = 0;
  let prevEnd = 0;
  const flush = () => {
    if (runLen >= MNEMONIC_MIN_WORDS) spans.push([runStart, prevEnd]);
    runLen = 0;
  };
  for (const m of words) {
    const at = m.index ?? 0;
    const inList = isMnemonicWord(m[0].toLowerCase());
    const gap = text.slice(prevEnd, at);
    const joined = runLen > 0 && gap.length <= MNEMONIC_MAX_SEPARATOR && !/[A-Za-z0-9]/.test(gap);
    if (!inList || !joined) {
      flush();
      if (!inList) continue;
      runStart = at;
    }
    runLen++;
    prevEnd = at + m[0].length;
  }
  flush();
  let out = text;
  for (const [a, b] of spans.reverse())
    out = `${out.slice(0, a)}[mnemonic redacted]${out.slice(b)}`;
  return out;
}

/**
 * Characters that act on a terminal (or on how text reads) instead of being shown: C0 controls (ESC, BEL, CR, BS...),
 * DEL, C1 controls (U+009B is a one-character CSI), the Unicode line/paragraph separators, and the bidirectional and
 * invisible formatting characters used to make text read differently from what it is.
 */
const UNSAFE_CHARS =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e01ef}]/gu;

const hex4 = (c: string) => `\\u${(c.codePointAt(0) ?? 0).toString(16).padStart(4, "0")}`;

/**
 * Untrusted text -> text that is safe to print: every character from UNSAFE_CHARS is replaced by a visible \uXXXX
 * escape (never silently dropped: a tampered string must LOOK tampered). Newlines are escaped too, so a value cannot
 * fake a second "PASS ..." line; pass `keepNewlines` for text that is multi-line by construction.
 */
export function escapeControl(text: string, keepNewlines = false): string {
  return text.replace(UNSAFE_CHARS, (c) => (keepNewlines && c === "\n" ? c : hex4(c)));
}

/**
 * JSON for the terminal. JSON.stringify already escapes C0 controls, but leaves DEL, C1 (U+009B), line separators and
 * the bidi characters raw: escape those as \uXXXX (still valid JSON, the same value when parsed).
 */
export function safeJson(value: unknown, space = 2): string {
  // the newlines of the pretty-printing are structure, not data (a newline INSIDE a string is already escaped by stringify)
  return escapeControl(JSON.stringify(value, null, space), true);
}

/** Secrets this process holds (the mnemonic, once read): redacted everywhere, whether or not they are still in the environment. */
const known = new Set<string>();
export function registerSecret(secret: string): void {
  if (secret) known.add(secret);
}

export function redact(
  text: string,
  env: Record<string, string | undefined> = process.env,
): string {
  let out = text;
  const fromEnv = env.QORE_MNEMONIC?.trim().replace(/\s+/g, " ");
  for (const secret of new Set([...(fromEnv ? [fromEnv] : []), ...known])) {
    out = out.split(secret).join("[mnemonic redacted]");
  }
  out = redactMnemonicRuns(out);
  out = out.replace(/\\\//g, "/"); // JSON-escaped slashes (https:\/\/host\/path) would hide a URL from the rule below
  out = out.replace(
    URL_RE,
    (_all, scheme: string, host: string) => `${scheme.toLowerCase()}://${host}`,
  );
  out = out.replace(
    SCHEMELESS_URL_RE,
    (_all, host: string, port?: string) => `${host}${port ?? ""}`,
  );
  out = out.replace(CREDENTIAL_RE, (_all, name: string, sep: string) => `${name}${sep}${REDACTED}`);
  return escapeControl(out);
}

/** Redact then shorten: for the `.slice(0, n)` sinks, so a secret cut in half is never what is left. */
export const redactShort = (text: string, max: number): string => redact(text).slice(0, max);
