/**
 * Error text and reports are copy-pasted into chats, issues and videos. They must never carry what lets someone
 * else spend our quota or read our keys, however the text was produced (a SignerError, an envelope error, a viem
 * or fetch error, a gateway's own error body). `redact` is applied where an error becomes visible: when a
 * SignerError is built, where the CLI prints any error, and where a failure is stored into a report.
 *
 *  - URLs keep scheme and host only: the path (RPC providers put API keys there: /v2/<key>), the query, the fragment
 *    and any user:password@ are dropped.
 *  - Credential-looking assignments (api_key=..., token: ..., Authorization: Bearer ...) lose their value.
 *  - A mnemonic is removed both as the exact words held in QORE_MNEMONIC and as any run of 12 or more lowercase words.
 */
const URL_RE =
  /\b([a-z][a-z0-9+.-]*):\/\/(?:[^\s/@"'<>]*@)?([^\s/?#"'<>)\]},;]+)[^\s"'<>)\]},;]*/gi;
const CREDENTIAL_RE =
  /\b(api[_-]?key|apikey|access[_-]?token|auth(?:orization)?|bearer|token|secret|password|passwd|key)(\s*[=:]\s*(?:bearer\s+)?)("[^"]*"|'[^']*'|[^\s,;&"'<>]+)/gi;
const WORD_RUN_RE = /\b(?:[a-z]{3,8}[ \t]+){11,}[a-z]{3,8}\b/g;

const REDACTED = "[redacted]";

export function redact(
  text: string,
  env: Record<string, string | undefined> = process.env,
): string {
  let out = text;
  const m = env.QORE_MNEMONIC?.trim().replace(/\s+/g, " ");
  if (m) {
    for (const form of new Set([m, ...m.split(" ").filter((w) => w.length >= 4)].slice(0, 1))) {
      out = out.split(form).join("[mnemonic redacted]");
    }
  }
  out = out.replace(WORD_RUN_RE, "[mnemonic redacted]");
  out = out.replace(
    URL_RE,
    (_all, scheme: string, host: string) => `${scheme.toLowerCase()}://${host}`,
  );
  out = out.replace(CREDENTIAL_RE, (_all, name: string, sep: string) => `${name}${sep}${REDACTED}`);
  return out;
}

/** Redact then shorten: for the `.slice(0, n)` sinks, so a secret cut in half is never what is left. */
export const redactShort = (text: string, max: number): string => redact(text).slice(0, max);
