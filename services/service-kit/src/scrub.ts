// Error text from a library (an HTTP client, an RPC client, the DNS resolver) often names the endpoint it called, and an RPC
// endpoint can carry a key in its path, its query or even its sub-domain. Anything that leaves the process (a health answer,
// an alert, a status a client can read, a log line) goes through this first. It errs on the side of removing too much:
//  - a URL is removed together with the rest of its line (a path may contain spaces or brackets, and the tail of it can be
//    the secret);
//  - a host name is removed wherever it appears, with or without a port (the resolver prints bare host names).
const URL_TO_EOL = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\n\r]*/g;
const RESOLVER = /\b(ENOTFOUND|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EAI_AGAIN)\s+[^\s,;]+/g;
const HOSTNAME = /\b[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.[A-Za-z]{2,}(?::\d{1,5})?(?:\/[^\s]*)?/g;

export function scrubUrls(text: string): string {
  return text
    .replace(URL_TO_EOL, "[url]")
    .replace(RESOLVER, "$1 [host]")
    .replace(HOSTNAME, "[host]");
}

/** The message of an error, scrubbed and cut to `max` characters. */
export function safeMessage(e: unknown, max = 200, fallback = "unknown error"): string {
  return scrubUrls(e instanceof Error ? e.message : fallback).slice(0, max);
}

/**
 * Text that is safe to put on one line of a mail or an alert: every run of whitespace, control, format (bidi marks, zero-width)
 * and line or paragraph separator characters becomes one space, then it is cut to `max` characters. Error texts from a
 * node or a library are multi-line and can say anything; this is what stands between them and a one-line field.
 */
export function oneLine(text: string, max = 200): string {
  const flat = text.replace(/[\s\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ").trim();
  return flat.length <= max ? flat : `${flat.slice(0, max - 1)}…`;
}
