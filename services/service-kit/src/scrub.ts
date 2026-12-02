// Error text from a library (an HTTP client, an RPC client) often names the URL it called, and an RPC URL can carry a key
// in its path or host. Anything that leaves the process (a health answer, an alert, a status a client can read, a log
// line) goes through this first: every URL becomes "[url]".
const URL_RE = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s"'<>)\]]+/g;

export function scrubUrls(text: string): string {
  return text.replace(URL_RE, "[url]");
}

/** The message of an error, scrubbed and cut to `max` characters. */
export function safeMessage(e: unknown, max = 200, fallback = "unknown error"): string {
  return scrubUrls(e instanceof Error ? e.message : fallback).slice(0, max);
}
