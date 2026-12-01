/**
 * Every outbound request refuses redirects. A node (or whatever sits in front of it) that answers
 * with a 3xx must not be able to bounce a read, or a signed tx, to a different host.
 */
export const safeFetch: typeof fetch = (input, init) =>
  fetch(input, { ...init, redirect: "error" });
