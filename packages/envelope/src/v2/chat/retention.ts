// Chat history is kept for 48 hours and then cleared (user decision, 2026-12-02). On a device a message expires 48 hours after
// its SEND time, and never later than 48 hours after the device FIRST received it, so a wrong or hostile sender clock cannot
// keep it. A message dated more than five minutes in the future is shown with its receive time and expires from that.
export const CHAT_RETENTION_SECONDS = 48n * 3600n;
export const CHAT_FUTURE_SKEW_SECONDS = 300n;

/** The time a message is shown with: the sender's, unless it claims to be from the future. */
export function chatShownAt(sentAt: bigint, firstReceivedAt: bigint): bigint {
  return sentAt > firstReceivedAt + CHAT_FUTURE_SKEW_SECONDS ? firstReceivedAt : sentAt;
}

/** When a received message must be gone. For a draft or a message not yet received, pass its writing time as both. */
export function chatExpiresAt(sentAt: bigint, firstReceivedAt: bigint): bigint {
  const shown = chatShownAt(sentAt, firstReceivedAt);
  return (shown < firstReceivedAt ? shown : firstReceivedAt) + CHAT_RETENTION_SECONDS;
}

/** Gone at exactly 48 hours. */
export function chatExpired(sentAt: bigint, firstReceivedAt: bigint, now: bigint): boolean {
  return now >= chatExpiresAt(sentAt, firstReceivedAt);
}

/** The relay's rule for a message item: 48 hours after it was POSTED (the relay's clock), fetched or not. */
export function chatRelayExpired(postedAt: bigint, now: bigint): boolean {
  return now >= postedAt + CHAT_RETENTION_SECONDS;
}
