// Values that are compile-time constants inside the contracts and so are not in an ABI. A test compares each of
// them with the Solidity source, so a change in a contract cannot slip past this file.

/** Role bits in `roleOf` / `roleIntervalOf` and in `proposeRoles` masks (LiroRooms). */
export const ROLE = { UPLOADER: 1, GRANTOR: 2, GUARDIAN: 4, RELAYER: 8 } as const;

/** Room flags returned by `getRoom` (16 bits in storage). The last two are set by the contract only. */
export const ROOM_FLAG = {
  PUBLIC_ROSTER: 1,
  PUBLIC_ATTESTATION: 2,
  CHAT_EVENTS: 4,
  RECEIPTS_REQUIRED: 8,
  ADMIN_CONFIRM: 16,
  ANON_DROP: 32,
  TEAM_EDIT: 64,
  MIGRATED: 1 << 14,
  PAUSED: 1 << 15,
} as const;

/** Status byte of a document: low nibble 1 = ACTIVE, 2 = RETIRED; bit 0x10 = RELAYED (rooms with ADMIN_CONFIRM). */
export const DOC_STATUS = { ACTIVE: 1, RETIRED: 2, RELAYED: 0x10 } as const;

/** Format version `anchor` accepts in V2.0. */
export const FORMAT_VERSION = 2;

/** `proposeCompromised` / `markCompromised` windows, in seconds. */
export const COMPROMISE_WINDOW = { IMMEDIATE: 30 * 86_400, MAX_BACKDATE: 90 * 86_400 } as const;

/** Limits that the contracts also expose as views (`MAX_*`); repeated here for sizing batches without a call. */
export const LIMITS = {
  MAX_LEAVES_PER_CALL: 256,
  MAX_BATCH_OPS: 64,
  MAX_INITIAL_HOLDERS: 16,
  CONFIRM_WINDOW_SECONDS: 600,
  MAX_ROOM_DELAY_SECONDS: 30 * 86_400,
  MAX_HISTORY_PAGE: 64,
  MAX_PAGE: 256,
} as const;
