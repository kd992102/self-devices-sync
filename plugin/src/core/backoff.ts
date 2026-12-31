export const FOLLOW_UP_BASE_MS = 250;
export const FOLLOW_UP_MAX_MS = 5 * 60 * 1000;

/**
 * Delay before the automatic follow-up sync. Stays short after normal concurrent edits, but backs
 * off exponentially when consecutive syncs keep deferring paths, so an unresolvable path can never
 * turn into a tight network loop.
 */
export function followUpDelayMs(consecutiveDeferredSyncs: number): number {
  const exponent = Math.min(20, Math.max(0, consecutiveDeferredSyncs - 1));
  return Math.min(FOLLOW_UP_MAX_MS, FOLLOW_UP_BASE_MS * 2 ** exponent);
}
