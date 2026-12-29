/** A browser that can't check with its server fills from its copy for this long after the last full sync. */
export const MAX_OFFLINE_FILL_AGE_MS = 7 * 24 * 60 * 60 * 1000;

/** Until when that is, or null when it's over, or when there was never a full sync. */
export function fillsOfflineUntil(lastSyncAt: string | null, now: number): Date | null {
  const at = lastSyncAt ? Date.parse(lastSyncAt) : Number.NaN;
  const age = now - at;
  return Number.isFinite(age) && age >= 0 && age <= MAX_OFFLINE_FILL_AGE_MS ? new Date(at + MAX_OFFLINE_FILL_AGE_MS) : null;
}

/** After this long without a sync, the popup warns that its copy may be missing changes. */
export const STALE_AFTER_MS = 24 * 60 * 60 * 1000;

/**
 * How the popup says when this browser last heard from the server. A browser kept offline,
 * or behind a firewall, fills from its old copy; the owner should be able to see how old.
 */
export function describeLastSync(lastSyncAt: string | null, now: number): { text: string; stale: boolean } {
  const at = lastSyncAt ? Date.parse(lastSyncAt) : Number.NaN;
  if (Number.isNaN(at)) {
    return { text: "Not synced yet: this browser may be missing your logins.", stale: true };
  }
  const minutes = Math.max(0, Math.floor((now - at) / 60_000));
  const ago =
    minutes < 1
      ? "just now"
      : minutes < 60
        ? `${minutes} minute${minutes === 1 ? "" : "s"} ago`
        : minutes < 24 * 60
          ? `${Math.floor(minutes / 60)} hour${Math.floor(minutes / 60) === 1 ? "" : "s"} ago`
          : `${Math.floor(minutes / (24 * 60))} day${Math.floor(minutes / (24 * 60)) === 1 ? "" : "s"} ago`;
  return now - at >= STALE_AFTER_MS
    ? { text: `Last synced ${ago}: this browser may be missing recent changes.`, stale: true }
    : { text: `Synced ${ago}.`, stale: false };
}
