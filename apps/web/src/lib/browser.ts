// Small browser helpers. Storage can be missing or throw (private windows,
// blocked site data), so every access is guarded and the app works without it.

import { nextFor } from "./next.js";
import { canonicalHost } from "@relocker/crypto/hosts";

const SECRET_KEY_STORAGE = "relocker.secretKey";

export function rememberedSecretKey(): string | null {
  try {
    return localStorage.getItem(SECRET_KEY_STORAGE);
  } catch {
    return null;
  }
}

export function rememberSecretKey(text: string): void {
  try {
    localStorage.setItem(SECRET_KEY_STORAGE, text);
  } catch {
    // Not remembered; the owner types it next time.
  }
}

/** Updates a saved Secret Key to one that just worked. A browser that saved none still saves none. */
export function replaceRememberedSecretKey(text: string): void {
  const saved = rememberedSecretKey();
  if (saved !== null && saved !== text) {
    rememberSecretKey(text);
  }
}

export function forgetRememberedSecretKey(): void {
  try {
    localStorage.removeItem(SECRET_KEY_STORAGE);
  } catch {
    // Nothing stored.
  }
}

export const CLIPBOARD_CLEAR_SECONDS = 60;
let clipboardTimer: ReturnType<typeof setTimeout> | undefined;

let hasCopiedSecret = false;
let pendingClear = false;
let pendingCopies = 0;
let clearGeneration = 0;

/** Clears the clipboard if a clear is due. Browsers allow it only while the page has focus. */
function clearIfDue(): void {
  // A copy begun before Lock may finish after this call. Clear only once that
  // write has settled, so it cannot put the secret back after the clear.
  if (!pendingClear || pendingCopies > 0) return;
  try {
    if (!document.hasFocus()) return;
    const generation = clearGeneration;
    navigator.clipboard.writeText("").then(
      () => {
        if (generation === clearGeneration && pendingCopies === 0) {
          pendingClear = false;
          hasCopiedSecret = false;
        }
      },
      () => undefined
    );
  } catch {
    // Clipboard access is best effort. A later focus event can retry.
  }
}

if (typeof window !== "undefined") {
  window.addEventListener("focus", clearIfDue);
  document.addEventListener("visibilitychange", clearIfDue);
}

/** Clears a copied secret right away (e.g. on lock or sign-out), or as soon as the tab is focused. */
export function clearCopiedSecretNow(): void {
  if (!hasCopiedSecret && !pendingClear && pendingCopies === 0) return;
  clearGeneration += 1;
  clearTimeout(clipboardTimer);
  clipboardTimer = undefined;
  pendingClear = true;
  clearIfDue();
}

/**
 * Copies a secret and clears the clipboard a minute later. A clear due while
 * the tab is in the background happens when it's next focused: the browser
 * refuses it before then. Best effort, as anything else may have been copied since.
 */
export async function copySecret(value: string): Promise<void> {
  const generation = clearGeneration;
  pendingCopies += 1;
  try {
    await navigator.clipboard.writeText(value);
    hasCopiedSecret = true;
    if (generation !== clearGeneration) return; // Lock or Sign out happened during the write.
    pendingClear = false;
    clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(() => {
      pendingClear = true;
      clearIfDue();
    }, CLIPBOARD_CLEAR_SECONDS * 1000);
  } finally {
    pendingCopies -= 1;
    if (pendingClear) clearIfDue();
  }
}

/**
 * Where to go after signing in. Only this origin's app routes, plus the one
 * server page that sends people to sign in: the device approval page.
 */
export function safeNext(next: string | null): { path: string; serverRoute: boolean } {
  return nextFor(window.location.origin, next);
}

/** Accepts a host or a pasted URL; returns a normalized hostname or null. */
export function parseHost(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const url = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password) return null;
    return canonicalHost(url.hostname);
  } catch {
    return null;
  }
}

export function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Saves text as a file. The page builds it in memory; nothing is uploaded. */
export function download(fileName: string, text: string, type = "application/json"): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function datedName(prefix: string, extension: string, now = new Date()): string {
  return `${prefix}-${now.toISOString().slice(0, 10)}.${extension}`;
}
