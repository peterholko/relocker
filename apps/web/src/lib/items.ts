import type { ItemPayload, ItemType, PasskeyAlgorithm } from "@relocker/crypto";
import { parseSiteTotpSeed } from "@relocker/crypto/totp";

import type { VaultItem } from "./vault-client.js";

export const TYPE_LABELS: Record<ItemType, string> = {
  login: "Login",
  passkey: "Passkey",
  api_key: "API key",
  certificate: "Certificate",
  note: "Secure note",
  // The agent collection's types: the web app never holds that key, so it never shows these.
  ssh_key: "SSH key",
  github_app: "GitHub App"
};

/** What the web app can create. Passkeys come from Apple devices; agent items from the Mac service. */
export const CREATABLE_TYPES = ["login", "api_key", "certificate", "note"] as const satisfies readonly ItemType[];

export function isCreatableType(value: string | undefined): value is (typeof CREATABLE_TYPES)[number] {
  return (CREATABLE_TYPES as readonly string[]).includes(value ?? "");
}

export type Filter = "all" | "favorites" | ItemType | "archived";

export const FILTERS: { id: Filter; label: string }[] = [
  { id: "all", label: "All items" },
  { id: "favorites", label: "Favorites" },
  { id: "login", label: "Logins" },
  { id: "passkey", label: "Passkeys" },
  { id: "api_key", label: "API keys" },
  { id: "certificate", label: "Certificates" },
  { id: "note", label: "Secure notes" },
  { id: "archived", label: "Archive" }
];

/** A passkey's key, as its details show it. Relocker's RSA passkeys are always 3072 bits. */
export function passkeyKeyType(algorithm: PasskeyAlgorithm): string {
  switch (algorithm) {
    case "ES256":
      return "P-256 (ES256)";
    case "ES384":
      return "P-384 (ES384)";
    case "RS256":
      return "RSA, 3072 bits (RS256)";
  }
}

/** What the list shows under a title. */
export function subtitle(payload: ItemPayload): string {
  switch (payload.type) {
    case "login":
      return [payload.username, payload.hosts[0]?.host].filter(Boolean).join(" · ");
    case "passkey":
      return [payload.userName, payload.rpId].filter(Boolean).join(" · ");
    case "api_key":
      return payload.service;
    case "certificate":
      return payload.commonName ?? "";
    case "note":
      return (payload.notes ?? "").split("\n")[0]?.slice(0, 80) ?? "";
    case "ssh_key":
      return payload.fingerprint;
    case "github_app":
      return payload.repositories.join(", ");
  }
}

function searchableText(payload: ItemPayload): string {
  const parts: (string | undefined)[] = [payload.title, payload.notes];
  switch (payload.type) {
    case "login":
      parts.push(payload.username, ...payload.hosts.map((rule) => rule.host));
      break;
    case "passkey":
      parts.push(payload.rpId, payload.userName, payload.userDisplayName);
      break;
    case "api_key":
      parts.push(payload.service, payload.keyId, payload.endpoint);
      break;
    case "certificate":
      parts.push(payload.commonName);
      break;
    case "note":
      break;
    case "ssh_key":
      parts.push(payload.comment, payload.fingerprint);
      break;
    case "github_app":
      parts.push(...payload.repositories);
      break;
  }
  return parts.filter(Boolean).join(" ").toLowerCase();
}

export type SortOrder = "name" | "changed" | "expiry";

export const SORT_ORDERS: { id: SortOrder; label: string }[] = [
  { id: "name", label: "Name" },
  { id: "changed", label: "Recently changed" },
  { id: "expiry", label: "Expiring soonest" }
];

/** API keys and certificates expiring within this many days are flagged. */
export const EXPIRY_WARNING_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

/** When an API key or certificate expires, or null. A date alone means the end of that day, UTC. */
export function expiryDate(payload: ItemPayload): Date | null {
  if ((payload.type !== "api_key" && payload.type !== "certificate") || !payload.expiresAt) {
    return null;
  }
  const text = /^\d{4}-\d{2}-\d{2}$/u.test(payload.expiresAt) ? `${payload.expiresAt}T23:59:59Z` : payload.expiresAt;
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? null : date;
}

export interface ExpiryStatus {
  level: "expired" | "soon" | "later";
  label: string;
  date: Date;
}

export function expiryStatus(payload: ItemPayload, now = new Date()): ExpiryStatus | null {
  const date = expiryDate(payload);
  if (!date) return null;
  const left = date.getTime() - now.getTime();
  if (left <= 0) return { level: "expired", label: "Expired", date };
  const days = Math.floor(left / DAY_MS);
  if (days < EXPIRY_WARNING_DAYS) {
    return { level: "soon", label: days === 0 ? "Expires today" : days === 1 ? "Expires tomorrow" : `Expires in ${days} days`, date };
  }
  return { level: "later", label: `Expires ${date.toLocaleDateString(undefined, { dateStyle: "medium" })}`, date };
}

function byTitle(left: ItemPayload, right: ItemPayload): number {
  return left.title.localeCompare(right.title, undefined, { sensitivity: "base" });
}

export function filterItems(items: readonly VaultItem[], filter: Filter, query: string, order: SortOrder = "name"): VaultItem[] {
  const needle = query.trim().toLowerCase();
  return items
    .filter((item) => {
      const payload = item.payload;
      if (!payload) {
        return filter === "all";
      }
      if (filter === "archived") {
        if (!payload.archived) return false;
      } else if (payload.archived) {
        return false;
      } else if (filter === "favorites") {
        if (!payload.favorite) return false;
      } else if (filter !== "all" && payload.type !== filter) {
        return false;
      }
      return !needle || searchableText(payload).includes(needle);
    })
    .sort((left, right) => {
      // Items that can't be decrypted stay at the end, as before.
      if (!left.payload || !right.payload) {
        return left.payload ? -1 : right.payload ? 1 : 0;
      }
      if (order === "changed") {
        return right.updatedAt.localeCompare(left.updatedAt) || byTitle(left.payload, right.payload);
      }
      if (order === "expiry") {
        const a = expiryDate(left.payload)?.getTime() ?? Number.POSITIVE_INFINITY;
        const b = expiryDate(right.payload)?.getTime() ?? Number.POSITIVE_INFINITY;
        return a === b ? byTitle(left.payload, right.payload) : a < b ? -1 : 1;
      }
      return byTitle(left.payload, right.payload);
    });
}

/** A stored login's TOTP seed as bytes (lenient: see parseSiteTotpSeed), or null. */
export function totpSeedBytes(text: string): Uint8Array | null {
  return parseSiteTotpSeed(text);
}

/** Accepts a Base32 seed or a pasted otpauth:// URI; returns the seed as stored (uppercase Base32), or null. */
export function normalizeTotpSeed(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) {
    return null;
  }
  let candidate = trimmed;
  if (trimmed.toLowerCase().startsWith("otpauth://")) {
    try {
      candidate = new URL(trimmed).searchParams.get("secret") ?? "";
    } catch {
      return null;
    }
  }
  const compact = candidate.toUpperCase().replace(/[\s=-]/gu, "");
  return totpSeedBytes(compact) ? compact : null;
}
