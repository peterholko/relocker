import {
  COLLECTIONS,
  MAX_BACKUP_BYTES,
  decryptItem,
  isCoreCollection,
  isRelockerCryptoError,
  openBackup,
  parseBackupFile,
  parseSecretKey,
  unwrapCollectionKey,
  writeVerifier,
  type BackupContents,
  type BackupFile,
  type Collection,
  type ItemPayload
} from "@relocker/crypto";

import { parseKeyText } from "./errors.js";
import type { VaultItem } from "./vault-client.js";

// Backups and exports (design.md: Backups). The encrypted backup is sealed in
// VaultClient.createBackup; these helpers open one to check or restore it,
// build the unencrypted exports, and hand files to the browser.

export interface BackupSummary {
  createdAt: string;
  keysetId: string;
  counts: Partial<Record<Collection, number>>;
  total: number;
  /** Items whose ciphertext didn't open under the backup's keys. */
  unreadable: string[];
}

export interface OpenedBackup {
  file: BackupFile;
  contents: BackupContents;
  secretKey: Uint8Array;
  /**
   * The backup's core collection keys, each checked against its check value. The Mac service's
   * key is checked too, then wiped: the web app holds it only while it re-wraps keys. The caller
   * wipes these once it has used them.
   */
  keys: Map<Collection, Uint8Array>;
  summary: BackupSummary;
}

/** Refuses an oversized file before File.text() can exhaust the tab's memory. */
export function readBackupFile(file: { size: number; text(): Promise<string> }): Promise<string> {
  if (file.size > MAX_BACKUP_BYTES * 2) {
    throw new Error("That backup file is too large to open here.");
  }
  return file.text();
}

/** Zeroes and drops an opened backup's keys, once a page has done what it needed them for. */
export function wipeBackupKeys(opened: Pick<OpenedBackup, "keys">): void {
  opened.keys.forEach((key) => key.fill(0));
  opened.keys.clear();
}

/**
 * Opens a backup and checks all of it: every collection key must open and
 * match its check value, and every item is decrypted (then dropped) to find
 * any that are damaged. Nothing is written anywhere.
 */
export async function openBackupFile(text: string, masterPassword: string, secretKeyText: string): Promise<OpenedBackup> {
  const file = parseBackupFile(text);
  const secretKey = await parseKeyText(parseSecretKey, secretKeyText);
  let opened: Awaited<ReturnType<typeof openBackup>>;
  try {
    opened = await openBackup(file, { masterPassword, secretKey });
  } catch (error) {
    secretKey.fill(0);
    if (isRelockerCryptoError(error, "decrypt_failed")) {
      throw new Error("That master password and Secret Key don't open this backup. It opens with the ones in use when it was made.");
    }
    throw error;
  }
  const keys = new Map<Collection, Uint8Array>();
  try {
    for (const collection of COLLECTIONS) {
      const entry = opened.contents.collections[collection];
      if (!entry) continue;
      let key: Uint8Array;
      try {
        key = await unwrapCollectionKey({ muk: opened.keys.muk, keysetId: file.keysetId, collection, wrappedKey: entry.wrappedKey });
      } catch {
        throw new Error(`The backup's ${collection} key doesn't open. The backup is damaged.`);
      }
      if ((await writeVerifier(key)) !== entry.writeVerifier) {
        key.fill(0);
        throw new Error(`The backup's ${collection} key doesn't match its check value. The backup is damaged.`);
      }
      keys.set(collection, key);
    }
  } catch (error) {
    keys.forEach((key) => key.fill(0));
    secretKey.fill(0);
    throw error;
  } finally {
    opened.keys.muk.fill(0);
    opened.keys.authKey.fill(0);
  }
  const counts: Partial<Record<Collection, number>> = {};
  const unreadable: string[] = [];
  try {
    for (const item of opened.contents.items) {
      counts[item.collection] = (counts[item.collection] ?? 0) + 1;
      const key = keys.get(item.collection);
      try {
        if (!key) throw new Error("no key");
        await decryptItem({ keysetId: file.keysetId, collection: item.collection, itemId: item.id, rowVersion: item.rowVersion, collectionKey: key, ciphertext: item.ciphertext });
      } catch {
        unreadable.push(item.id);
      }
    }
  } finally {
    // Only the core keys leave this function: nothing here needs the agent's afterwards.
    for (const [collection, key] of keys) {
      if (!isCoreCollection(collection)) {
        key.fill(0);
        keys.delete(collection);
      }
    }
  }
  return {
    file,
    contents: opened.contents,
    secretKey,
    keys,
    summary: { createdAt: opened.contents.createdAt, keysetId: file.keysetId, counts, total: opened.contents.items.length, unreadable }
  };
}

/** What the server says about backups (GET /api/backup/status). */
export interface BackupStatus {
  keysetId: string;
  counts: Partial<Record<Collection, number>>;
  items: number;
  bytes: number;
  limits: { items: number; bytes: number };
  preparedAt: string | null;
  verifiedAt: string | null;
}

/** How full one backup would be, from 0 up: over 1, the server refuses to make it. */
export function backupFill(status: Pick<BackupStatus, "items" | "bytes" | "limits">): number {
  return Math.max(status.items / status.limits.items, status.bytes / status.limits.bytes);
}

/** From here the page warns: there is still time to delete items, or to rely on database copies. */
export const BACKUP_NEARLY_FULL = 0.8;

/** Items in the vault now that a backup doesn't have, or has an older version of. The Mac service's aren't seen here. */
export function changedSince(contents: Pick<BackupContents, "items">, items: readonly VaultItem[]): number {
  const held = new Map(contents.items.map((item) => [item.id, item.rowVersion]));
  return items.filter((item) => isCoreCollection(item.collection) && (held.get(item.id) ?? 0) < item.rowVersion).length;
}

export function describeCounts(counts: Partial<Record<Collection, number>>): string {
  const names: Record<Collection, [string, string]> = {
    logins: ["login", "logins"],
    passkeys: ["passkey", "passkeys"],
    vault: ["API key, certificate or note", "API keys, certificates or notes"],
    agent: ["Mac service item", "Mac service items"]
  };
  const parts = COLLECTIONS.filter((collection) => counts[collection]).map((collection) => {
    const count = counts[collection]!;
    return `${count} ${names[collection][count === 1 ? 0 : 1]}`;
  });
  return parts.length ? parts.join(", ") : "no items";
}

/** The fields an unencrypted export carries for an item: a passkey's private key is left out. */
function exportedPayload(payload: ItemPayload): Record<string, unknown> {
  if (payload.type === "passkey") {
    const { privateKeyPkcs8: _privateKey, ...rest } = payload;
    return { ...rest, privateKeyOmitted: true };
  }
  return { ...payload };
}

/** What an unencrypted export has in it, and what it leaves behind. */
export interface ExportCoverage {
  /** Items in the file, by collection. */
  counts: Partial<Record<Collection, number>>;
  omitted: {
    /** Passkeys without their private keys (JSON), or left out altogether (CSV). Neither can sign in. */
    passkeys: number;
    /** Items this tab couldn't decrypt. */
    unreadable: number;
    /** Items of other kinds, which only the JSON has. */
    otherKinds: number;
  };
}

export function exportCoverage(items: readonly VaultItem[], format: "json" | "csv"): ExportCoverage {
  const coverage: ExportCoverage = { counts: {}, omitted: { passkeys: 0, unreadable: 0, otherKinds: 0 } };
  for (const item of items) {
    if (!isCoreCollection(item.collection)) continue;
    const type = item.payload?.type;
    if (!type) coverage.omitted.unreadable += 1;
    else if (type === "passkey") coverage.omitted.passkeys += 1;
    if (type && (format === "json" || type === "login")) {
      coverage.counts[item.collection] = (coverage.counts[item.collection] ?? 0) + 1;
    } else if (type && type !== "passkey") {
      coverage.omitted.otherKinds += 1;
    }
  }
  return coverage;
}

/** Every core item this tab could decrypt, in Relocker's own item format, and a count of what isn't in it. */
export function exportJson(items: readonly VaultItem[], now = new Date(), syncedAt: string | null = null): string {
  const { omitted } = exportCoverage(items, "json");
  return `${JSON.stringify(
    {
      format: "relocker-export",
      version: 1,
      exportedAt: now.toISOString(),
      /** When this tab last had everything the server held. */
      syncedAt,
      note: "Unencrypted, and not a complete copy. Passkey private keys are left out: create new passkeys at each site instead. Items that couldn't be read and the Mac service's items are left out too.",
      omitted: { passkeyPrivateKeys: omitted.passkeys, unreadableItems: omitted.unreadable },
      items: items
        .filter((item) => item.payload && isCoreCollection(item.collection))
        .map((item) => ({ id: item.id, collection: item.collection, updatedAt: item.updatedAt, ...exportedPayload(item.payload!) }))
    },
    null,
    2
  )}\n`;
}

/**
 * A spreadsheet may run a cell after discarding leading whitespace or control
 * characters. Fullwidth formula prefixes can be active in some locales.
 */
const FORMULA_START = /^[\p{White_Space}\u0000-\u001f\u200b-\u200d\ufeff]*[=+\-@\uff1d\uff0b\uff0d\uff20]|^[\t\r\n\u0000]/u;

function csvField(value: string): string {
  // The usual defence: a leading apostrophe makes the cell text. Spreadsheets hide it; an importer keeps it.
  const safe = FORMULA_START.test(value) ? `'${value}` : value;
  return /[",\r\n]/u.test(safe) ? `"${safe.replace(/"/gu, '""')}"` : safe;
}

/**
 * Logins as CSV, in the columns most password managers import:
 * name, url, username, password, totp, note. Values are written exactly,
 * except that one a spreadsheet might run as a formula gets a ' in front.
 */
export function exportLoginsCsv(items: readonly VaultItem[]): string {
  const rows = [["name", "url", "username", "password", "totp", "note"]];
  for (const item of items) {
    const payload = item.payload;
    if (payload?.type !== "login") continue;
    rows.push([
      payload.title,
      payload.hosts[0] ? `https://${payload.hosts[0].host}/` : "",
      payload.username,
      payload.password,
      payload.totpSeed ?? "",
      payload.notes ?? ""
    ]);
  }
  return `${rows.map((row) => row.map(csvField).join(",")).join("\r\n")}\r\n`;
}
