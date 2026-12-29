import { assertKdfParams, deriveAccountKeys, type AccountKeys, type KdfParams } from "./account-keys.js";
import { CORE_COLLECTIONS, isCollection, type Collection } from "./collections.js";
import { assertUuidV4, base64UrlToBytes, bytesToBase64Url, fromUtf8, isUuidV4, utf8 } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";
import { KEY_LENGTH, aesGcmOpen, aesGcmSeal, aesGcmSealWithNonce, hkdfSha256 } from "./primitives.js";

// An encrypted backup of the whole vault (design.md: Backups). It holds what
// the server holds, the wrapped collection keys and every item's ciphertext,
// inside one more AES-GCM layer under a key derived from muk. Only the master
// password and Secret Key in use when it was made open it, and the outer layer
// hides even the item count, and refuses a file with items removed or swapped.
//
//   backupKey  = HKDF-SHA256(muk, salt = empty, info = "relocker/v1/backup/" + keysetId)
//   aad        = "relocker/v1/backup/" + keysetId + "/" + backupId
//   plaintext  = utf8(JSON contents), padded with spaces to a multiple of 4 KiB
//   ciphertext = nonce(12) || AES-256-GCM(backupKey, nonce, plaintext, aad) || tag(16)
//
// The file is `{ format, version, keysetId, kdf, backupId, ciphertext }`: the
// KDF parameters are needed to derive muk again, and are not secret.

export const BACKUP_FORMAT = "relocker-backup";
export const BACKUP_VERSION = 1;
export const MAX_BACKUP_BYTES = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_CHARS = Math.ceil(((MAX_BACKUP_BYTES + 12 + 16) * 4) / 3);
const PADDING_STEP = 4096;
const EMPTY = new Uint8Array(0);

export interface BackupFile {
  format: typeof BACKUP_FORMAT;
  version: typeof BACKUP_VERSION;
  keysetId: string;
  kdf: { algorithm: "pbkdf2-sha256"; iterations: number; salt: string };
  backupId: string;
  ciphertext: string;
}

export interface BackupItem {
  id: string;
  collection: Collection;
  /** The version the item's ciphertext is sealed for (it is in the item's AAD). */
  rowVersion: number;
  ciphertext: string;
  createdAt: string;
  updatedAt: string;
}

export interface BackupContents {
  createdAt: string;
  /** The keyset version when it was made, for information. */
  keysetVersion: number;
  collections: Partial<Record<Collection, { wrappedKey: string; writeVerifier: string }>>;
  items: BackupItem[];
}

function backupKey(muk: Uint8Array, keysetId: string): Promise<Uint8Array> {
  assertUuidV4(keysetId, "keysetId");
  if (muk.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", "A master unlock key is 32 bytes.");
  }
  return hkdfSha256(muk, EMPTY, utf8(`relocker/v1/backup/${keysetId}`));
}

function backupAad(keysetId: string, backupId: string): Uint8Array {
  assertUuidV4(keysetId, "keysetId");
  assertUuidV4(backupId, "backupId");
  return utf8(`relocker/v1/backup/${keysetId}/${backupId}`);
}

function padded(contents: BackupContents): Uint8Array {
  const json = utf8(JSON.stringify(contents));
  const length = Math.ceil(Math.max(json.length, 1) / PADDING_STEP) * PADDING_STEP;
  if (length > MAX_BACKUP_BYTES) {
    throw new RelockerCryptoError("invalid_parameters", "The vault is too large for one backup file.");
  }
  const plaintext = new Uint8Array(length).fill(0x20);
  plaintext.set(json, 0);
  return plaintext;
}

interface SealInput {
  muk: Uint8Array;
  keysetId: string;
  kdf: KdfParams;
  contents: BackupContents;
  backupId?: string;
}

async function seal(input: SealInput, nonce: Uint8Array | null): Promise<BackupFile> {
  assertKdfParams(input.kdf);
  contentsOf(input.contents);
  const backupId = input.backupId ?? crypto.randomUUID();
  const key = await backupKey(input.muk, input.keysetId);
  const aad = backupAad(input.keysetId, backupId);
  const plaintext = padded(input.contents);
  const sealed = nonce ? await aesGcmSealWithNonce(key, nonce, plaintext, aad) : await aesGcmSeal(key, plaintext, aad);
  return {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    keysetId: input.keysetId,
    kdf: { algorithm: input.kdf.algorithm, iterations: input.kdf.iterations, salt: bytesToBase64Url(input.kdf.salt) },
    backupId,
    ciphertext: bytesToBase64Url(sealed)
  };
}

export function sealBackup(input: SealInput): Promise<BackupFile> {
  return seal(input, null);
}

/** Test vectors only: see `aesGcmSealWithNonce`. */
export function sealBackupWithNonce(input: SealInput, nonce: Uint8Array): Promise<BackupFile> {
  return seal(input, nonce);
}

function notABackup(): RelockerCryptoError {
  return new RelockerCryptoError("invalid_format", "That isn't a Relocker backup.");
}

/** Parses a backup file's outer JSON without decrypting it. */
export function parseBackupFile(text: string): BackupFile {
  if (text.length > MAX_BACKUP_BYTES * 2) {
    throw notABackup();
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw notABackup();
  }
  const file = value as Record<string, unknown> | null;
  if (typeof file !== "object" || file === null || Array.isArray(file) || file.format !== BACKUP_FORMAT) {
    throw notABackup();
  }
  if (file.version !== BACKUP_VERSION) {
    throw new RelockerCryptoError("invalid_format", "This backup was made by a newer version of Relocker.");
  }
  const kdf = file.kdf as Record<string, unknown> | null;
  if (
    typeof file.keysetId !== "string" ||
    typeof file.backupId !== "string" ||
    typeof file.ciphertext !== "string" ||
    file.ciphertext.length > MAX_CIPHERTEXT_CHARS ||
    typeof kdf !== "object" ||
    kdf === null ||
    kdf.algorithm !== "pbkdf2-sha256" ||
    typeof kdf.iterations !== "number" ||
    typeof kdf.salt !== "string"
  ) {
    throw notABackup();
  }
  assertUuidV4(file.keysetId, "keysetId");
  assertUuidV4(file.backupId, "backupId");
  return {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    keysetId: file.keysetId,
    kdf: { algorithm: "pbkdf2-sha256", iterations: kdf.iterations, salt: kdf.salt },
    backupId: file.backupId,
    ciphertext: file.ciphertext
  };
}

export function backupKdf(file: BackupFile): KdfParams {
  const kdf: KdfParams = { algorithm: file.kdf.algorithm, iterations: file.kdf.iterations, salt: base64UrlToBytes(file.kdf.salt) };
  assertKdfParams(kdf);
  return kdf;
}

function contentsOf(value: unknown): BackupContents {
  const bad = () => new RelockerCryptoError("invalid_payload", "The backup opened but its contents are malformed.");
  const record = value as Record<string, unknown> | null;
  if (typeof record !== "object" || record === null || typeof record.createdAt !== "string" || !Array.isArray(record.items)) {
    throw bad();
  }
  assertBackupCollections(record.collections);
  const collections: BackupContents["collections"] = {};
  for (const [name, entry] of Object.entries(record.collections)) {
    collections[name as Collection] = { wrappedKey: entry.wrappedKey, writeVerifier: entry.writeVerifier };
  }
  const items = record.items.map((entry) => {
    const item = entry as Record<string, unknown> | null;
    if (
      typeof item !== "object" ||
      item === null ||
      typeof item.id !== "string" ||
      !isUuidV4(item.id) ||
      !isCollection(item.collection) ||
      typeof item.rowVersion !== "number" ||
      !Number.isSafeInteger(item.rowVersion) ||
      item.rowVersion < 1 ||
      typeof item.ciphertext !== "string"
    ) {
      throw bad();
    }
    return {
      id: item.id,
      collection: item.collection,
      rowVersion: item.rowVersion,
      ciphertext: item.ciphertext,
      createdAt: typeof item.createdAt === "string" ? item.createdAt : record.createdAt as string,
      updatedAt: typeof item.updatedAt === "string" ? item.updatedAt : record.createdAt as string
    };
  });
  return {
    createdAt: record.createdAt,
    keysetVersion: typeof record.keysetVersion === "number" ? record.keysetVersion : 0,
    collections,
    items
  };
}

/** One validator for backup creation, verification and restore. */
export function assertBackupCollections(value: unknown): asserts value is BackupContents["collections"] {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new RelockerCryptoError("invalid_payload", "The backup has no collection keys.");
  }
  const entries = value as Record<string, unknown>;
  for (const [name, entry] of Object.entries(entries)) {
    const key = entry as Record<string, unknown> | null;
    if (!isCollection(name) || typeof key !== "object" || key === null || Array.isArray(key) || typeof key.wrappedKey !== "string" || typeof key.writeVerifier !== "string") {
      throw new RelockerCryptoError("invalid_payload", "The backup has a malformed collection key.");
    }
  }
  for (const collection of CORE_COLLECTIONS) {
    if (!(collection in entries)) {
      throw new RelockerCryptoError("invalid_payload", `The backup is missing its ${collection} collection key.`);
    }
  }
}

/** Opens a backup with muk. A wrong muk, a changed byte or a swapped ID throws `decrypt_failed`. */
export async function openBackupWithMuk(file: BackupFile, muk: Uint8Array): Promise<BackupContents> {
  if (file.ciphertext.length > MAX_CIPHERTEXT_CHARS) throw notABackup();
  backupKdf(file);
  const plaintext = await aesGcmOpen(await backupKey(muk, file.keysetId), base64UrlToBytes(file.ciphertext), backupAad(file.keysetId, file.backupId));
  let value: unknown;
  try {
    value = JSON.parse(fromUtf8(plaintext));
  } catch {
    throw new RelockerCryptoError("invalid_payload", "The backup opened but isn't valid JSON.");
  }
  return contentsOf(value);
}

/**
 * Opens a backup with the master password and Secret Key it was made under.
 * Returns the account keys too, so a restore can recreate the same vault.
 */
export async function openBackup(
  file: BackupFile,
  credentials: { masterPassword: string; secretKey: Uint8Array }
): Promise<{ contents: BackupContents; keys: AccountKeys }> {
  const keys = await deriveAccountKeys({ ...credentials, keysetId: file.keysetId, kdf: backupKdf(file) });
  try {
    return { contents: await openBackupWithMuk(file, keys.muk), keys };
  } catch (error) {
    keys.muk.fill(0);
    keys.authKey.fill(0);
    throw error;
  }
}
