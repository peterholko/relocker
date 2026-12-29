import { assertUuidV4, base64UrlToBytes, bytesToBase64Url, fromUtf8, utf8 } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";
import {
  COLLECTION_ITEM_TYPES,
  assertCollection,
  type Collection,
  type ItemType
} from "./collections.js";
import { KEY_LENGTH, aesGcmOpen, aesGcmSeal, aesGcmSealWithNonce, hkdfSha256 } from "./primitives.js";

export const ITEM_SCHEMA_VERSION = 1;
export const MAX_ITEM_PLAINTEXT_BYTES = 256 * 1024;
const SMALL_BUCKETS = [512, 1024, 2048, 4096] as const;
const LARGE_BUCKET_STEP = 4096;
const EMPTY = new Uint8Array(0);
const SPACE = 0x20;

export interface HostRule {
  host: string;
  match: "exact" | "domain";
}

interface CommonFields {
  v: typeof ITEM_SCHEMA_VERSION;
  title: string;
  favorite: boolean;
  archived: boolean;
  notes?: string;
}

export interface LoginPayload extends CommonFields {
  type: "login";
  hosts: HostRule[];
  username: string;
  password: string;
  totpSeed?: string;
}

/**
 * A passkey's key type, by its WebAuthn name: ES256 is ECDSA on P-256, ES384
 * is ECDSA on P-384, and RS256 is RSA with PKCS#1 v1.5 (Relocker makes
 * 3072-bit keys). Each site lists the types it accepts.
 */
export type PasskeyAlgorithm = "ES256" | "ES384" | "RS256";
const PASSKEY_ALGORITHMS: readonly string[] = ["ES256", "ES384", "RS256"] satisfies PasskeyAlgorithm[];

export interface PasskeyPayload extends CommonFields {
  type: "passkey";
  rpId: string;
  credentialId: string;
  userHandle: string;
  userName: string;
  userDisplayName: string;
  publicKeyCose: string;
  privateKeyPkcs8: string;
  algorithm: PasskeyAlgorithm;
}

export interface ApiKeyPayload extends CommonFields {
  type: "api_key";
  service: string;
  secretValue: string;
  keyId?: string;
  endpoint?: string;
  scopes?: string[];
  /** When the key stops working: an ISO 8601 date or date-time. */
  expiresAt?: string;
}

export interface CertificatePayload extends CommonFields {
  type: "certificate";
  certificatePem: string;
  commonName?: string;
  chainPem?: string;
  privateKeyPem?: string;
  passphrase?: string;
  /** The certificate's notAfter, as an ISO 8601 date-time, read from the PEM when saved. */
  expiresAt?: string;
}

export interface NotePayload extends CommonFields {
  type: "note";
}

export type SshKeyAlgorithm = "ecdsa-p256" | "ecdsa-p384" | "ed25519" | "rsa";
const SSH_KEY_ALGORITHMS: readonly string[] = ["ecdsa-p256", "ecdsa-p384", "ed25519", "rsa"] satisfies SshKeyAlgorithm[];
export type SshKeyPurpose = "login" | "git_signing";

/**
 * An SSH key in the `agent` collection. Secure Enclave keys never carry
 * their private half: only a keychain tag (Full mode) or an opaque handle
 * (Limited mode). See docs/ssh-and-agent-credentials.md.
 */
export interface SshKeyPayload extends CommonFields {
  type: "ssh_key";
  algorithm: SshKeyAlgorithm;
  /** One `authorized_keys` line: type, base64 blob, comment. */
  publicKey: string;
  /** `SHA256:` plus unpadded base64, as `ssh-keygen -l` prints it. */
  fingerprint: string;
  comment?: string;
  role: "personal" | "agent";
  storage: "secure_enclave" | "vault";
  /** Secure Enclave keys: the Mac they belong to. */
  deviceId?: string;
  /** Full mode: the keychain item's application tag. */
  keychainTag?: string;
  /** Limited mode: the Secure Enclave's opaque handle, base64url. */
  seKeyHandle?: string;
  /** Imported keys only: the OpenSSH private key. */
  privateKeyOpenSsh?: string;
  purposes: SshKeyPurpose[];
  /** Pinned host-key fingerprints (`SHA256:…`) this key may sign in to. */
  hosts?: string[];
  allowForwarding?: boolean;
}

export interface GithubAppPayload extends CommonFields {
  type: "github_app";
  appId: string;
  installationId: string;
  privateKeyPem: string;
  /** `owner/name`; every lease must fall within this list. */
  repositories: string[];
  /** GitHub App permission names to `read` or `write`, e.g. `contents: write`. */
  permissions: Record<string, "read" | "write">;
}

export type ItemPayload =
  | LoginPayload
  | PasskeyPayload
  | ApiKeyPayload
  | CertificatePayload
  | NotePayload
  | SshKeyPayload
  | GithubAppPayload;

export interface ItemLocator {
  keysetId: string;
  collection: Collection;
  itemId: string;
  /** The version this ciphertext belongs to: on a write, the version the write creates. */
  rowVersion: number;
}

function assertLocator(locator: ItemLocator): void {
  assertUuidV4(locator.keysetId, "keysetId");
  assertCollection(locator.collection);
  assertUuidV4(locator.itemId, "itemId");
  if (!Number.isSafeInteger(locator.rowVersion) || locator.rowVersion < 1) {
    throw new RelockerCryptoError("invalid_parameters", "rowVersion must be a positive integer.");
  }
}

export function itemAad(locator: ItemLocator): Uint8Array {
  assertLocator(locator);
  return utf8(
    `relocker/v1/item/${locator.keysetId}/${locator.collection}/${locator.itemId}/${locator.rowVersion}`
  );
}

export function deriveItemKey(
  collectionKey: Uint8Array,
  locator: Pick<ItemLocator, "keysetId" | "collection" | "itemId">
): Promise<Uint8Array> {
  if (collectionKey.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", "A collection key is 32 bytes.");
  }
  assertUuidV4(locator.keysetId, "keysetId");
  assertCollection(locator.collection);
  assertUuidV4(locator.itemId, "itemId");
  return hkdfSha256(
    collectionKey,
    EMPTY,
    utf8(`relocker/v1/item-key/${locator.keysetId}/${locator.collection}/${locator.itemId}`)
  );
}

/** The bucket a plaintext of this many bytes is padded to. */
export function paddedLength(length: number): number {
  if (length > MAX_ITEM_PLAINTEXT_BYTES) {
    throw new RelockerCryptoError(
      "item_too_large",
      `An item can be at most ${MAX_ITEM_PLAINTEXT_BYTES} bytes before encryption.`
    );
  }
  const small = SMALL_BUCKETS.find((bucket) => length <= bucket);
  return small ?? Math.ceil(length / LARGE_BUCKET_STEP) * LARGE_BUCKET_STEP;
}

/** UTF-8 JSON, padded with spaces: trailing whitespace is valid JSON, so no unpadding is needed. */
export function encodeItemPlaintext(payload: ItemPayload): Uint8Array {
  const json = utf8(JSON.stringify(payload));
  const padded = new Uint8Array(paddedLength(json.length)).fill(SPACE);
  padded.set(json, 0);
  return padded;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireString(record: Record<string, unknown>, key: string): void {
  if (typeof record[key] !== "string") {
    throw new RelockerCryptoError("invalid_payload", `The item's ${key} must be text.`);
  }
}

function optionalString(record: Record<string, unknown>, key: string): void {
  if (record[key] !== undefined && typeof record[key] !== "string") {
    throw new RelockerCryptoError("invalid_payload", `The item's ${key} must be text.`);
  }
}

/**
 * Checks a payload about to be encrypted: schema v1, its collection, and
 * JSON that every client can parse.
 */
export function assertItemPayload(value: unknown, collection: Collection): asserts value is ItemPayload {
  assertItemSchema(value, collection);
  assertReadableEverywhere(value, 0, "");
}

/**
 * The Swift core's JSON parser refuses a value nested this deep (the item
 * itself is depth 0), and a string holding half of a surrogate pair, which a
 * Swift String can't hold. JSON.stringify writes both, so without this check
 * such an item would open here and show as damaged on the Apple apps.
 */
const MAX_JSON_DEPTH = 64;
// What String.prototype.isWellFormed tests: with the u flag a whole pair is
// one code point, so only a lone surrogate matches.
const LONE_SURROGATE = /\p{Cs}/u;

function assertReadableEverywhere(value: unknown, depth: number, field: string): void {
  if (depth >= MAX_JSON_DEPTH) {
    throw invalidPayload(`The item's ${field} is nested too deeply for other devices to read.`);
  }
  if (typeof value === "string") {
    if (LONE_SURROGATE.test(value)) {
      throw invalidPayload(
        `The item's ${field} contains half of a character, such as part of an emoji, which other devices can't read.`
      );
    }
  } else if (Array.isArray(value)) {
    for (const element of value) {
      assertReadableEverywhere(element, depth + 1, field);
    }
  } else if (typeof value === "object" && value !== null) {
    for (const [key, element] of Object.entries(value)) {
      if (LONE_SURROGATE.test(key)) {
        throw invalidPayload("A field name in the item contains half of a character, which other devices can't read.");
      }
      assertReadableEverywhere(element, depth + 1, depth === 0 ? key : field);
    }
  }
}

/** Schema v1 and the collection: what a decrypted item must satisfy. */
function assertItemSchema(value: unknown, collection: Collection): asserts value is ItemPayload {
  if (!isRecord(value)) {
    throw new RelockerCryptoError("invalid_payload", "The item is not an object.");
  }
  if (value.v !== ITEM_SCHEMA_VERSION) {
    throw new RelockerCryptoError("invalid_payload", "Unsupported item schema version.");
  }
  if (!(COLLECTION_ITEM_TYPES[collection] as readonly unknown[]).includes(value.type)) {
    throw new RelockerCryptoError("invalid_payload", "The item type doesn't belong to its collection.");
  }
  requireString(value, "title");
  if (typeof value.favorite !== "boolean" || typeof value.archived !== "boolean") {
    throw new RelockerCryptoError("invalid_payload", "The item's favorite and archived flags must be booleans.");
  }
  optionalString(value, "notes");

  switch (value.type as ItemType) {
    case "login": {
      requireString(value, "username");
      requireString(value, "password");
      optionalString(value, "totpSeed");
      const hosts = value.hosts;
      if (
        !Array.isArray(hosts) ||
        !hosts.every(
          (rule) =>
            isRecord(rule) &&
            typeof rule.host === "string" &&
            (rule.match === "exact" || rule.match === "domain")
        )
      ) {
        throw new RelockerCryptoError("invalid_payload", "The login's hosts are malformed.");
      }
      break;
    }
    case "passkey":
      for (const key of [
        "rpId",
        "credentialId",
        "userHandle",
        "userName",
        "userDisplayName",
        "publicKeyCose",
        "privateKeyPkcs8"
      ]) {
        requireString(value, key);
      }
      if (!PASSKEY_ALGORITHMS.includes(value.algorithm as string)) {
        throw new RelockerCryptoError("invalid_payload", "Unsupported passkey algorithm.");
      }
      break;
    case "api_key":
      requireString(value, "service");
      requireString(value, "secretValue");
      optionalString(value, "keyId");
      optionalString(value, "endpoint");
      optionalString(value, "expiresAt");
      if (
        value.scopes !== undefined &&
        !(Array.isArray(value.scopes) && value.scopes.every((scope) => typeof scope === "string"))
      ) {
        throw new RelockerCryptoError("invalid_payload", "The API key's scopes must be text.");
      }
      break;
    case "certificate":
      requireString(value, "certificatePem");
      for (const key of ["commonName", "chainPem", "privateKeyPem", "passphrase", "expiresAt"]) {
        optionalString(value, key);
      }
      break;
    case "note":
      break;
    case "ssh_key":
      assertSshKey(value);
      break;
    case "github_app":
      assertGithubApp(value);
      break;
  }
}

const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/u;
const REPOSITORY = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/u;
const SSH_PURPOSES = new Set(["login", "git_signing"]);

function invalidPayload(message: string): RelockerCryptoError {
  return new RelockerCryptoError("invalid_payload", message);
}

function assertSshKey(value: Record<string, unknown>): void {
  if (!SSH_KEY_ALGORITHMS.includes(value.algorithm as string)) {
    throw invalidPayload("Unsupported SSH key algorithm.");
  }
  requireString(value, "publicKey");
  if (typeof value.fingerprint !== "string" || !FINGERPRINT.test(value.fingerprint)) {
    throw invalidPayload("The SSH key fingerprint must be SHA256: plus base64.");
  }
  optionalString(value, "comment");
  if (value.role !== "personal" && value.role !== "agent") {
    throw invalidPayload("An SSH key's role is personal or agent.");
  }
  const purposes = value.purposes;
  if (
    !Array.isArray(purposes) ||
    purposes.length === 0 ||
    new Set(purposes).size !== purposes.length ||
    !purposes.every((purpose) => SSH_PURPOSES.has(purpose as string))
  ) {
    throw invalidPayload("An SSH key needs one or both purposes: login, git_signing.");
  }
  if (value.role === "agent" && (purposes.length !== 1 || purposes[0] !== "git_signing")) {
    throw invalidPayload("The agent key signs commits only.");
  }
  if (value.storage === "secure_enclave") {
    if (value.algorithm !== "ecdsa-p384") {
      throw invalidPayload("Secure Enclave keys are ECDSA P-384.");
    }
    requireString(value, "deviceId");
    const tag = typeof value.keychainTag === "string";
    const handle = typeof value.seKeyHandle === "string";
    if (tag === handle || value.privateKeyOpenSsh !== undefined) {
      throw invalidPayload("A Secure Enclave key has exactly one of a keychain tag or a handle, and no private key.");
    }
  } else if (value.storage === "vault") {
    requireString(value, "privateKeyOpenSsh");
    if (value.deviceId !== undefined || value.keychainTag !== undefined || value.seKeyHandle !== undefined) {
      throw invalidPayload("A vault-held SSH key has no Secure Enclave fields.");
    }
  } else {
    throw invalidPayload("An SSH key's storage is secure_enclave or vault.");
  }
  if (
    value.hosts !== undefined &&
    !(Array.isArray(value.hosts) && value.hosts.every((host) => typeof host === "string" && FINGERPRINT.test(host)))
  ) {
    throw invalidPayload("Pinned hosts must be SHA256 host-key fingerprints.");
  }
  if (value.allowForwarding !== undefined && typeof value.allowForwarding !== "boolean") {
    throw invalidPayload("allowForwarding must be a boolean.");
  }
}

function assertGithubApp(value: Record<string, unknown>): void {
  for (const key of ["appId", "installationId"]) {
    if (typeof value[key] !== "string" || !/^\d{1,20}$/u.test(value[key] as string)) {
      throw invalidPayload(`The GitHub App's ${key} must be numeric text.`);
    }
  }
  requireString(value, "privateKeyPem");
  const repositories = value.repositories;
  if (
    !Array.isArray(repositories) ||
    repositories.length === 0 ||
    !repositories.every((name) => typeof name === "string" && REPOSITORY.test(name))
  ) {
    throw invalidPayload("Repositories must be owner/name.");
  }
  const permissions = value.permissions;
  if (
    !isRecord(permissions) ||
    !Object.entries(permissions).every(
      ([name, level]) => /^[a-z_]{1,50}$/u.test(name) && (level === "read" || level === "write")
    )
  ) {
    throw invalidPayload("Permissions map GitHub permission names to read or write.");
  }
}

async function sealItem(
  input: ItemLocator & { collectionKey: Uint8Array; payload: ItemPayload },
  nonce: Uint8Array | null
): Promise<string> {
  assertItemPayload(input.payload, input.collection);
  const itemKey = await deriveItemKey(input.collectionKey, input);
  const plaintext = encodeItemPlaintext(input.payload);
  const aad = itemAad(input);
  const sealed = nonce
    ? await aesGcmSealWithNonce(itemKey, nonce, plaintext, aad)
    : await aesGcmSeal(itemKey, plaintext, aad);
  return bytesToBase64Url(sealed);
}

export function encryptItem(
  input: ItemLocator & { collectionKey: Uint8Array; payload: ItemPayload }
): Promise<string> {
  return sealItem(input, null);
}

/** Test vectors only: see `aesGcmSealWithNonce`. */
export function encryptItemWithNonce(
  input: ItemLocator & { collectionKey: Uint8Array; payload: ItemPayload },
  nonce: Uint8Array
): Promise<string> {
  return sealItem(input, nonce);
}

/**
 * Opens an item and enforces every invariant the row implies: the exact
 * keyset, collection, item ID and row version (through the associated data),
 * schema version 1, and a type that belongs to the collection.
 */
export async function decryptItem(
  input: ItemLocator & { collectionKey: Uint8Array; ciphertext: string }
): Promise<ItemPayload> {
  const itemKey = await deriveItemKey(input.collectionKey, input);
  const plaintext = await aesGcmOpen(itemKey, base64UrlToBytes(input.ciphertext), itemAad(input));
  let payload: unknown;
  try {
    payload = JSON.parse(fromUtf8(plaintext));
  } catch {
    throw new RelockerCryptoError("invalid_payload", "The item is not valid JSON.");
  }
  // Not assertItemPayload: an item saved before it refused half a surrogate
  // pair must still open here, where the owner can see and fix it.
  assertItemSchema(payload, input.collection);
  return payload;
}
