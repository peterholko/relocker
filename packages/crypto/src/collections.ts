import { assertUuidV4, base64UrlToBytes, bytesToBase64Url, randomBytes, utf8 } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";
import { KEY_LENGTH, aesGcmOpen, aesGcmSeal, aesGcmSealWithNonce, hkdfSha256, sha256 } from "./primitives.js";

/** Every collection a keyset can hold. */
export const COLLECTIONS = ["logins", "passkeys", "vault", "agent"] as const;
export type Collection = (typeof COLLECTIONS)[number];

/**
 * The collections setup creates. `agent` is added later, by the Mac service
 * when it first links (docs/ssh-and-agent-credentials.md).
 */
export const CORE_COLLECTIONS = ["logins", "passkeys", "vault"] as const satisfies readonly Collection[];
export type CoreCollection = (typeof CORE_COLLECTIONS)[number];

export const ITEM_TYPES = ["login", "passkey", "api_key", "certificate", "note", "ssh_key", "github_app"] as const;
export type ItemType = (typeof ITEM_TYPES)[number];

export const COLLECTION_ITEM_TYPES: Readonly<Record<Collection, readonly ItemType[]>> = {
  logins: ["login"],
  passkeys: ["passkey"],
  vault: ["api_key", "certificate", "note"],
  agent: ["ssh_key", "github_app"]
};

export function isCoreCollection(value: unknown): value is CoreCollection {
  return typeof value === "string" && (CORE_COLLECTIONS as readonly string[]).includes(value);
}

const EMPTY = new Uint8Array(0);
const WRITE_PROOF_INFO = utf8("relocker/v1/write-proof");

export function isCollection(value: unknown): value is Collection {
  return typeof value === "string" && (COLLECTIONS as readonly string[]).includes(value);
}

export function assertCollection(value: unknown): asserts value is Collection {
  if (!isCollection(value)) {
    throw new RelockerCryptoError("invalid_parameters", "Unknown collection.");
  }
}

export function collectionForType(type: ItemType): Collection {
  const collection = COLLECTIONS.find((candidate) =>
    COLLECTION_ITEM_TYPES[candidate].includes(type)
  );
  if (!collection) {
    throw new RelockerCryptoError("invalid_parameters", "Unknown item type.");
  }
  return collection;
}

function assertCollectionKey(key: Uint8Array): void {
  if (key.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", "A collection key is 32 bytes.");
  }
}

export function collectionKeyAad(keysetId: string, collection: Collection): Uint8Array {
  assertUuidV4(keysetId, "keysetId");
  assertCollection(collection);
  return utf8(`relocker/v1/collection-key/${keysetId}/${collection}`);
}

export function generateCollectionKey(): Uint8Array {
  return randomBytes(KEY_LENGTH);
}

export async function wrapCollectionKey(input: {
  muk: Uint8Array;
  keysetId: string;
  collection: Collection;
  collectionKey: Uint8Array;
}): Promise<string> {
  assertCollectionKey(input.collectionKey);
  const sealed = await aesGcmSeal(
    input.muk,
    input.collectionKey,
    collectionKeyAad(input.keysetId, input.collection)
  );
  return bytesToBase64Url(sealed);
}

/** Test vectors only: see `aesGcmSealWithNonce`. */
export async function wrapCollectionKeyWithNonce(
  input: { muk: Uint8Array; keysetId: string; collection: Collection; collectionKey: Uint8Array },
  nonce: Uint8Array
): Promise<string> {
  assertCollectionKey(input.collectionKey);
  const sealed = await aesGcmSealWithNonce(
    input.muk,
    nonce,
    input.collectionKey,
    collectionKeyAad(input.keysetId, input.collection)
  );
  return bytesToBase64Url(sealed);
}

export async function unwrapCollectionKey(input: {
  muk: Uint8Array;
  keysetId: string;
  collection: Collection;
  wrappedKey: string;
}): Promise<Uint8Array> {
  const key = await aesGcmOpen(
    input.muk,
    base64UrlToBytes(input.wrappedKey),
    collectionKeyAad(input.keysetId, input.collection)
  );
  if (key.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_payload", "The wrapped value is not a collection key.");
  }
  return key;
}

/** Sent with every item write in the collection; a static bearer secret, never logged. */
export function writeProof(collectionKey: Uint8Array): Promise<Uint8Array> {
  assertCollectionKey(collectionKey);
  return hkdfSha256(collectionKey, EMPTY, WRITE_PROOF_INFO);
}

/**
 * What the server stores for a collection: base64url(SHA-256(writeProof)).
 * Clients also pin it as the collection key's check value.
 */
export async function writeVerifier(collectionKey: Uint8Array): Promise<string> {
  return bytesToBase64Url(await sha256(await writeProof(collectionKey)));
}
