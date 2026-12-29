import type { Collection } from "@relocker/crypto";
import { base64UrlToBytes, timingSafeEqual, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";

import type { Env } from "./env.js";
import { secret32 } from "./validate.js";

export interface AccountRow {
  id: string;
  change_seq: number;
}

export interface KeysetRow {
  id: string;
  account_id: string;
  kdf_algorithm: "pbkdf2-sha256";
  kdf_iterations: number;
  kdf_salt: string;
  auth_verifier: string;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface CollectionRow {
  collection: Collection;
  wrapped_key: string;
  write_verifier: string;
}

export function getAccount(env: Env): Promise<AccountRow | null> {
  return env.DB.prepare("SELECT id, change_seq FROM accounts LIMIT 1").first<AccountRow>();
}

export function getActiveKeyset(env: Env, accountId: string): Promise<KeysetRow | null> {
  return env.DB.prepare(
    `SELECT id, account_id, kdf_algorithm, kdf_iterations, kdf_salt, auth_verifier, version, created_at, updated_at
     FROM keysets WHERE account_id = ? AND revoked_at IS NULL`
  )
    .bind(accountId)
    .first<KeysetRow>();
}

export async function getKeysetCollections(env: Env, keysetId: string): Promise<CollectionRow[]> {
  const { results } = await env.DB.prepare(
    "SELECT collection, wrapped_key, write_verifier FROM keyset_collections WHERE keyset_id = ? ORDER BY collection"
  )
    .bind(keysetId)
    .all<CollectionRow>();
  return results;
}

/** Compares SHA-256(secret) with a stored base64url verifier in constant time. */
export async function matchesVerifier(secret: Uint8Array, verifier: string): Promise<boolean> {
  let expected: Uint8Array;
  try {
    expected = base64UrlToBytes(verifier);
  } catch {
    return false;
  }
  return timingSafeEqual(await sha256(secret), expected);
}

/** Compares two secrets of any length without revealing where they differ. */
export async function secretsEqual(left: string, right: string): Promise<boolean> {
  return timingSafeEqual(await sha256(utf8(left)), await sha256(utf8(right)));
}

export function kdfResponse(keyset: KeysetRow) {
  return {
    algorithm: keyset.kdf_algorithm,
    iterations: keyset.kdf_iterations,
    salt: keyset.kdf_salt
  };
}

/** True only if `value` is a 32-byte authKey whose SHA-256 is the keyset's verifier. */
export async function authKeyMatches(value: unknown, keyset: KeysetRow): Promise<boolean> {
  let authKey: Uint8Array;
  try {
    authKey = secret32(value, "authKey").bytes;
  } catch {
    return false;
  }
  return matchesVerifier(authKey, keyset.auth_verifier);
}
