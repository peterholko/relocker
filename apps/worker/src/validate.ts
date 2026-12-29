import {
  COLLECTIONS,
  KDF_ALGORITHM,
  KDF_SALT_LENGTH,
  MAX_KDF_ITERATIONS,
  MIN_KDF_ITERATIONS,
  isCollection,
  isUuidV4,
  paddedLength,
  type Collection
} from "@relocker/crypto";
import { base64UrlToBytes } from "@relocker/crypto/encoding";
import { NONCE_LENGTH, TAG_LENGTH } from "@relocker/crypto/primitives";

import { ApiError } from "./http.js";

/** nonce || 32-byte key || tag. */
const WRAPPED_KEY_LENGTH = NONCE_LENGTH + 32 + TAG_LENGTH;

function invalid(field: string, message: string): ApiError {
  return new ApiError(400, "INVALID_REQUEST", `${field}: ${message}`);
}

export function asRecord(value: unknown, field: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw invalid(field, "expected an object.");
  }
  return value as Record<string, unknown>;
}

export function uuidV4(value: unknown, field: string): string {
  if (!isUuidV4(value)) {
    throw invalid(field, "expected a lowercase UUID v4.");
  }
  return value;
}

export function collection(value: unknown, field = "collection"): Collection {
  if (!isCollection(value)) {
    throw invalid(field, `expected one of ${COLLECTIONS.join(", ")}.`);
  }
  return value;
}

export function positiveInteger(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw invalid(field, "expected a positive integer.");
  }
  return value;
}

/** Canonical base64url; returns the text (as stored) and its bytes. */
export function base64Url(
  value: unknown,
  field: string,
  length?: number
): { text: string; bytes: Uint8Array } {
  if (typeof value !== "string") {
    throw invalid(field, "expected base64url text.");
  }
  let bytes: Uint8Array;
  try {
    bytes = base64UrlToBytes(value);
  } catch {
    throw invalid(field, "expected canonical unpadded base64url.");
  }
  if (length !== undefined && bytes.length !== length) {
    throw invalid(field, `expected ${length} bytes.`);
  }
  return { text: value, bytes };
}

export function secret32(value: unknown, field: string): { text: string; bytes: Uint8Array } {
  return base64Url(value, field, 32);
}

export function wrappedKey(value: unknown, field: string): string {
  return base64Url(value, field, WRAPPED_KEY_LENGTH).text;
}

/**
 * An item ciphertext must be a sealed plaintext of exactly one padding
 * bucket, so a client that forgot to pad is caught here rather than leaking
 * item sizes.
 */
export function itemCiphertext(value: unknown, field = "ciphertext"): string {
  const { text, bytes } = base64Url(value, field);
  const plaintextLength = bytes.length - NONCE_LENGTH - TAG_LENGTH;
  let bucket: number;
  try {
    bucket = paddedLength(plaintextLength);
  } catch {
    throw new ApiError(413, "ITEM_TOO_LARGE", "The item is too large.");
  }
  if (plaintextLength < 1 || bucket !== plaintextLength) {
    throw invalid(field, "the sealed plaintext must be exactly one padding bucket.");
  }
  return text;
}

export interface KdfInput {
  algorithm: typeof KDF_ALGORITHM;
  iterations: number;
  salt: string;
}

export function kdf(value: unknown, field = "kdf"): KdfInput {
  const record = asRecord(value, field);
  if (record.algorithm !== KDF_ALGORITHM) {
    throw invalid(`${field}.algorithm`, `expected ${KDF_ALGORITHM}.`);
  }
  const iterations = record.iterations;
  if (
    typeof iterations !== "number" ||
    !Number.isSafeInteger(iterations) ||
    iterations < MIN_KDF_ITERATIONS ||
    iterations > MAX_KDF_ITERATIONS
  ) {
    throw invalid(`${field}.iterations`, `expected ${MIN_KDF_ITERATIONS} to ${MAX_KDF_ITERATIONS}.`);
  }
  return {
    algorithm: KDF_ALGORITHM,
    iterations,
    salt: base64Url(record.salt, `${field}.salt`, KDF_SALT_LENGTH).text
  };
}

/**
 * Exactly the named collections, no more and no fewer, each with the fields
 * `read` extracts. Setup passes the core three; a keyset change passes the
 * set the keyset actually has, so no collection can be left wrapped under
 * an old key.
 */
export function exactCollections<T>(
  value: unknown,
  field: string,
  names: readonly Collection[],
  read: (entry: Record<string, unknown>, field: string) => T
): Map<Collection, T> {
  const record = asRecord(value, field);
  const unexpected = Object.keys(record).filter((key) => !isCollection(key) || !names.includes(key));
  if (unexpected.length > 0) {
    throw invalid(field, `unexpected collection ${unexpected[0]}.`);
  }
  const result = new Map<Collection, T>();
  for (const name of names) {
    result.set(name, read(asRecord(record[name], `${field}.${name}`), `${field}.${name}`));
  }
  return result;
}

export function optionalString(value: unknown, field: string, maxLength: number): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== "string" || value.length > maxLength) {
    throw invalid(field, `expected text of at most ${maxLength} characters.`);
  }
  return value;
}
