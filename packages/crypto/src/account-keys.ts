import { assertUuidV4, bytesToBase64Url, concatBytes, randomBytes, utf8 } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";
import { masterPasswordBytes } from "./master-password.js";
import { KEY_LENGTH, hkdfSha256, pbkdf2Sha256, sha256 } from "./primitives.js";

export const KDF_ALGORITHM = "pbkdf2-sha256";
export const MIN_KDF_ITERATIONS = 600_000;
export const MAX_KDF_ITERATIONS = 10_000_000;
export const DEFAULT_KDF_ITERATIONS = 1_000_000;
export const KDF_SALT_LENGTH = 16;

const EMPTY = new Uint8Array(0);
const ROOT_INFO = utf8("relocker/v1/root");
const MUK_INFO = utf8("relocker/v1/muk");
const AUTH_INFO = utf8("relocker/v1/auth");

export interface KdfParams {
  algorithm: typeof KDF_ALGORITHM;
  iterations: number;
  salt: Uint8Array;
}

export interface AccountKeys {
  /** Unwraps the collection keys. Never leaves the device. */
  muk: Uint8Array;
  /** Sent to the server at sign-in; reveals nothing about `muk`. */
  authKey: Uint8Array;
}

export function newKdfParams(iterations = DEFAULT_KDF_ITERATIONS): KdfParams {
  const params: KdfParams = {
    algorithm: KDF_ALGORITHM,
    iterations,
    salt: randomBytes(KDF_SALT_LENGTH)
  };
  assertKdfParams(params);
  return params;
}

/**
 * Clients apply these bounds whatever the server sends, so a server can't
 * talk a client into a cheap derivation.
 */
export function assertKdfParams(params: KdfParams): void {
  if (params.algorithm !== KDF_ALGORITHM) {
    throw new RelockerCryptoError("invalid_parameters", "Unsupported key derivation algorithm.");
  }
  if (
    !Number.isSafeInteger(params.iterations) ||
    params.iterations < MIN_KDF_ITERATIONS ||
    params.iterations > MAX_KDF_ITERATIONS
  ) {
    throw new RelockerCryptoError(
      "invalid_parameters",
      `Key derivation iterations must be between ${MIN_KDF_ITERATIONS} and ${MAX_KDF_ITERATIONS}.`
    );
  }
  if (params.salt.length !== KDF_SALT_LENGTH) {
    throw new RelockerCryptoError(
      "invalid_parameters",
      `The key derivation salt must be ${KDF_SALT_LENGTH} bytes.`
    );
  }
}

export function stretchMasterPassword(password: string, params: KdfParams): Promise<Uint8Array> {
  assertKdfParams(params);
  return pbkdf2Sha256(masterPasswordBytes(password), params.salt, params.iterations, KEY_LENGTH);
}

export function deriveRootKey(
  stretched: Uint8Array,
  secretKey: Uint8Array,
  keysetId: string
): Promise<Uint8Array> {
  assertUuidV4(keysetId, "keysetId");
  if (stretched.length !== KEY_LENGTH || secretKey.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", "Root key inputs must be 32 bytes each.");
  }
  return hkdfSha256(concatBytes(stretched, secretKey), utf8(keysetId), ROOT_INFO);
}

export async function deriveAccountKeysFromRoot(rootKey: Uint8Array): Promise<AccountKeys> {
  if (rootKey.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", "A root key is 32 bytes.");
  }
  return {
    muk: await hkdfSha256(rootKey, EMPTY, MUK_INFO),
    authKey: await hkdfSha256(rootKey, EMPTY, AUTH_INFO)
  };
}

export async function deriveAccountKeys(input: {
  masterPassword: string;
  secretKey: Uint8Array;
  keysetId: string;
  kdf: KdfParams;
}): Promise<AccountKeys> {
  assertUuidV4(input.keysetId, "keysetId");
  const stretched = await stretchMasterPassword(input.masterPassword, input.kdf);
  let rootKey: Uint8Array | null = null;
  try {
    rootKey = await deriveRootKey(stretched, input.secretKey, input.keysetId);
    return await deriveAccountKeysFromRoot(rootKey);
  } finally {
    // Best effort: JavaScript may hold copies, but these never outlive the call here.
    stretched.fill(0);
    rootKey?.fill(0);
  }
}

/** What the server stores and compares: base64url(SHA-256(authKey)). */
export async function authVerifier(authKey: Uint8Array): Promise<string> {
  if (authKey.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", "An auth key is 32 bytes.");
  }
  return bytesToBase64Url(await sha256(authKey));
}
