import { randomBytes } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";

export const KEY_LENGTH = 32;
export const NONCE_LENGTH = 12;
export const TAG_LENGTH = 16;

/** Copies the exact view into a standalone ArrayBuffer, as WebCrypto expects. */
function buffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer;
}

function assertKey(key: Uint8Array, name = "key"): void {
  if (key.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", `The ${name} must be ${KEY_LENGTH} bytes.`);
  }
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buffer(data)));
}

export async function pbkdf2Sha256(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length = KEY_LENGTH
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", buffer(password), "PBKDF2", false, [
    "deriveBits"
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: buffer(salt), iterations },
    key,
    length * 8
  );
  return new Uint8Array(bits);
}

/** HKDF-SHA256 (RFC 5869), extract and expand. An empty salt means HashLen zero bytes. */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length = KEY_LENGTH
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", buffer(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: buffer(salt), info: buffer(info) },
    key,
    length * 8
  );
  return new Uint8Array(bits);
}

/** AES-256-GCM with a fresh random nonce. Returns `nonce || ciphertext || tag`. */
export async function aesGcmSeal(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  return aesGcmSealWithNonce(key, randomBytes(NONCE_LENGTH), plaintext, aad);
}

/**
 * Seals with a caller-chosen nonce. Only test vectors may use this: reusing a
 * nonce under one key breaks AES-GCM. It is not exported from the package:
 * `@relocker/crypto/primitives` is primitives-public.ts, which leaves it out.
 */
export async function aesGcmSealWithNonce(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  assertKey(key);
  if (nonce.length !== NONCE_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", `The nonce must be ${NONCE_LENGTH} bytes.`);
  }
  const cryptoKey = await crypto.subtle.importKey("raw", buffer(key), "AES-GCM", false, [
    "encrypt"
  ]);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: buffer(nonce), additionalData: buffer(aad), tagLength: TAG_LENGTH * 8 },
      cryptoKey,
      buffer(plaintext)
    )
  );
  const result = new Uint8Array(NONCE_LENGTH + sealed.length);
  result.set(nonce, 0);
  result.set(sealed, NONCE_LENGTH);
  return result;
}

/** Opens `nonce || ciphertext || tag`. Any mismatch throws `decrypt_failed`. */
export async function aesGcmOpen(
  key: Uint8Array,
  sealed: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  assertKey(key);
  if (sealed.length < NONCE_LENGTH + TAG_LENGTH) {
    throw new RelockerCryptoError("decrypt_failed", "The ciphertext is too short.");
  }
  const cryptoKey = await crypto.subtle.importKey("raw", buffer(key), "AES-GCM", false, [
    "decrypt"
  ]);
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: buffer(sealed.subarray(0, NONCE_LENGTH)),
          additionalData: buffer(aad),
          tagLength: TAG_LENGTH * 8
        },
        cryptoKey,
        buffer(sealed.subarray(NONCE_LENGTH))
      )
    );
  } catch {
    throw new RelockerCryptoError("decrypt_failed", "The ciphertext could not be decrypted.");
  }
}
