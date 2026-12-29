export type RelockerCryptoErrorCode =
  /** Input text or bytes are not in the expected encoding or shape. */
  | "invalid_format"
  /** A parameter is outside what this version accepts (KDF cost, IDs, sizes). */
  | "invalid_parameters"
  /** AES-GCM authentication failed: wrong key, wrong associated data, or tampering. */
  | "decrypt_failed"
  /** The ciphertext opened, but its payload breaks the schema or the row it came from. */
  | "invalid_payload"
  /** The item is larger than the biggest padding bucket. */
  | "item_too_large";

export class RelockerCryptoError extends Error {
  readonly code: RelockerCryptoErrorCode;

  constructor(code: RelockerCryptoErrorCode, message: string) {
    super(message);
    this.name = "RelockerCryptoError";
    this.code = code;
  }
}

export function isRelockerCryptoError(
  value: unknown,
  code?: RelockerCryptoErrorCode
): value is RelockerCryptoError {
  return value instanceof RelockerCryptoError && (code === undefined || value.code === code);
}
