// The `@relocker/crypto/primitives` entry point: primitives.ts without
// `aesGcmSealWithNonce`, which only the package's own test vectors may use
// (reusing a nonce under one key breaks AES-GCM).
export {
  KEY_LENGTH,
  NONCE_LENGTH,
  TAG_LENGTH,
  aesGcmOpen,
  aesGcmSeal,
  hkdfSha256,
  pbkdf2Sha256,
  sha256
} from "./primitives.js";
