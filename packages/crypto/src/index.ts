// Public API of the Relocker crypto core. The `*WithNonce` helpers are
// deliberately not exported: they exist only to reproduce test vectors.
export { RelockerCryptoError, isRelockerCryptoError, type RelockerCryptoErrorCode } from "./errors.js";
export {
  assertUuidV4,
  base64UrlToBytes,
  bytesToBase64Url,
  isUuidV4,
  timingSafeEqual
} from "./encoding.js";
export {
  MIN_MASTER_PASSWORD_LENGTH,
  checkNewMasterPassword,
  type MasterPasswordProblem
} from "./master-password.js";
export {
  formatSecretKey,
  generateSecretKey,
  parseSecretKey
} from "./secret-key.js";
export {
  DEFAULT_KDF_ITERATIONS,
  KDF_ALGORITHM,
  KDF_SALT_LENGTH,
  MAX_KDF_ITERATIONS,
  MIN_KDF_ITERATIONS,
  assertKdfParams,
  authVerifier,
  deriveAccountKeys,
  newKdfParams,
  type AccountKeys,
  type KdfParams
} from "./account-keys.js";
export {
  COLLECTIONS,
  COLLECTION_ITEM_TYPES,
  CORE_COLLECTIONS,
  ITEM_TYPES,
  collectionForType,
  generateCollectionKey,
  isCollection,
  isCoreCollection,
  unwrapCollectionKey,
  wrapCollectionKey,
  writeProof,
  writeVerifier,
  type Collection,
  type CoreCollection,
  type ItemType
} from "./collections.js";
export {
  ITEM_SCHEMA_VERSION,
  MAX_ITEM_PLAINTEXT_BYTES,
  assertItemPayload,
  decryptItem,
  encryptItem,
  paddedLength,
  type ApiKeyPayload,
  type CertificatePayload,
  type HostRule,
  type ItemLocator,
  type ItemPayload,
  type LoginPayload,
  type NotePayload,
  type GithubAppPayload,
  type PasskeyAlgorithm,
  type PasskeyPayload,
  type SshKeyAlgorithm,
  type SshKeyPayload,
  type SshKeyPurpose
} from "./items.js";
export {
  MIN_RSA_BITS,
  encodeSshPublicKey,
  parseSshPublicKey,
  sshFingerprint,
  sshPublicKeyBlob,
  type SshPublicKey,
  type SshPublicKeyMaterial
} from "./ssh.js";
export {
  BACKUP_FORMAT,
  BACKUP_VERSION,
  MAX_BACKUP_BYTES,
  assertBackupCollections,
  backupKdf,
  openBackup,
  openBackupWithMuk,
  parseBackupFile,
  sealBackup,
  type BackupContents,
  type BackupFile,
  type BackupItem
} from "./backup.js";
export {
  DEFAULT_PASSPHRASE_WORDS,
  DEFAULT_PASSWORD_OPTIONS,
  generatePassphrase,
  generatePassword,
  passphraseEntropyBits,
  passwordEntropyBits,
  randomInt,
  type PasswordOptions
} from "./generators.js";
