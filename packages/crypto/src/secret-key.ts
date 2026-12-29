import { base32Decode, base32Encode, concatBytes, randomBytes, timingSafeEqual, utf8 } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";
import { KEY_LENGTH, sha256 } from "./primitives.js";

const CHECKSUM_LENGTH = 4;
const GROUP_LENGTH = 5;
/** Base32 length of 32 key bytes plus 4 checksum bytes. */
const ENCODED_LENGTH = Math.ceil(((KEY_LENGTH + CHECKSUM_LENGTH) * 8) / 5);

/**
 * A 256-bit key written as `PREFIX-` plus Base32 of `key || checksum`, in
 * groups of five. The checksum is domain-separated by `checksumLabel`, so a
 * key of one kind never validates as another, even with its prefix retyped.
 */
interface PrintableKeyFormat {
  prefix: string;
  checksumLabel: string;
  name: string;
}

export const SECRET_KEY_FORMAT: PrintableKeyFormat = {
  prefix: "RLSK",
  checksumLabel: "relocker/secret-key/v1",
  name: "Secret Key"
};

async function checksum(format: PrintableKeyFormat, key: Uint8Array): Promise<Uint8Array> {
  return (await sha256(concatBytes(utf8(format.checksumLabel), key))).slice(0, CHECKSUM_LENGTH);
}

async function formatPrintableKey(format: PrintableKeyFormat, key: Uint8Array): Promise<string> {
  if (key.length !== KEY_LENGTH) {
    throw new RelockerCryptoError("invalid_parameters", `A ${format.name} is ${KEY_LENGTH} bytes.`);
  }
  const encoded = base32Encode(concatBytes(key, await checksum(format, key)));
  const groups: string[] = [];
  for (let index = 0; index < encoded.length; index += GROUP_LENGTH) {
    groups.push(encoded.slice(index, index + GROUP_LENGTH));
  }
  return `${format.prefix}-${groups.join("-")}`;
}

async function parsePrintableKey(format: PrintableKeyFormat, text: string): Promise<Uint8Array> {
  const invalid = () =>
    new RelockerCryptoError("invalid_format", `That is not a valid ${format.name}.`);
  // ASCII only, like the Swift parser. Unicode spaces and case mapping (a
  // leading U+FEFF, ſ uppercasing to S) would otherwise let each side accept
  // spellings the other refuses.
  if (/[^\u0000-\u007f]/u.test(text)) {
    throw invalid();
  }
  const compact = text.toUpperCase().replace(/[\s-]/gu, "");
  if (!compact.startsWith(format.prefix)) {
    throw invalid();
  }
  const body = compact.slice(format.prefix.length);
  if (body.length !== ENCODED_LENGTH) {
    throw invalid();
  }
  let decoded: Uint8Array;
  try {
    decoded = base32Decode(body);
  } catch {
    throw invalid();
  }
  if (decoded.length !== KEY_LENGTH + CHECKSUM_LENGTH) {
    throw invalid();
  }
  const key = decoded.slice(0, KEY_LENGTH);
  if (!timingSafeEqual(decoded.slice(KEY_LENGTH), await checksum(format, key))) {
    throw invalid();
  }
  return key;
}

export function generateSecretKey(): Uint8Array {
  return randomBytes(KEY_LENGTH);
}

export function formatSecretKey(secretKey: Uint8Array): Promise<string> {
  return formatPrintableKey(SECRET_KEY_FORMAT, secretKey);
}

/** Accepts any case, spaces and hyphens, in ASCII only; rejects a wrong prefix, length or checksum. */
export function parseSecretKey(text: string): Promise<Uint8Array> {
  return parsePrintableKey(SECRET_KEY_FORMAT, text);
}
