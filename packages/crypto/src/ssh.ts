import { concatBytes, utf8 } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";
import type { SshKeyAlgorithm } from "./items.js";
import { sha256 } from "./primitives.js";

// OpenSSH public keys (RFC 4253 §6.6, RFC 5656 §3.1, RFC 8709 §4): the
// "wire blob" is a sequence of length-prefixed strings and mpints. The
// authorized_keys form is `type base64(blob) comment`, and the fingerprint
// is `SHA256:` plus unpadded base64 of SHA-256(blob), as `ssh-keygen -l`
// prints it.

/** The smallest and largest RSA keys Relocker takes, in bits. */
export const MIN_RSA_BITS = 3072;
export const MAX_RSA_BITS = 16_384;
const MAX_RSA_EXPONENT_BITS = 64;

// NIST FIPS 186-4 prime curves (y^2 = x^3 - 3x + b mod p, cofactor h = 1).
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const P384_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn;
const P384_B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn;

const KEY_TYPES: Record<SshKeyAlgorithm, string> = {
  "ecdsa-p256": "ecdsa-sha2-nistp256",
  "ecdsa-p384": "ecdsa-sha2-nistp384",
  ed25519: "ssh-ed25519",
  rsa: "ssh-rsa"
};

export type SshPublicKeyMaterial =
  | { algorithm: "ed25519"; publicKey: Uint8Array }
  | { algorithm: "ecdsa-p256"; publicKey: Uint8Array }
  | { algorithm: "ecdsa-p384"; publicKey: Uint8Array }
  | { algorithm: "rsa"; modulus: Uint8Array; exponent: Uint8Array };

export interface SshPublicKey {
  algorithm: SshKeyAlgorithm;
  /** The wire blob. */
  blob: Uint8Array;
  /** `type base64 [comment]`, one authorized_keys line. */
  line: string;
  fingerprint: string;
  comment: string;
}

function sshString(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
}

function withoutLeadingZeros(unsigned: Uint8Array): Uint8Array {
  let start = 0;
  while (start < unsigned.length && unsigned[start] === 0) {
    start += 1;
  }
  return unsigned.subarray(start);
}

/** The size of an unsigned big integer in bits, whatever zero bytes lead it. */
function bitLength(unsigned: Uint8Array): number {
  const trimmed = withoutLeadingZeros(unsigned);
  return trimmed.length === 0 ? 0 : trimmed.length * 8 - Math.clz32(trimmed[0]!) + 24;
}

/** An unsigned big integer as an SSH mpint: no leading zeros, plus one zero byte if the top bit is set. */
function sshMpint(unsigned: Uint8Array): Uint8Array {
  const trimmed = withoutLeadingZeros(unsigned);
  const body = trimmed.length > 0 && trimmed[0]! & 0x80 ? concatBytes(new Uint8Array([0]), trimmed) : trimmed;
  return sshString(body);
}

function standardBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function invalid(message: string): RelockerCryptoError {
  return new RelockerCryptoError("invalid_format", message);
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

function assertPointOnCurve(publicKey: Uint8Array, coordBytes: number, p: bigint, b: bigint, name: string): void {
  if (publicKey.length !== 1 + coordBytes * 2 || publicKey[0] !== 0x04) {
    throw invalid(`A ${name} public key is a ${1 + coordBytes * 2}-byte uncompressed point.`);
  }
  const x = bytesToBigInt(publicKey.subarray(1, 1 + coordBytes));
  const y = bytesToBigInt(publicKey.subarray(1 + coordBytes));
  if (x >= p || y >= p) {
    throw invalid(`The ${name} public key coordinates are out of range.`);
  }
  const lhs = (y * y) % p;
  const x3 = (((x * x) % p) * x) % p;
  const rhs = (((x3 - 3n * x + b) % p) + p) % p;
  if (lhs !== rhs) {
    throw invalid(`The ${name} public key is not on the curve.`);
  }
}

export function sshPublicKeyBlob(material: SshPublicKeyMaterial): Uint8Array {
  switch (material.algorithm) {
    case "ed25519":
      if (material.publicKey.length !== 32) {
        throw invalid("An Ed25519 public key is 32 bytes.");
      }
      return concatBytes(sshString(utf8(KEY_TYPES.ed25519)), sshString(material.publicKey));
    case "ecdsa-p256":
      assertPointOnCurve(material.publicKey, 32, P256_P, P256_B, "P-256");
      return concatBytes(
        sshString(utf8(KEY_TYPES["ecdsa-p256"])),
        sshString(utf8("nistp256")),
        sshString(material.publicKey)
      );
    case "ecdsa-p384":
      assertPointOnCurve(material.publicKey, 48, P384_P, P384_B, "P-384");
      return concatBytes(
        sshString(utf8(KEY_TYPES["ecdsa-p384"])),
        sshString(utf8("nistp384")),
        sshString(material.publicKey)
      );
    case "rsa": {
      const modulus = withoutLeadingZeros(material.modulus);
      const exponent = withoutLeadingZeros(material.exponent);
      const modulusBits = bitLength(modulus);
      // Counted in bits, so zero bytes in front of a smaller modulus don't pass for size.
      if (modulusBits < MIN_RSA_BITS) {
        throw invalid(`RSA keys must be at least ${MIN_RSA_BITS} bits.`);
      }
      if (modulusBits > MAX_RSA_BITS) {
        throw invalid(`RSA keys must be at most ${MAX_RSA_BITS} bits.`);
      }
      if ((modulus[modulus.length - 1]! & 1) === 0) {
        throw invalid("RSA modulus must be odd.");
      }
      const exponentBits = bitLength(exponent);
      if (exponentBits === 0 || exponentBits > MAX_RSA_EXPONENT_BITS) {
        throw invalid("RSA public exponent must be between 3 and 64 bits.");
      }
      const exponentValue = bytesToBigInt(exponent);
      if (exponentValue < 3n || (exponentValue & 1n) === 0n) {
        throw invalid("RSA public exponent must be an odd integer at least 3.");
      }
      return concatBytes(sshString(utf8(KEY_TYPES.rsa)), sshMpint(exponent), sshMpint(modulus));
    }
  }
}

export async function sshFingerprint(blob: Uint8Array): Promise<string> {
  return `SHA256:${standardBase64(await sha256(blob)).replace(/=+$/u, "")}`;
}

function cleanComment(comment: string): string {
  return comment.replace(/[\p{Cc}]/gu, " ").replace(/\s+/gu, " ").trim();
}

export async function encodeSshPublicKey(material: SshPublicKeyMaterial, comment = ""): Promise<SshPublicKey> {
  const blob = sshPublicKeyBlob(material);
  const cleaned = cleanComment(comment);
  const base = `${KEY_TYPES[material.algorithm]} ${standardBase64(blob)}`;
  return {
    algorithm: material.algorithm,
    blob,
    line: cleaned ? `${base} ${cleaned}` : base,
    fingerprint: await sshFingerprint(blob),
    comment: cleaned
  };
}

class Reader {
  private offset = 0;
  constructor(private readonly bytes: Uint8Array) {}

  string(): Uint8Array {
    if (this.offset + 4 > this.bytes.length) {
      throw invalid("Truncated SSH public key.");
    }
    const length = new DataView(this.bytes.buffer, this.bytes.byteOffset + this.offset, 4).getUint32(0);
    this.offset += 4;
    if (this.offset + length > this.bytes.length) {
      throw invalid("Truncated SSH public key.");
    }
    const value = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  done(): boolean {
    return this.offset === this.bytes.length;
  }
}

/** Parses one authorized_keys line of a supported type and checks the blob matches its declared type. */
export async function parseSshPublicKey(line: string): Promise<SshPublicKey> {
  const match = /^([^ \t\r\n]+)[ \t]+([A-Za-z0-9+/]+={0,2})(?:[ \t]+([^\r\n]*))?$/u.exec(line.trim());
  if (!match) {
    throw invalid("That isn't an SSH public key line.");
  }
  const [, type, base64, comment = ""] = match;
  const algorithm = (Object.keys(KEY_TYPES) as SshKeyAlgorithm[]).find((name) => KEY_TYPES[name] === type);
  if (!algorithm) {
    throw invalid("Unsupported SSH key type.");
  }
  let blob: Uint8Array;
  try {
    blob = Uint8Array.from(atob(base64!), (character) => character.charCodeAt(0));
  } catch {
    throw invalid("The SSH public key isn't valid base64.");
  }
  const reader = new Reader(blob);
  const declared = new TextDecoder().decode(reader.string());
  if (declared !== type) {
    throw invalid("The SSH public key's blob doesn't match its type.");
  }
  let material: SshPublicKeyMaterial;
  if (algorithm === "ed25519") {
    material = { algorithm, publicKey: reader.string() };
  } else if (algorithm === "ecdsa-p256" || algorithm === "ecdsa-p384") {
    const curve = algorithm === "ecdsa-p256" ? "nistp256" : "nistp384";
    if (new TextDecoder().decode(reader.string()) !== curve) {
      throw invalid("The ECDSA key's curve doesn't match its type.");
    }
    material = { algorithm, publicKey: reader.string() };
  } else {
    const exponent = reader.string();
    const modulus = reader.string();
    material = { algorithm, exponent, modulus };
  }
  if (!reader.done()) {
    throw invalid("The SSH public key has trailing data.");
  }
  const encoded = await encodeSshPublicKey(material, comment);
  if (standardBase64(encoded.blob) !== base64) {
    throw invalid("The SSH public key isn't in canonical form.");
  }
  return encoded;
}
