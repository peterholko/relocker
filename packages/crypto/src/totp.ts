import { base32Decode, base32Encode } from "./encoding.js";

export const TOTP_PERIOD_SECONDS = 30;
export const TOTP_DIGITS = 6;
/** Codes from one step either side are accepted, for clock drift. */
const DRIFT_STEPS = 1;
const MIN_SEED_BYTES = 16;
const MAX_SEED_BYTES = 64;

export function totpStep(timeMs: number): number {
  return Math.floor(timeMs / 1000 / TOTP_PERIOD_SECONDS);
}

/** Parses an otpauth-style Base32 seed (any case, spaces allowed, no padding). */
export function parseTotpSeed(text: unknown): Uint8Array | null {
  if (typeof text !== "string") {
    return null;
  }
  const compact = text.toUpperCase().replace(/\s+/gu, "").replace(/=+$/u, "");
  try {
    const seed = base32Decode(compact);
    return seed.length >= MIN_SEED_BYTES && seed.length <= MAX_SEED_BYTES ? seed : null;
  } catch {
    return null;
  }
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * Decodes a site's TOTP seed leniently, for stored login items: sites hand
 * out seeds as short as 10 bytes and sometimes with stray trailing bits,
 * which `parseTotpSeed` (for Relocker's own sign-in seed) refuses. Returns
 * null unless it is Base32 of at least 8 bytes.
 */
export function parseSiteTotpSeed(text: string): Uint8Array | null {
  const compact = text.toUpperCase().replace(/[\s=-]/gu, "");
  if (!/^[A-Z2-7]+$/u.test(compact)) {
    return null;
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const character of compact) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
    buffer &= (1 << bits) - 1;
  }
  return bytes.length >= 8 ? Uint8Array.from(bytes) : null;
}

/** RFC 6238 with HMAC-SHA1, 30-second steps and 6 digits, as authenticator apps expect. */
export async function totpCode(seed: Uint8Array, step: number, digits = TOTP_DIGITS): Promise<string> {
  const counter = new Uint8Array(8);
  new DataView(counter.buffer).setBigUint64(0, BigInt(step));
  const key = await crypto.subtle.importKey("raw", seed.slice().buffer, { name: "HMAC", hash: "SHA-1" }, false, [
    "sign"
  ]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter.buffer));
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary =
    ((mac[offset]! & 0x7f) << 24) |
    (mac[offset + 1]! << 16) |
    (mac[offset + 2]! << 8) |
    mac[offset + 3]!;
  return String(binary % 10 ** digits).padStart(digits, "0");
}

/**
 * Returns the step whose code matches, or null. Every candidate step is
 * computed and compared, so timing doesn't reveal which one matched.
 */
export async function matchTotpCode(seed: Uint8Array, code: unknown, timeMs: number): Promise<number | null> {
  if (typeof code !== "string" || !/^\d{6}$/u.test(code)) {
    return null;
  }
  const current = totpStep(timeMs);
  let matched: number | null = null;
  for (let step = current - DRIFT_STEPS; step <= current + DRIFT_STEPS; step += 1) {
    const candidate = await totpCode(seed, step);
    let difference = 0;
    for (let index = 0; index < TOTP_DIGITS; index += 1) {
      difference |= candidate.charCodeAt(index) ^ code.charCodeAt(index);
    }
    if (difference === 0 && matched === null) {
      matched = step;
    }
  }
  return matched;
}

/** An otpauth:// URI for authenticator apps to scan. */
export function totpUri(seed: Uint8Array, input: { issuer: string; account: string }): string {
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.account)}`;
  const params = new URLSearchParams({
    secret: base32Encode(seed),
    issuer: input.issuer,
    algorithm: "SHA1",
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS)
  });
  return `otpauth://totp/${label}?${params}`;
}

/** Seconds left before the current code changes. */
export function totpSecondsRemaining(timeMs: number): number {
  return TOTP_PERIOD_SECONDS - (Math.floor(timeMs / 1000) % TOTP_PERIOD_SECONDS);
}
