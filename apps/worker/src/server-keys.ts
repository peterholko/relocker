import { base64UrlToBytes, bytesToBase64Url, utf8 } from "@relocker/crypto/encoding";
import { aesGcmOpen, aesGcmSeal, hkdfSha256 } from "@relocker/crypto/primitives";

import type { Env } from "./env.js";

const EMPTY = new Uint8Array(0);

interface ServerKeys {
  totpSeedKey: Uint8Array;
  throttleKey: CryptoKey;
}

let cached: { material: string; keys: Promise<ServerKeys> } | null = null;

function decodeServerKey(material: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = Uint8Array.from(atob(material.trim()), (character) => character.charCodeAt(0));
  } catch {
    throw new Error("SERVER_KEY_B64 is not valid base64.");
  }
  if (bytes.length !== 32) {
    throw new Error("SERVER_KEY_B64 must decode to 32 bytes.");
  }
  return bytes;
}

async function deriveServerKeys(material: string): Promise<ServerKeys> {
  const root = decodeServerKey(material);
  const totpSeedKey = await hkdfSha256(root, EMPTY, utf8("relocker/server/v1/totp-seed"));
  const throttleBytes = await hkdfSha256(root, EMPTY, utf8("relocker/server/v1/throttle"));
  const throttleKey = await crypto.subtle.importKey(
    "raw",
    throttleBytes.slice().buffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return { totpSeedKey, throttleKey };
}

/** One derivation per isolate and key value; a rotated secret is picked up on the next request. */
function serverKeys(env: Env): Promise<ServerKeys> {
  if (!cached || cached.material !== env.SERVER_KEY_B64) {
    cached = { material: env.SERVER_KEY_B64, keys: deriveServerKeys(env.SERVER_KEY_B64) };
  }
  return cached.keys;
}

function totpSeedAad(accountId: string): Uint8Array {
  return utf8(`relocker/server/v1/totp-seed/${accountId}`);
}

export async function sealTotpSeed(env: Env, accountId: string, seed: Uint8Array): Promise<string> {
  const { totpSeedKey } = await serverKeys(env);
  return bytesToBase64Url(await aesGcmSeal(totpSeedKey, seed, totpSeedAad(accountId)));
}

export async function openTotpSeed(env: Env, accountId: string, sealed: string): Promise<Uint8Array> {
  const { totpSeedKey } = await serverKeys(env);
  return aesGcmOpen(totpSeedKey, base64UrlToBytes(sealed), totpSeedAad(accountId));
}

/** A keyed hash, so throttle rows can't be reversed into IP addresses. */
export async function throttleBucket(env: Env, label: string): Promise<string> {
  const { throttleKey } = await serverKeys(env);
  return bytesToBase64Url(
    new Uint8Array(await crypto.subtle.sign("HMAC", throttleKey, utf8(label).slice().buffer))
  );
}
