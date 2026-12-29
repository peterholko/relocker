import { describe, expect, it } from "vitest";

import { clientNetwork } from "../src/throttle.js";
import { bytesToBase64Url } from "@relocker/crypto/encoding";
import { matchTotpCode, parseTotpSeed, totpCode, totpStep } from "@relocker/crypto/totp";
import { itemCiphertext } from "../src/validate.js";

const RFC6238_SEED = new TextEncoder().encode("12345678901234567890");

describe("TOTP", () => {
  // RFC 6238 appendix B (SHA-1), using its 8-digit values.
  it.each([
    [59, "94287082"],
    [1111111109, "07081804"],
    [1111111111, "14050471"],
    [1234567890, "89005924"],
    [2000000000, "69279037"],
    [20000000000, "65353130"]
  ])("matches RFC 6238 at T=%i", async (seconds, expected) => {
    await expect(totpCode(RFC6238_SEED, totpStep(seconds * 1000), 8)).resolves.toBe(expected);
  });

  it("accepts one step of drift either side, and no more", async () => {
    const now = 1_700_000_000_000;
    const step = totpStep(now);
    for (const offset of [-1, 0, 1]) {
      await expect(matchTotpCode(RFC6238_SEED, await totpCode(RFC6238_SEED, step + offset), now)).resolves.toBe(
        step + offset
      );
    }
    for (const offset of [-2, 2]) {
      await expect(matchTotpCode(RFC6238_SEED, await totpCode(RFC6238_SEED, step + offset), now)).resolves.toBeNull();
    }
  });

  it.each([["12345"], ["1234567"], ["12345a"], [123456], [null]])("rejects malformed code %j", async (code) => {
    await expect(matchTotpCode(RFC6238_SEED, code, Date.now())).resolves.toBeNull();
  });

  it("parses otpauth seeds and refuses short or malformed ones", () => {
    expect(parseTotpSeed("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")).toEqual(RFC6238_SEED);
    expect(parseTotpSeed("gezd gnbv gy3t qojq gezd gnbv gy3t qojq")).toEqual(RFC6238_SEED);
    expect(parseTotpSeed("GEZDGNBVGY3TQOJQ")).toBeNull();
    expect(parseTotpSeed("not base32!")).toBeNull();
    expect(parseTotpSeed(42)).toBeNull();
  });
});

describe("throttle networks", () => {
  it.each([
    ["198.51.100.4", "198.51.100.4"],
    ["2001:db8:1:2:3:4:5:6", "2001:0db8:0001:0002::/64"],
    ["2001:db8::1", "2001:0db8:0000:0000::/64"],
    ["2001:DB8:1:2::", "2001:0db8:0001:0002::/64"],
    ["::1", "0000:0000:0000:0000::/64"],
    [undefined, "unknown"],
    // IPv4 inside IPv6, as nginx and HAProxy write it on a dual-stack listener: the IPv4 address.
    ["::ffff:203.0.113.7", "203.0.113.7"],
    ["::FFFF:cb00:7107", "203.0.113.7"],
    // With brackets or a port, as some proxies write X-Forwarded-For.
    ["203.0.113.7:4711", "203.0.113.7"],
    [" 203.0.113.7 ", "203.0.113.7"],
    ["[2001:db8:1:2::9]", "2001:0db8:0001:0002::/64"],
    ["[2001:db8:1:2::9]:443", "2001:0db8:0001:0002::/64"],
    ["[::ffff:203.0.113.7]:443", "203.0.113.7"],
    // Not an address: a unit of its own, never one shared by everything unreadable.
    ["1::2::3", "unparsed:1::2::3"],
    ["fe80::1%en0", "unparsed:fe80::1%en0"]
  ])("%s counts as %s", (ip, expected) => {
    expect(clientNetwork(ip)).toBe(expected);
  });

  it("puts two different IPv4 clients in two units, however they are written", () => {
    const units = ["::ffff:203.0.113.7", "::ffff:198.51.100.23", "203.0.113.8:4711", "198.51.100.24:4711", "nonsense", "other nonsense"].map(clientNetwork);
    expect(new Set(units).size).toBe(units.length);
  });
});

describe("item ciphertext sizes", () => {
  const sealed = (plaintextLength: number) =>
    bytesToBase64Url(new Uint8Array(plaintextLength + 28));

  it.each([512, 1024, 4096, 8192, 262144])("accepts a sealed %i-byte bucket", (length) => {
    expect(itemCiphertext(sealed(length))).toBe(sealed(length));
  });

  it.each([0, 100, 511, 513, 5000])("refuses an unpadded %i-byte plaintext", (length) => {
    expect(() => itemCiphertext(sealed(length))).toThrow();
  });

  it("refuses items over the cap with 413", () => {
    expect(() => itemCiphertext(sealed(262144 + 4096))).toThrow(expect.objectContaining({ status: 413 }));
  });
});
