import { describe, expect, it } from "vitest";

import { EFF_LARGE_WORDLIST } from "./eff-large-wordlist.js";
import {
  DEFAULT_PASSWORD_OPTIONS,
  generatePassphrase,
  generatePassword,
  passphraseEntropyBits,
  passwordEntropyBits,
  randomInt
} from "./generators.js";
import { checkNewMasterPassword } from "./master-password.js";
import { totpSecondsRemaining, totpUri } from "./totp.js";

describe("randomInt", () => {
  it("stays in range and reaches every value", () => {
    const seen = new Set<number>();
    for (let index = 0; index < 2000; index += 1) {
      const value = randomInt(7);
      expect(value).toBeGreaterThanOrEqual(0);
      expect(value).toBeLessThan(7);
      seen.add(value);
    }
    expect(seen.size).toBe(7);
  });

  it("is roughly uniform", () => {
    const counts = new Array<number>(10).fill(0);
    for (let index = 0; index < 50_000; index += 1) {
      counts[randomInt(10)]! += 1;
    }
    // 5,000 expected per bucket; 5 standard deviations is about ±335.
    for (const count of counts) {
      expect(Math.abs(count - 5000)).toBeLessThan(400);
    }
  });
});

describe("passwords", () => {
  it("includes every chosen class and only allowed characters", () => {
    for (let run = 0; run < 200; run += 1) {
      const password = generatePassword({ ...DEFAULT_PASSWORD_OPTIONS, length: 12 });
      expect(password).toHaveLength(12);
      expect(password).toMatch(/[a-z]/u);
      expect(password).toMatch(/[A-Z]/u);
      expect(password).toMatch(/[0-9]/u);
      expect(password).toMatch(/[^A-Za-z0-9]/u);
      expect(password).not.toMatch(/[Il1O0]/u);
    }
  });

  it("uses only the symbols nearly every site accepts, and all of them", () => {
    const symbols = new Set<string>();
    for (let run = 0; run < 100; run += 1) {
      for (const character of generatePassword({ ...DEFAULT_PASSWORD_OPTIONS, length: 128 })) {
        if (!/[A-Za-z0-9]/u.test(character)) symbols.add(character);
      }
    }
    expect([...symbols].sort()).toEqual([..."!@#$%^&*-_+=?.~"].sort());
  });

  it("honors a digits-only choice and refuses impossible ones", () => {
    expect(generatePassword({ ...DEFAULT_PASSWORD_OPTIONS, lowercase: false, uppercase: false, symbols: false, length: 10 })).toMatch(
      /^[2-9]{10}$/u
    );
    expect(() =>
      generatePassword({ ...DEFAULT_PASSWORD_OPTIONS, lowercase: false, uppercase: false, digits: false, symbols: false })
    ).toThrow();
    expect(() => generatePassword({ ...DEFAULT_PASSWORD_OPTIONS, length: 4 })).toThrow();
  });

  it("reports entropy", () => {
    expect(passwordEntropyBits(DEFAULT_PASSWORD_OPTIONS)).toBeGreaterThan(140);
  });
});

describe("passphrases", () => {
  it("uses the complete EFF large wordlist", () => {
    expect(EFF_LARGE_WORDLIST).toHaveLength(7776);
    expect(new Set(EFF_LARGE_WORDLIST).size).toBe(7776);
    expect(EFF_LARGE_WORDLIST[0]).toBe("abacus");
    expect(EFF_LARGE_WORDLIST[7775]).toBe("zoom");
  });

  it("makes six-word passphrases that pass the master password policy", () => {
    for (let run = 0; run < 100; run += 1) {
      const passphrase = generatePassphrase();
      expect(passphrase.split(" ")).toHaveLength(6);
      expect(checkNewMasterPassword(passphrase)).toBeNull();
    }
    expect(passphraseEntropyBits(6)).toBeCloseTo(77.5, 1);
  });
});

describe("TOTP helpers", () => {
  it("builds an otpauth URI authenticator apps accept", () => {
    const uri = new URL(totpUri(new TextEncoder().encode("12345678901234567890"), { issuer: "Relocker", account: "owner" }));
    expect(uri.protocol).toBe("otpauth:");
    expect(uri.searchParams.get("secret")).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    expect(uri.searchParams.get("issuer")).toBe("Relocker");
    expect(uri.searchParams.get("period")).toBe("30");
  });

  it("counts down within a step", () => {
    expect(totpSecondsRemaining(0)).toBe(30);
    expect(totpSecondsRemaining(29_000)).toBe(1);
    expect(totpSecondsRemaining(30_000)).toBe(30);
  });
});
