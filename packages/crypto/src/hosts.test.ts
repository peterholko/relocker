import { readFileSync } from "node:fs";
import { domainToASCII } from "node:url";
import { describe, expect, it } from "vitest";

import { canonicalHost, isPublicSuffix, isSafeDomainRule } from "./hosts.js";
import { KNOWN_SHARED_SUFFIXES, PUBLIC_SUFFIX_RULES } from "./public-suffix-data.js";

describe("Public Suffix List host policy", () => {
  it("keeps the Swift and browser snapshots byte-for-byte identical", () => {
    const browser = readFileSync(new URL("../data/public_suffix_list.dat", import.meta.url));
    const apple = readFileSync(new URL("../../../apps/apple/RelockerKit/Sources/RelockerCore/Resources/public_suffix_list.dat", import.meta.url));
    expect(apple.equals(browser)).toBe(true);
    const supplement = readFileSync(new URL("../data/known_shared_suffixes.txt", import.meta.url));
    const appleSupplement = readFileSync(new URL("../../../apps/apple/RelockerKit/Sources/RelockerCore/Resources/known_shared_suffixes.txt", import.meta.url));
    expect(appleSupplement.equals(supplement)).toBe(true);
  });

  it("keeps the generated browser rules in step with the checked-in sources", () => {
    const source = readFileSync(new URL("../data/public_suffix_list.dat", import.meta.url), "utf8");
    const expected = source.split(/\r?\n/u).map((line) => line.trim().split(/\s/u, 1)[0] ?? "").filter((line) => line && !line.startsWith("//")).map((line) => {
      const marker = line.startsWith("!") ? "!" : line.startsWith("*.") ? "*." : "";
      return `${marker}${domainToASCII(line.slice(marker.length)).toLowerCase()}`;
    });
    expect(PUBLIC_SUFFIX_RULES.split("\n")).toEqual(expected);
    const supplement = readFileSync(new URL("../data/known_shared_suffixes.txt", import.meta.url), "utf8");
    expect(KNOWN_SHARED_SUFFIXES).toEqual(supplement.split(/\r?\n/u).map((line) => line.trim()).filter((line) => line && !line.startsWith("#")));
  });
  it("uses ICANN and PRIVATE suffixes, including ones the old hand list omitted", () => {
    for (const host of ["com", "co.uk", "readthedocs.io", "github.io", "blogspot.com"]) {
      expect(isPublicSuffix(host)).toBe(true);
      expect(isSafeDomainRule(host)).toBe(false);
    }
    expect(isSafeDomainRule("neocities.org")).toBe(false);
    expect(isSafeDomainRule("glitch.me")).toBe(false);
    for (const host of ["example.com", "example.co.uk", "my.readthedocs.io", "me.github.io"]) {
      expect(isPublicSuffix(host)).toBe(false);
      expect(isSafeDomainRule(host)).toBe(true);
    }
  });

  it("applies wildcard and exception rules before permitting a broad match", () => {
    expect(isPublicSuffix("tenant.kawasaki.jp")).toBe(true);
    expect(isSafeDomainRule("tenant.kawasaki.jp")).toBe(false);
    expect(isSafeDomainRule("kawasaki.jp")).toBe(false);
    expect(isSafeDomainRule("amazonaws.com")).toBe(false);
    expect(isPublicSuffix("city.kawasaki.jp")).toBe(false);
    expect(isSafeDomainRule("city.kawasaki.jp")).toBe(true);
    expect(isSafeDomainRule("site.city.kawasaki.jp")).toBe(true);
  });

  it("canonicalizes IDNs and rejects malformed or non-DNS broad hosts", () => {
    expect(canonicalHost("  BÜCHER.Example. ")).toBe("xn--bcher-kva.example");
    expect(isSafeDomainRule("bücher.example")).toBe(true);
    for (const host of ["localhost", "a..com", "example.com/path", "user@example.com", "127.0.0.1", "*.example.com"]) {
      expect(isSafeDomainRule(host)).toBe(false);
    }
  });
});
