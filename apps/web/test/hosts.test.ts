import { describe, expect, it } from "vitest";

import { isSharedSuffix } from "../src/lib/hosts.js";

describe("website rules the extension must suppress", () => {
  it("marks public and private suffixes, including wildcards", () => {
    for (const host of ["co.uk", "github.io", "readthedocs.io", "tenant.kawasaki.jp", "neocities.org", "glitch.me", "localhost", "com"]) {
      expect(isSharedSuffix(host)).toBe(true);
    }
    for (const host of ["example.co.uk", "me.github.io", "city.kawasaki.jp", "example.com"]) {
      expect(isSharedSuffix(host)).toBe(false);
    }
  });

});
