import { describe, expect, it } from "vitest";

import { linkPayload } from "../src/lib/link-code.js";

// The same example is parsed in apps/apple/RelockerKit/Sources/RelockerChecks/UnitChecks.swift.
const CODE = `${"Q".repeat(20)}_-${"z".repeat(21)}`;
const VERIFIER = `${"v".repeat(40)}~._`;
const SECRET_KEY = "RLSK-6I6UY-6JWNC-FTDAP-NRMOD-II43Q-XBJXG-QOLZU-KKOZB-KTWB7-XMNXT-J654T-LQA";

describe("the iPhone link code", () => {
  it("writes the origin, code, verifier and Secret Key as the iPhone app reads them", () => {
    expect(linkPayload("https://relocker.example", CODE, VERIFIER, SECRET_KEY)).toBe(
      "relocker-link:1?o=https%3A%2F%2Frelocker.example" +
        "&c=QQQQQQQQQQQQQQQQQQQQ_-zzzzzzzzzzzzzzzzzzzzz" +
        "&v=vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv%7E._" +
        `&k=${SECRET_KEY}`
    );
  });

  it("leaves the Secret Key out when it isn't included", () => {
    expect(linkPayload("https://relocker.example", CODE, VERIFIER, null)).not.toContain("&k=");
  });
});
