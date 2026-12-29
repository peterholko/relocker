import { formatSecretKey, generateSecretKey, parseSecretKey } from "@relocker/crypto";
import { describe, expect, it } from "vitest";

import { ORIGIN } from "../../worker/test/support/helpers.js";
import { ApiError } from "../src/lib/api.js";
import { PRINTED_KEY_HINT, describeError, parseKeyText } from "../src/lib/errors.js";
import { nextFor } from "../src/lib/next.js";
import { AgentKeyError, VaultLockedError, WrongCredentialsError } from "../src/lib/vault-client.js";

const safeNext = (next: string) => nextFor(ORIGIN, next);

describe("where the pages go after signing in", () => {
  it("goes on to app routes, and to the device approval page as a full page load", () => {
    expect(safeNext("/generator")).toEqual({ path: "/generator", serverRoute: false });
    expect(safeNext("/new/login?host=example.com")).toEqual({ path: "/new/login?host=example.com", serverRoute: false });
    expect(safeNext("/api/auth/authorize?client=chrome")).toEqual({ path: "/api/auth/authorize?client=chrome", serverRoute: true });
  });

  it("never goes on to a step on the way in, /reauth included, which would leave an unlocked vault behind a code prompt", () => {
    for (const next of ["/reauth", "/unlock", "/login", "/recover", "/setup", "/REAUTH", "/reauth/", "/unlock?next=%2Freauth"]) {
      expect(safeNext(next)).toEqual({ path: "/", serverRoute: false });
    }
  });

  it("stays on this origin, whatever it's handed", () => {
    for (const hostile of [
      "https://evil.example/login",
      "//evil.example",
      "/\\evil.example",
      "/\t/evil.example",
      "/\n/evil.example",
      "/.//evil.example",
      "/..//evil.example",
      "/%2F/evil.example/..//evil.example",
      "javascript:alert(1)",
      "/api/auth/logout",
      "/api/auth/authorize/../logout",
      "/api/export",
      "/reauth?next=%2F%2Fevil.example",
      "/unlock?next=https%3A%2F%2Fevil.example"
    ]) {
      const result = safeNext(hostile);
      expect(new URL(result.path, ORIGIN).origin).toBe(ORIGIN);
      expect(result.path.startsWith("//")).toBe(false);
      expect(result.serverRoute ? result.path.startsWith("/api/auth/authorize") : !result.path.startsWith("/api/")).toBe(true);
    }
  });

  it("passes over /reauth to where it was going, once", () => {
    const approval = "/api/auth/authorize?client=chrome";
    expect(safeNext(`/reauth?next=${encodeURIComponent(approval)}`)).toEqual({ path: approval, serverRoute: true });
    expect(safeNext(`/reauth?next=${encodeURIComponent(`/unlock?next=${encodeURIComponent("/generator")}`)}`)).toEqual({ path: "/", serverRoute: false });
  });
});

describe("error messages", () => {
  it("shows the app's own messages, including warnings about a server that misbehaves", () => {
    const missing = "The server's copy is missing changes this browser has seen. The backup wasn't made; sync and try again.";
    expect(describeError(new Error(missing))).toBe(missing);
    expect(describeError(new Error("That master password and Secret Key don't open this backup."))).toBe(
      "That master password and Secret Key don't open this backup."
    );
    expect(describeError(new WrongCredentialsError())).toBe("That master password or Secret Key is wrong.");
    expect(describeError(new AgentKeyError())).toMatch(/^The Mac service's keys/u);
    expect(describeError(new VaultLockedError())).toMatch(/^The vault locked/u);
    expect(describeError(new ApiError(409, "VERSION_CONFLICT", "x"))).toMatch(/changed on another device/u);
  });

  it("says how to type a Secret Key that was refused, as one pasted with look-alike spaces is", async () => {
    const key = await formatSecretKey(generateSecretKey());
    // A non-breaking space and a typographic hyphen, as a copy from a document can hold.
    const pasted = key.replace("-", "‐").replace(/-/u, " ");
    const refused = await parseKeyText(parseSecretKey, pasted).catch((error: unknown) => error);
    expect(describeError(refused)).toBe(`That is not a valid Secret Key. ${PRINTED_KEY_HINT}`);
    expect(await parseKeyText(parseSecretKey, key)).toHaveLength(32);
  });

  it("keeps the general line for what the browser throws", () => {
    expect(describeError(new TypeError("Failed to fetch"))).toBe("Something went wrong. Try again.");
    expect(describeError(new DOMException("The operation failed for an operation-specific reason", "OperationError"))).toBe(
      "Something went wrong. Try again."
    );
    expect(describeError("a string")).toBe("Something went wrong. Try again.");
  });
});
