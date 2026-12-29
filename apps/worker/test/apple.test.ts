import { describe, expect, it } from "vitest";

import { TestClient, createContext } from "./harness.js";

describe("Apple app association", () => {
  it("lists the configured apps for the callbacks and credentials, ignoring malformed IDs", async () => {
    const ctx = await createContext({ APPLE_APP_IDS: "ABCDE12345.dev.relocker.ios, ABCDE12345.dev.relocker.macos,not-an-id,ABCDE12345.dev.relocker.ios" });
    const response = await new TestClient(ctx.env).get("/.well-known/apple-app-site-association", { origin: null });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toMatch(/^application\/json/u);
    const body = await response.json<any>();
    const ids = ["ABCDE12345.dev.relocker.ios", "ABCDE12345.dev.relocker.macos"];
    expect(body.applinks.details).toEqual([
      {
        appIDs: ids,
        components: [
          { "/": "/auth/ios/callback", comment: "Device linking for the iPhone app" },
          { "/": "/auth/macos/callback", comment: "Device linking for the Mac app" }
        ]
      }
    ]);
    expect(body.webcredentials).toEqual({ apps: ids });
  });

  it("isn't served until apps are configured", async () => {
    const response = await new TestClient((await createContext()).env).get("/.well-known/apple-app-site-association", { origin: null });
    expect(response.status).toBe(404);
  });

  it("shows a plain page at the callbacks, without echoing the code", async () => {
    const ctx = await createContext();
    for (const path of ["/auth/ios/callback", "/auth/macos/callback"]) {
      const response = await new TestClient(ctx.env).get(`${path}?code=SECRETCODE&state=STATE`, { origin: null });
      expect(response.status).toBe(200);
      const html = await response.text();
      expect(html).toContain("Return to the Relocker app");
      expect(html).not.toContain("SECRETCODE");
      expect(response.headers.get("cache-control")).toBe("no-store, no-transform");
      expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    }
  });
});
