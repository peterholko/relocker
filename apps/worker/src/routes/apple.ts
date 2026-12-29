import type { Hono } from "hono";

import { renderMessagePage } from "../device-authorization.js";
import type { AppType, Env } from "../env.js";

const APP_ID = /^[A-Z0-9]{10}\.[A-Za-z0-9.-]{1,155}$/u;

/** `TEAMID.bundle.id` entries from APPLE_APP_IDS; anything malformed is ignored. */
export function appleAppIds(env: Pick<Env, "APPLE_APP_IDS">): string[] {
  return [
    ...new Set(
      (env.APPLE_APP_IDS ?? "")
        .split(",")
        .map((value) => value.trim())
        .filter((value) => APP_ID.test(value))
    )
  ];
}

/**
 * What the Apple apps need from this domain:
 * - the app-site-association file, so iOS and macOS hand the sign-in
 *   callbacks to the apps (ASWebAuthenticationSession's claimed HTTPS
 *   callback), and pair the apps with the domain for credentials;
 * - the callback pages themselves, for a browser that reaches them without
 *   the app. They show nothing from the URL, so the code isn't echoed.
 */
export function registerAppleRoutes(app: Hono<AppType>): void {
  app.get("/.well-known/apple-app-site-association", (c) => {
    const ids = appleAppIds(c.env);
    if (ids.length === 0) {
      return c.json({ error: { code: "NOT_FOUND", message: "No Apple apps are configured." } }, 404);
    }
    return c.json({
      applinks: {
        details: [
          {
            appIDs: ids,
            components: [
              { "/": "/auth/ios/callback", comment: "Device linking for the iPhone app" },
              { "/": "/auth/macos/callback", comment: "Device linking for the Mac app" }
            ]
          }
        ]
      },
      webcredentials: { apps: ids }
    });
  });

  for (const [path, device] of [
    ["/auth/ios/callback", "iPhone"],
    ["/auth/macos/callback", "Mac"]
  ] as const) {
    app.get(path, (c) =>
      c.html(
        renderMessagePage(
          "Return to the Relocker app",
          `This page finishes linking your ${device}. If the Relocker app didn't take over, open it and start linking again from there.`
        )
      )
    );
  }
}
