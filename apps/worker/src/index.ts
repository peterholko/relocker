import { Hono } from "hono";

import { pruneExpired } from "./audit.js";
import { authMiddleware, originMiddleware } from "./auth.js";
import { isProduction, type AppType, type Env } from "./env.js";
import { ApiError, errorResponse, securityHeaders } from "./http.js";
import { networkAllowed } from "./networks.js";
import { registerAppleRoutes } from "./routes/apple.js";
import { registerAuditRoutes } from "./routes/audit.js";
import { registerBackupRoutes } from "./routes/backup.js";
import { registerAuthRoutes } from "./routes/auth.js";
import { registerDeviceRoutes } from "./routes/devices.js";
import { registerLeaseRelayRoutes } from "./routes/lease-relay.js";
import { registerVaultRoutes } from "./routes/vault.js";

const app = new Hono<AppType>();

// Runs after every handler, including error responses.
app.use("*", async (c, next) => {
  await next();
  const response = new Response(c.res.body, c.res);
  securityHeaders(response.headers, {
    production: isProduction(c.env),
    // Only the device-approval page sets this: the one callback origin its form may land on.
    formActionSources: c.get("formActionOrigins") ?? [],
    // Only the device-approval page sets form-action origins, and only it has a form.
    hasForm: c.get("formActionOrigins") !== undefined
  });
  if (c.req.path.startsWith("/api/") || c.req.path.startsWith("/auth/")) {
    response.headers.set("Cache-Control", "no-store");
  }
  // Cloudflare's edge rewrites HTML for some zone features, such as injecting
  // the Web Analytics script, unless the response forbids it. The CSP would
  // block such a script anyway; this keeps the pages exactly as written.
  if (response.headers.get("content-type")?.startsWith("text/html")) {
    const cache = response.headers.get("Cache-Control") ?? "";
    if (!/\bno-transform\b/u.test(cache)) {
      response.headers.set("Cache-Control", cache ? `${cache}, no-transform` : "no-transform");
    }
  }
  c.res = response;
});

/**
 * Paths a vault kept to its own network still answers from anywhere, for GET and HEAD only:
 * - the app-site-association file, which Apple's servers fetch from their own addresses so the
 *   iPhone and Mac apps can be handed the sign-in callback. It lists app IDs and nothing else.
 * - the health check. It says only that the server is up, which the refusal itself says as well.
 */
const OPEN_TO_EVERY_NETWORK = new Set(["/.well-known/apple-app-site-association", "/api/health"]);

// A vault kept to its own network answers nobody else, whatever they ask for. This runs before
// anything else, the redirect to HTTPS included, so an outsider learns nothing from it.
app.use("*", async (c, next) => {
  const open = OPEN_TO_EVERY_NETWORK.has(c.req.path) && (c.req.method === "GET" || c.req.method === "HEAD");
  if (!open && !networkAllowed(c.req.raw.headers, c.env)) {
    const refusal = new ApiError(403, "NETWORK_NOT_ALLOWED", "This vault answers only on its own network.");
    if (c.req.path.startsWith("/api/")) {
      return errorResponse(refusal);
    }
    return new Response(`${refusal.message}\n`, { status: 403, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
  }
  await next();
});

app.use("*", async (c, next) => {
  const url = new URL(c.req.url);
  if (isProduction(c.env) && url.protocol !== "https:") {
    // Built from APP_ORIGIN with the path set, not resolved against it: a path like
    // `//evil.example` would otherwise be read as another host.
    const target = new URL(c.env.APP_ORIGIN);
    target.pathname = url.pathname;
    target.search = url.search;
    return c.redirect(target.toString(), 308);
  }
  await next();
});

// Before the session and token checks, so the health check never reads the database or a
// credential, from whatever network it comes.
app.get("/api/health", (c) => c.json({ ok: true }));

app.use("/api/*", originMiddleware);
app.use("/api/*", authMiddleware);
registerAuthRoutes(app);
registerVaultRoutes(app);
registerDeviceRoutes(app);
registerAuditRoutes(app);
registerAppleRoutes(app);
registerBackupRoutes(app);
registerLeaseRelayRoutes(app);

// Anything that isn't an API route is the web app. HTML is revalidated on
// every load so a deploy (and its CSP) takes effect at once; hashed assets
// keep the caching the assets layer gives them.
app.notFound(async (c) => {
  if (c.req.path.startsWith("/api/") || !c.env.ASSETS) {
    return errorResponse(new ApiError(404, "NOT_FOUND", "Not found."));
  }
  if (c.req.method !== "GET" && c.req.method !== "HEAD") {
    return errorResponse(new ApiError(405, "METHOD_NOT_ALLOWED", "Not allowed."));
  }
  const asset = await c.env.ASSETS.fetch(c.req.raw);
  if (!asset.headers.get("content-type")?.startsWith("text/html")) {
    return asset;
  }
  const page = new Response(asset.body, asset);
  // no-transform is set here as well as in the middleware: when the middleware
  // replaces c.res, Hono copies this response's own headers over its changes.
  page.headers.set("Cache-Control", "no-cache, no-transform");
  return page;
});

app.onError((error, c) => {
  if (error instanceof ApiError) {
    return errorResponse(error);
  }
  // Log the route pattern and error class only: never bodies, query strings
  // or messages that might echo request data.
  console.error(JSON.stringify({ event: "unhandled_error", route: c.req.routePath, name: error.name }));
  return errorResponse(new ApiError(500, "INTERNAL_ERROR", "Something went wrong."));
});

const worker = {
  fetch: app.fetch.bind(app),
  async scheduled(_controller: { scheduledTime: number; cron: string }, env: Env): Promise<void> {
    await pruneExpired(env);
  }
};

export { app };
export default worker;
