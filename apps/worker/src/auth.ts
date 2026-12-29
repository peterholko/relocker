import { macServiceEnabled } from "./device-authorization.js";
import { CORE_COLLECTIONS, type Collection } from "@relocker/crypto";
import { bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";

import { appOrigin, type AuthContext, type ClientType, type DeviceClientType, type Env } from "./env.js";
import { ApiError, type AppContext } from "./http.js";
import type { Statement } from "./store.js";
import { addDays, addHours, addMinutes, nowIso } from "./time.js";

/** Sent as `__Host-relocker_session`: Secure, path=/, no Domain. */
export const SESSION_COOKIE = "relocker_session";
export const SESSION_ABSOLUTE_HOURS = 12;
export const SESSION_IDLE_MINUTES = 30;
export const FRESH_TOTP_MINUTES = 10;
/** Last-used timestamps are written at most this often, to spare D1 a write per request. */
const TOUCH_INTERVAL_MS = 60_000;
const DEVICE_TOKEN_PREFIX = "rlkd_";

export const DEVICE_TOKEN_DAYS: Record<DeviceClientType, number> = {
  chrome: 30,
  ios: 90,
  macos: 90,
  agent: 90
};

/**
 * Device types whose token renews on use: the Mac service (docs/ssh-and-agent-credentials.md, "The
 * agent's token") and the iPhone. Linking an iPhone again ends its key for approving leases, so a
 * link in use shouldn't run out.
 */
const SLIDING_TOKEN_CLIENTS: ReadonlySet<DeviceClientType> = new Set(["agent", "ios"]);

const CORE: readonly Collection[] = CORE_COLLECTIONS;

/**
 * Which collections' keys and ciphertext each client may receive. The web
 * app never receives `agent`, except through the credentials-change flow.
 */
export const READABLE_COLLECTIONS: Record<ClientType, readonly Collection[]> = {
  web: CORE,
  chrome: ["logins"],
  ios: ["logins", "passkeys"],
  macos: ["logins", "passkeys"],
  agent: ["agent"]
};

/** Which collections each client may create and update items in. */
export const WRITABLE_COLLECTIONS: Record<ClientType, readonly Collection[]> = {
  web: CORE,
  chrome: [],
  ios: ["logins", "passkeys"],
  macos: ["logins", "passkeys"],
  agent: ["agent"]
};

/**
 * Which collections each client may delete items in. The web app needs a
 * fresh TOTP as well; the agent isn't a web session, so the write proof is
 * its gate.
 */
export const DELETABLE_COLLECTIONS: Record<ClientType, readonly Collection[]> = {
  web: CORE,
  chrome: [],
  ios: [],
  macos: [],
  agent: ["agent"]
};

/** Why a bearer token didn't resolve to a live device. Unknown is never treated as revoked. */
export type BearerFailure = "malformed" | "unknown" | "expired" | "revoked" | "service-off";

export async function hashToken(token: string): Promise<string> {
  return bytesToBase64Url(await sha256(utf8(token)));
}

export function newSessionToken(): string {
  return bytesToBase64Url(randomBytes(32));
}

export function newDeviceToken(): string {
  return `${DEVICE_TOKEN_PREFIX}${bytesToBase64Url(randomBytes(32))}`;
}

interface SessionRow {
  id: string;
  account_id: string;
  expires_at: string;
  last_used_at: string;
  totp_verified_at: string | null;
}

interface DeviceRow {
  id: string;
  account_id: string;
  client_type: DeviceClientType;
  last_used_at: string | null;
  expires_at: string;
  revoked_at: string | null;
}

function cookieOptions(expires?: Date) {
  return {
    httpOnly: true,
    secure: true,
    sameSite: "Lax" as const,
    path: "/",
    prefix: "host" as const,
    ...(expires ? { expires } : {})
  };
}

export async function createWebSession(
  c: AppContext,
  accountId: string,
  options: {
    totpVerified: boolean;
    /** A login or recovery may finish only against the credentials it verified. */
    verifiedCredentials?: { keysetId: string; keysetVersion: number; totpSeedCiphertext: string };
  }
): Promise<{ id: string; expiresAt: string }> {
  const createdAt = nowIso();
  const token = newSessionToken();
  const id = crypto.randomUUID();
  const expiresAt = addHours(createdAt, SESSION_ABSOLUTE_HOURS);
  const values = [
    id,
    accountId,
    await hashToken(token),
    (c.req.header("user-agent") ?? "").slice(0, 300) || null,
    createdAt,
    expiresAt,
    createdAt,
    options.totpVerified ? createdAt : null
  ];
  if (options.verifiedCredentials) {
    const verified = options.verifiedCredentials;
    const inserted = await c.env.DB.prepare(
      `INSERT INTO web_sessions (id, account_id, token_hash, user_agent, created_at, expires_at, last_used_at, totp_verified_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (
         SELECT 1 FROM keysets WHERE id = ? AND account_id = ? AND version = ? AND revoked_at IS NULL
       ) AND EXISTS (
         SELECT 1 FROM totp_factors WHERE account_id = ? AND seed_ciphertext = ?
       ) RETURNING id`
    )
      .bind(...values, verified.keysetId, accountId, verified.keysetVersion, accountId, verified.totpSeedCiphertext)
      .first<{ id: string }>();
    if (!inserted) {
      throw new ApiError(409, "CREDENTIALS_CHANGED", "The vault's credentials changed. Sign in again.");
    }
  } else {
    await c.env.DB.prepare(
      `INSERT INTO web_sessions (id, account_id, token_hash, user_agent, created_at, expires_at, last_used_at, totp_verified_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(...values).run();
  }
  setCookie(c, SESSION_COOKIE, token, cookieOptions(new Date(expiresAt)));
  return { id, expiresAt };
}

export function clearSessionCookie(c: AppContext): void {
  deleteCookie(c, SESSION_COOKIE, cookieOptions());
}

/**
 * Ends every code that could still link a device, for a step that says the credentials may have
 * leaked. The other browsers' codes end with their sessions; this is for the session that stays.
 * Deleted, not marked used: a code being traded at this moment then finds itself gone too
 * (`issueDeviceToken`). `condition` ties it to the step having been taken.
 */
export function endLinkingCodes(env: Env, accountId: string, condition: { sql: string; binds: unknown[] }): Statement {
  return env.DB.prepare(`DELETE FROM authorization_codes WHERE account_id = ? AND ${condition.sql}`).bind(accountId, ...condition.binds);
}

export async function issueDeviceToken(
  c: AppContext,
  input: {
    accountId: string;
    clientType: DeviceClientType;
    label: string;
    /** The code was consumed and checked for PKCE; its issuing session must still be live. */
    approvedCode: { hash: string; consumedAt: string };
  }
): Promise<{ id: string; token: string; expiresAt: string }> {
  const createdAt = nowIso();
  const token = newDeviceToken();
  const id = crypto.randomUUID();
  const expiresAt = addDays(createdAt, DEVICE_TOKEN_DAYS[input.clientType]);
  const inserted = await c.env.DB.prepare(
    `INSERT INTO devices (id, account_id, token_hash, client_type, label, created_at, expires_at)
     SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (
       SELECT 1 FROM authorization_codes AS codes JOIN web_sessions AS sessions ON sessions.id = codes.session_id
       WHERE codes.code_hash = ? AND codes.consumed_at = ? AND codes.account_id = ?
         AND codes.client_type = ? AND codes.expires_at > ?
         AND sessions.revoked_at IS NULL AND sessions.expires_at > ? AND sessions.last_used_at > ?
     ) RETURNING id`
  )
    .bind(
      id, input.accountId, await hashToken(token), input.clientType, input.label, createdAt, expiresAt,
      input.approvedCode.hash, input.approvedCode.consumedAt, input.accountId, input.clientType,
      createdAt, createdAt, addMinutes(createdAt, -SESSION_IDLE_MINUTES)
    )
    .first<{ id: string }>();
  if (!inserted) {
    throw new ApiError(400, "INVALID_GRANT", "The code is invalid, expired, used, or its approving session ended.");
  }
  return { id, token, expiresAt };
}

async function resolveDevice(c: AppContext, token: string): Promise<AuthContext | BearerFailure> {
  const timestamp = nowIso();
  const device = await c.env.DB.prepare(
    "SELECT id, account_id, client_type, last_used_at, expires_at, revoked_at FROM devices WHERE token_hash = ?"
  )
    .bind(await hashToken(token))
    .first<DeviceRow>();
  // Only an explicit revocation counts as revoked. A token the database has
  // never heard of (after a restore or a reset) is treated like an expired one.
  if (!device) {
    return "unknown";
  }
  if (device.revoked_at) {
    return "revoked";
  }
  if (device.expires_at <= timestamp) {
    return "expired";
  }
  // The Mac service is optional. With it turned off, a Mac linked while it was on gets a plain
  // refusal: not "revoked", which would make it wipe its keys, and its token isn't renewed.
  if (device.client_type === "agent" && !macServiceEnabled(c.env)) {
    return "service-off";
  }
  if (!device.last_used_at || Date.parse(timestamp) - Date.parse(device.last_used_at) > TOUCH_INTERVAL_MS) {
    const sliding = SLIDING_TOKEN_CLIENTS.has(device.client_type);
    await c.env.DB.prepare(
      "UPDATE devices SET last_used_at = ?, expires_at = CASE WHEN ? THEN ? ELSE expires_at END WHERE id = ?"
    )
      .bind(timestamp, sliding ? 1 : 0, addDays(timestamp, DEVICE_TOKEN_DAYS[device.client_type]), device.id)
      .run();
  }
  return {
    accountId: device.account_id,
    actorType: "device",
    actorId: device.id,
    clientType: device.client_type,
    totpVerifiedAt: null
  };
}

async function resolveSession(c: AppContext, token: string): Promise<AuthContext | null> {
  const timestamp = nowIso();
  const session = await c.env.DB.prepare(
    `SELECT id, account_id, expires_at, last_used_at, totp_verified_at FROM web_sessions
     WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ? AND last_used_at > ?`
  )
    .bind(await hashToken(token), timestamp, addMinutes(timestamp, -SESSION_IDLE_MINUTES))
    .first<SessionRow>();
  if (!session) {
    return null;
  }
  if (Date.parse(timestamp) - Date.parse(session.last_used_at) > TOUCH_INTERVAL_MS) {
    await c.env.DB.prepare("UPDATE web_sessions SET last_used_at = ? WHERE id = ?")
      .bind(timestamp, session.id)
      .run();
  }
  return {
    accountId: session.account_id,
    actorType: "web_session",
    actorId: session.id,
    clientType: "web",
    totpVerifiedAt: session.totp_verified_at
  };
}

/**
 * A request with an Authorization header is judged by that token alone. It
 * never falls back to the session cookie, so a stale device token can't
 * borrow a browser session (or skip the cookie's Origin check).
 */
export async function authMiddleware(c: AppContext, next: () => Promise<void>): Promise<void> {
  const authorization = c.req.header("authorization");
  if (authorization !== undefined) {
    const match = /^Bearer (rlkd_[A-Za-z0-9_-]{43})$/u.exec(authorization);
    const resolved: AuthContext | BearerFailure = match ? await resolveDevice(c, match[1]!) : "malformed";
    // The Origin check let this request through because it carries a bearer token, which a
    // browser never adds by itself. A token that doesn't resolve authenticates nothing, so the
    // request is held to the Origin check after all: otherwise any Authorization header would
    // carry a cross-origin sign-in, setup or recovery. It is refused with the token's own
    // answer, so a device whose token was revoked still learns that.
    if (typeof resolved === "string" && needsVaultOrigin(c) && c.req.header("origin") !== appOrigin(c.env)) {
      throw bearerFailureError(resolved);
    }
    c.set("auth", typeof resolved === "string" ? null : resolved);
    c.set("invalidBearer", typeof resolved === "string" ? resolved : false);
  } else {
    const token = getCookie(c, SESSION_COOKIE, "host");
    c.set("auth", token ? await resolveSession(c, token) : null);
    c.set("invalidBearer", false);
  }
  await next();
}

/**
 * Unsafe requests authenticated by the cookie, or by nothing yet (sign-in,
 * setup), must come from the vault's own origin. A bearer token isn't sent
 * automatically by browsers, so a request it authenticates needs no Origin
 * check; one with a token that doesn't resolve is checked in authMiddleware.
 * The one public cross-origin call is the PKCE code exchange.
 */
export async function originMiddleware(c: AppContext, next: () => Promise<void>): Promise<void> {
  // Checked here, before authMiddleware, so a cross-origin request never reaches its session.
  const bearer = c.req.header("authorization") !== undefined;
  if (!bearer && needsVaultOrigin(c) && c.req.header("origin") !== appOrigin(c.env)) {
    throw new ApiError(403, "INVALID_ORIGIN", "This request must come from the vault.");
  }
  await next();
}

/**
 * Refuses cross-site top-level navigations or subrequests on sensitive GET
 * routes that only the web app's own `fetch()` calls.
 */
export function rejectCrossSiteFetch(c: AppContext): void {
  const fetchSite = c.req.header("sec-fetch-site");
  if (fetchSite && fetchSite !== "same-origin") {
    throw new ApiError(403, "INVALID_ORIGIN", "This request must come from the vault.");
  }
}

/** An unsafe request, other than the PKCE code exchange: only the vault's own pages make these. */
function needsVaultOrigin(c: AppContext): boolean {
  const method = c.req.method;
  return method !== "GET" && method !== "HEAD" && method !== "OPTIONS" && c.req.path !== "/api/auth/token";
}

/** The 401 for a bearer token that didn't resolve; each reason has its own code so devices react correctly. */
export function bearerFailureError(failure: BearerFailure): ApiError {
  switch (failure) {
    case "revoked":
      return new ApiError(401, "DEVICE_REVOKED", "This device was revoked. Link it again.");
    case "service-off":
      return new ApiError(403, "MAC_SERVICE_OFF", "The Mac service is turned off on this server.");
    case "expired":
      return new ApiError(401, "TOKEN_EXPIRED", "This device's token expired. Link it again when convenient.");
    default:
      return new ApiError(401, "TOKEN_UNKNOWN", "This device's token isn't recognized. Link it again.");
  }
}

export function requireAuth(c: AppContext): AuthContext {
  const failure = c.get("invalidBearer");
  if (failure) {
    throw bearerFailureError(failure);
  }
  const auth = c.get("auth");
  if (!auth) {
    throw new ApiError(401, "AUTH_REQUIRED", "Sign in to continue.");
  }
  return auth;
}

export function requireWebSession(c: AppContext): AuthContext {
  const auth = requireAuth(c);
  if (auth.actorType !== "web_session") {
    throw new ApiError(403, "WEB_SESSION_REQUIRED", "Only the web vault can do this.");
  }
  return auth;
}

export function freshUntil(auth: AuthContext): string | null {
  if (auth.actorType !== "web_session" || !auth.totpVerifiedAt) {
    return null;
  }
  return addMinutes(auth.totpVerifiedAt, FRESH_TOTP_MINUTES);
}

export function isFresh(auth: AuthContext): boolean {
  const until = freshUntil(auth);
  return until !== null && Date.parse(until) > Date.now();
}

export function requireFreshWebSession(c: AppContext): AuthContext {
  const auth = requireWebSession(c);
  if (!isFresh(auth)) {
    throw new ApiError(403, "FRESH_TOTP_REQUIRED", "Enter a current TOTP code to continue.");
  }
  return auth;
}

export function requireReadable(auth: AuthContext, target: Collection): void {
  if (!READABLE_COLLECTIONS[auth.clientType].includes(target)) {
    throw new ApiError(403, "COLLECTION_NOT_ALLOWED", "This client can't access that collection.");
  }
}

export function requireDeletable(auth: AuthContext, target: Collection): void {
  if (!DELETABLE_COLLECTIONS[auth.clientType].includes(target)) {
    throw new ApiError(403, "COLLECTION_NOT_ALLOWED", "This client can't delete items in that collection.");
  }
}

export function requireWritable(auth: AuthContext, target: Collection): void {
  if (!WRITABLE_COLLECTIONS[auth.clientType].includes(target)) {
    throw new ApiError(403, "COLLECTION_NOT_ALLOWED", "This client can't change that collection.");
  }
}

/**
 * Re-verifies inside a mutating SQL statement that the actor resolved by authMiddleware is still
 * live (and fresh, when required) at commit time, so an in-flight write cannot land after sign-out,
 * idle/fresh expiry, or device revocation.
 */
export function liveActorCondition(
  auth: AuthContext,
  timestamp: string,
  options: { fresh?: boolean } = {}
): { sql: string; binds: unknown[] } {
  if (auth.actorType === "web_session") {
    const idleCutoff = addMinutes(timestamp, -SESSION_IDLE_MINUTES);
    if (options.fresh) {
      const freshCutoff = addMinutes(timestamp, -FRESH_TOTP_MINUTES);
      return {
        sql: `EXISTS (
          SELECT 1 FROM web_sessions
          WHERE id = ? AND account_id = ? AND revoked_at IS NULL
            AND expires_at > ? AND last_used_at > ?
            AND totp_verified_at IS NOT NULL AND totp_verified_at > ?
        )`,
        binds: [auth.actorId, auth.accountId, timestamp, idleCutoff, freshCutoff]
      };
    }
    return {
      sql: `EXISTS (
        SELECT 1 FROM web_sessions
        WHERE id = ? AND account_id = ? AND revoked_at IS NULL
          AND expires_at > ? AND last_used_at > ?
      )`,
      binds: [auth.actorId, auth.accountId, timestamp, idleCutoff]
    };
  }
  return {
    sql: `EXISTS (
      SELECT 1 FROM devices
      WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND expires_at > ?
    )`,
    binds: [auth.actorId, auth.accountId, timestamp]
  };
}

/** Reports why a write's actor check failed: revocation, sign-out, expiry, or stale TOTP. */
export async function requireLiveActor(env: Env, auth: AuthContext, options: { fresh?: boolean } = {}): Promise<void> {
  const timestamp = nowIso();
  if (auth.actorType === "web_session") {
    const session = await env.DB.prepare(
      "SELECT revoked_at, expires_at, last_used_at, totp_verified_at FROM web_sessions WHERE id = ? AND account_id = ?"
    )
      .bind(auth.actorId, auth.accountId)
      .first<{ revoked_at: string | null; expires_at: string; last_used_at: string; totp_verified_at: string | null }>();
    const idleCutoff = addMinutes(timestamp, -SESSION_IDLE_MINUTES);
    if (!session || session.revoked_at !== null || session.expires_at <= timestamp || session.last_used_at <= idleCutoff) {
      throw new ApiError(401, "AUTH_REQUIRED", "Sign in to continue.");
    }
    if (options.fresh) {
      const freshCutoff = addMinutes(timestamp, -FRESH_TOTP_MINUTES);
      if (!session.totp_verified_at || session.totp_verified_at <= freshCutoff) {
        throw new ApiError(403, "FRESH_TOTP_REQUIRED", "Enter a current TOTP code to continue.");
      }
    }
    return;
  }
  const device = await env.DB.prepare("SELECT revoked_at, expires_at FROM devices WHERE id = ? AND account_id = ?")
    .bind(auth.actorId, auth.accountId)
    .first<{ revoked_at: string | null; expires_at: string }>();
  if (!device) {
    throw bearerFailureError("unknown");
  }
  if (device.revoked_at !== null) {
    throw bearerFailureError("revoked");
  }
  if (device.expires_at <= timestamp) {
    throw bearerFailureError("expired");
  }
}
