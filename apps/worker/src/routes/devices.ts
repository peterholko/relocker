import { bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import type { Hono } from "hono";

import { audit } from "../audit.js";
import {
  SESSION_IDLE_MINUTES,
  clearSessionCookie,
  hashToken,
  isFresh,
  issueDeviceToken,
  liveActorCondition,
  requireFreshWebSession,
  requireLiveActor,
  requireWebSession
} from "../auth.js";
import {
  APPROVAL_TTL_MINUTES,
  CODE_TTL_MINUTES,
  PKCE_CHALLENGE,
  SCAN_LINK_CLIENTS,
  parseAuthorizationRequest,
  parseTokenExchange,
  redirectWith,
  registeredRedirectUris,
  renderApprovalPage,
  renderMessagePage,
  sanitizeLabel,
  scanLinking
} from "../device-authorization.js";
import type { AppType, DeviceClientType, Env } from "../env.js";
import { ApiError, BODY_LIMITS, readForm, readJson } from "../http.js";
import type { Statement } from "../store.js";
import { addMinutes, nowIso } from "../time.js";
import { uuidV4 } from "../validate.js";
import { secretsEqual } from "../vault-state.js";

/** A code as this server makes them: 32 random bytes, base64url. */
const LINK_CODE = /^[A-Za-z0-9_-]{43}$/u;

interface RequestRow {
  client_type: DeviceClientType;
  redirect_uri: string;
  state: string;
  code_challenge: string;
  label: string;
}

interface CodeRow {
  account_id: string;
  client_type: DeviceClientType;
  redirect_uri: string;
  code_challenge: string;
  label: string;
  expires_at: string;
  /** 1 while the web session that made the code hasn't been revoked. */
  session_live: number;
}

/** What was being carried to or from a device, once it is revoked; nothing while it isn't. */
export function dropCarriedMessages(env: Env, accountId: string, deviceId: string): Statement {
  return env.DB.prepare(
    `DELETE FROM lease_relay WHERE account_id = ? AND (sender_id = ? OR phone_id = ?)
       AND EXISTS (SELECT 1 FROM devices WHERE id = ? AND revoked_at IS NOT NULL)`
  ).bind(accountId, deviceId, deviceId, deviceId);
}

function html(body: string, status = 200): Response {
  return new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8" } });
}

export function registerDeviceRoutes(app: Hono<AppType>): void {
  /** Step 1 of linking: a signed-in browser with a fresh TOTP sees what is asking. */
  app.get("/api/auth/authorize", async (c) => {
    const url = new URL(c.req.url);
    const parsed = parseAuthorizationRequest(url, c.env);
    if (!parsed.ok) {
      return html(renderMessagePage("Can't link this device", parsed.error), 400);
    }
    const auth = c.get("auth");
    const next = `${url.pathname}${url.search}`;
    if (!auth || auth.actorType !== "web_session") {
      return c.redirect(`/login?next=${encodeURIComponent(next)}`, 302);
    }
    if (!isFresh(auth)) {
      return c.redirect(`/reauth?next=${encodeURIComponent(next)}`, 302);
    }

    const requestToken = bytesToBase64Url(randomBytes(32));
    const request = parsed.value;
    const timestamp = nowIso();
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM authorization_requests WHERE expires_at <= ?").bind(timestamp),
      c.env.DB.prepare(
        `INSERT INTO authorization_requests (token_hash, session_id, client_type, redirect_uri, state, code_challenge, label, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        await hashToken(requestToken),
        auth.actorId,
        request.client,
        request.redirectUri,
        request.state,
        request.codeChallenge,
        request.label,
        addMinutes(timestamp, APPROVAL_TTL_MINUTES)
      )
    ]);
    // form-action also governs the redirect after the form posts, so allow
    // exactly this request's callback origin and nothing else.
    c.set("formActionOrigins", [new URL(request.redirectUri).origin]);
    return html(renderApprovalPage(request, requestToken));
  });

  /** Step 2: the owner approves or denies. The request token works once, for the session that saw it. */
  app.post("/api/auth/authorize", async (c) => {
    const auth = requireFreshWebSession(c);
    const form = await readForm(c, BODY_LIMITS.form);
    const tokens = form.getAll("request_token");
    const decisions = form.getAll("decision");
    if (tokens.length !== 1 || decisions.length !== 1 || !tokens[0]) {
      return html(renderMessagePage("Can't link this device", "The approval form was incomplete."), 400);
    }
    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp, { fresh: true });
    const request = await c.env.DB.prepare(
      `UPDATE authorization_requests SET consumed_at = ?
       WHERE token_hash = ? AND session_id = ? AND consumed_at IS NULL AND expires_at > ? AND ${actor.sql}
       RETURNING client_type, redirect_uri, state, code_challenge, label`
    )
      .bind(timestamp, await hashToken(tokens[0]), auth.actorId, timestamp, ...actor.binds)
      .first<RequestRow>();
    if (!request) {
      await requireLiveActor(c.env, auth, { fresh: true });
      return html(
        renderMessagePage("Can't link this device", "This approval expired or was already used. Start again on the device."),
        400
      );
    }

    if (decisions[0] !== "approve") {
      await audit(c.env, { accountId: auth.accountId, event: "device.denied", actor: auth });
      return c.redirect(redirectWith(request.redirect_uri, { error: "access_denied", state: request.state }), 303);
    }

    const code = bytesToBase64Url(randomBytes(32));
    const codeHash = await hashToken(code);
    const commitActor = liveActorCondition(auth, nowIso(), { fresh: true });
    const [inserted] = await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO authorization_codes (code_hash, account_id, session_id, client_type, redirect_uri, code_challenge, label, expires_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ${commitActor.sql}`
      ).bind(
        codeHash,
        auth.accountId,
        auth.actorId,
        request.client_type,
        request.redirect_uri,
        request.code_challenge,
        request.label,
        addMinutes(timestamp, CODE_TTL_MINUTES),
        ...commitActor.binds
      ),
      c.env.DB.prepare(
        `INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
         SELECT ?, ?, 'device.approved', ?, ?, ?, NULL, ?
         WHERE EXISTS (SELECT 1 FROM authorization_codes WHERE code_hash = ?)`
      ).bind(crypto.randomUUID(), auth.accountId, auth.actorType, auth.actorId, auth.clientType, nowIso(), codeHash)
    ]);
    if (inserted?.meta.changes !== 1) {
      await requireLiveActor(c.env, auth, { fresh: true });
      throw new ApiError(401, "AUTH_REQUIRED", "Sign in to continue.");
    }
    return c.redirect(redirectWith(request.redirect_uri, { code, state: request.state }), 303);
  });

  /**
   * Step 3: the device trades the code and its PKCE verifier for a token.
   * The code is burned as soon as its hash matches, before anything else is
   * checked, so a code that fails PKCE can't be retried. It is good only while
   * the session that made it is: signing that browser out, or any step that
   * signs browsers out, ends the codes it made, even unexpired ones.
   */
  app.post("/api/auth/token", async (c) => {
    const parsed = parseTokenExchange(await readJson(c, BODY_LIMITS.auth), c.env);
    if (!parsed.ok) {
      throw new ApiError(400, "INVALID_REQUEST", parsed.error);
    }
    const exchange = parsed.value;
    const timestamp = nowIso();
    const codeHash = await hashToken(exchange.code);
    const code = await c.env.DB.prepare(
      `UPDATE authorization_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL
       RETURNING account_id, client_type, redirect_uri, code_challenge, label, expires_at,
         EXISTS (
           SELECT 1 FROM web_sessions WHERE web_sessions.id = authorization_codes.session_id
             AND web_sessions.revoked_at IS NULL AND web_sessions.expires_at > ? AND web_sessions.last_used_at > ?
         ) AS session_live`
    )
      .bind(timestamp, codeHash, timestamp, addMinutes(timestamp, -SESSION_IDLE_MINUTES))
      .first<CodeRow>();
    const challenge = bytesToBase64Url(await sha256(utf8(exchange.codeVerifier)));
    if (
      !code ||
      !code.session_live ||
      code.expires_at <= timestamp ||
      code.client_type !== exchange.client ||
      code.redirect_uri !== exchange.redirectUri ||
      !(await secretsEqual(code.code_challenge, challenge))
    ) {
      throw new ApiError(400, "INVALID_GRANT", "The code is invalid, expired, used, or failed PKCE.");
    }

    const device = await issueDeviceToken(c, {
      accountId: code.account_id,
      clientType: code.client_type,
      label: code.label,
      approvedCode: { hash: codeHash, consumedAt: timestamp }
    });
    const deviceActor = {
      accountId: code.account_id,
      actorType: "device" as const,
      actorId: device.id,
      clientType: code.client_type,
      totpVerifiedAt: null
    };
    // Re-linking the Mac service revokes its previous device, so an old token
    // can't live on for another 90 days. It is named by its token, which only
    // that Mac holds, so another link can't revoke the real agent.
    if (exchange.previousDeviceToken) {
      const revoked = await c.env.DB.prepare(
        `UPDATE devices SET revoked_at = ? WHERE token_hash = ? AND account_id = ? AND client_type = 'agent'
           AND revoked_at IS NULL AND id != ? RETURNING id`
      )
        .bind(timestamp, await hashToken(exchange.previousDeviceToken), code.account_id, device.id)
        .first<{ id: string }>();
      if (revoked) {
        await dropCarriedMessages(c.env, code.account_id, revoked.id).run();
        await audit(c.env, { accountId: code.account_id, event: "device.revoked", actor: deviceActor });
      }
    }
    await audit(c.env, {
      accountId: code.account_id,
      event: "device.linked",
      actor: deviceActor
    });
    return c.json({
      access_token: device.token,
      token_type: "Bearer",
      expires_in: Math.floor((Date.parse(device.expiresAt) - Date.parse(timestamp)) / 1000),
      device_id: device.id
    });
  });

  /**
   * Approval in advance, for a device that scans it: the web app shows the code (with its PKCE
   * verifier) as a QR code, and the device trades it at /api/auth/token like any other code. It
   * needs a fresh session, as the approval page does, and works once, for CODE_TTL_MINUTES, and
   * only while that session lasts.
   */
  app.post("/api/devices/link-code", async (c) => {
    const auth = requireFreshWebSession(c);
    if (scanLinking(c.env) === "off") {
      throw new ApiError(403, "FEATURE_DISABLED", "Linking by scanning a code is turned off on this server.");
    }
    const body = await readJson(c, BODY_LIMITS.auth);
    const client = SCAN_LINK_CLIENTS.find((candidate) => candidate === body.client);
    const challenge = body.codeChallenge;
    if (!client || typeof challenge !== "string" || !PKCE_CHALLENGE.test(challenge)) {
      throw new ApiError(400, "INVALID_REQUEST", "Name a device that can scan, and a PKCE S256 challenge.");
    }
    const [redirectUri] = registeredRedirectUris(c.env, client);
    if (!redirectUri) {
      throw new ApiError(400, "NOT_CONFIGURED", "This server can't link that kind of device.");
    }
    const timestamp = nowIso();
    const code = bytesToBase64Url(randomBytes(32));
    const codeHash = await hashToken(code);
    const expiresAt = addMinutes(timestamp, CODE_TTL_MINUTES);
    const actor = liveActorCondition(auth, timestamp, { fresh: true });
    const [inserted] = await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO authorization_codes (code_hash, account_id, session_id, client_type, redirect_uri, code_challenge, label, expires_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ${actor.sql}`
      ).bind(codeHash, auth.accountId, auth.actorId, client, redirectUri, challenge, sanitizeLabel(null, client), expiresAt, ...actor.binds),
      c.env.DB.prepare(
        `INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
         SELECT ?, ?, 'device.link_code', ?, ?, ?, NULL, ?
         WHERE EXISTS (SELECT 1 FROM authorization_codes WHERE code_hash = ?)`
      ).bind(crypto.randomUUID(), auth.accountId, auth.actorType, auth.actorId, auth.clientType, timestamp, codeHash)
    ]);
    if (inserted?.meta.changes !== 1) {
      await requireLiveActor(c.env, auth, { fresh: true });
      throw new ApiError(401, "AUTH_REQUIRED", "Sign in to continue.");
    }
    // expiresIn is for the countdown: the page's clock may not agree with the server's.
    return c.json({ code, redirectUri, expiresAt, expiresIn: CODE_TTL_MINUTES * 60 });
  });

  /**
   * Takes a link code back before its time is up: the page calls this when the owner hides the
   * code or leaves, so a code caught on a screen share stops working at once. Any web session of
   * the account may cancel a code it can name; a code already traded isn't touched.
   */
  app.post("/api/devices/link-code/cancel", async (c) => {
    const auth = requireWebSession(c);
    const body = await readJson(c, BODY_LIMITS.auth);
    if (typeof body.code !== "string" || !LINK_CODE.test(body.code)) {
      throw new ApiError(400, "INVALID_REQUEST", "Name the link code to cancel.");
    }
    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp);
    const burned = await c.env.DB.prepare(
      `UPDATE authorization_codes SET consumed_at = ?
       WHERE code_hash = ? AND account_id = ? AND consumed_at IS NULL AND ${actor.sql}`
    )
      .bind(timestamp, await hashToken(body.code), auth.accountId, ...actor.binds)
      .run();
    const cancelled = burned.meta.changes === 1;
    if (!cancelled) {
      await requireLiveActor(c.env, auth);
    } else {
      await audit(c.env, { accountId: auth.accountId, event: "device.link_code_cancelled", actor: auth });
    }
    // False when it was already used, cancelled or cleared: the page then checks for a new device.
    return c.json({ cancelled });
  });

  app.get("/api/devices", async (c) => {
    const auth = requireWebSession(c);
    const timestamp = nowIso();
    const [sessions, devices] = await c.env.DB.batch([
      c.env.DB.prepare(
        `SELECT id, user_agent, created_at, last_used_at, expires_at FROM web_sessions
         WHERE account_id = ? AND revoked_at IS NULL AND expires_at > ? AND last_used_at > ?
         ORDER BY last_used_at DESC`
      ).bind(auth.accountId, timestamp, addMinutes(timestamp, -SESSION_IDLE_MINUTES)),
      c.env.DB.prepare(
        `SELECT id, client_type, label, created_at, last_used_at, expires_at FROM devices
         WHERE account_id = ? AND revoked_at IS NULL
         ORDER BY created_at DESC`
      ).bind(auth.accountId)
    ]);
    return c.json({
      // What the Devices page may offer: the deployment's SCAN_LINKING setting.
      scanLinking: scanLinking(c.env),
      sessions: (sessions?.results ?? []).map((row) => {
        const session = row as Record<string, string | null>;
        return {
          id: session.id,
          current: session.id === auth.actorId,
          userAgent: session.user_agent,
          createdAt: session.created_at,
          lastUsedAt: session.last_used_at,
          expiresAt: session.expires_at
        };
      }),
      devices: (devices?.results ?? []).map((row) => {
        const device = row as Record<string, string | null>;
        return {
          id: device.id,
          clientType: device.client_type,
          label: device.label,
          createdAt: device.created_at,
          lastUsedAt: device.last_used_at,
          expiresAt: device.expires_at
        };
      })
    });
  });

  app.delete("/api/devices/:id", async (c) => {
    const auth = requireFreshWebSession(c);
    const id = uuidV4(c.req.param("id"), "id");
    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp, { fresh: true });
    const [revoked] = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE devices SET revoked_at = ? WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND ${actor.sql} RETURNING id`
      ).bind(timestamp, id, auth.accountId, ...actor.binds),
      dropCarriedMessages(c.env, auth.accountId, id)
    ]);
    if (!revoked?.results.length) {
      await requireLiveActor(c.env, auth, { fresh: true });
      throw new ApiError(404, "DEVICE_NOT_FOUND", "No such device.");
    }
    await audit(c.env, { accountId: auth.accountId, event: "device.revoked", actor: auth });
    return c.json({ ok: true });
  });

  app.delete("/api/sessions/:id", async (c) => {
    const auth = requireFreshWebSession(c);
    const id = uuidV4(c.req.param("id"), "id");
    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp, { fresh: true });
    const revoked = await c.env.DB.prepare(
      `UPDATE web_sessions SET revoked_at = ? WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND ${actor.sql} RETURNING id`
    )
      .bind(timestamp, id, auth.accountId, ...actor.binds)
      .first();
    if (!revoked) {
      await requireLiveActor(c.env, auth, { fresh: true });
      throw new ApiError(404, "SESSION_NOT_FOUND", "No such session.");
    }
    if (id === auth.actorId) {
      clearSessionCookie(c);
    }
    await audit(c.env, { accountId: auth.accountId, event: "session.revoked", actor: auth });
    return c.json({ ok: true });
  });
}
