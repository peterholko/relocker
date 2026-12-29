import { CORE_COLLECTIONS } from "@relocker/crypto";
import type { Hono } from "hono";

import { audit, auditStatement, pruneExpired } from "../audit.js";
import {
  FRESH_TOTP_MINUTES,
  READABLE_COLLECTIONS,
  SESSION_IDLE_MINUTES,
  bearerFailureError,
  clearSessionCookie,
  createWebSession,
  endLinkingCodes,
  freshUntil,
  hashToken,
  isFresh,
  requireAuth,
  requireFreshWebSession,
  requireLiveActor,
  requireWebSession
} from "../auth.js";
import type { AppType, AuthContext } from "../env.js";
import { ApiError, BODY_LIMITS, readJson, type AppContext } from "../http.js";
import { claimThrottleAttempt, releaseThrottleAttempt } from "../throttle.js";
import { dropCarriedMessages } from "./devices.js";
import { authKeyMatches } from "../vault-state.js";
import { addMinutes, nowIso } from "../time.js";
import {
  conditionalUpdateTotpFactorStatement,
  totpLockedError,
  upsertTotpFactorStatement,
  verifyAndConsumeTotp,
  verifyNewTotpSeed
} from "../totp-factor.js";
import {
  asRecord,
  base64Url,
  exactCollections,
  kdf,
  secret32,
  uuidV4,
  wrappedKey
} from "../validate.js";
import {
  getAccount,
  getActiveKeyset,
  kdfResponse,
  matchesVerifier,
  secretsEqual,
  type AccountRow,
  type KeysetRow
} from "../vault-state.js";

function invalidCredentials(): ApiError {
  return new ApiError(401, "INVALID_CREDENTIALS", "The master password, Secret Key or code is wrong.");
}

function sessionActor(accountId: string, sessionId: string): AuthContext {
  return {
    accountId,
    actorType: "web_session",
    actorId: sessionId,
    clientType: "web",
    totpVerifiedAt: nowIso()
  };
}

async function requireAccountAndKeyset(c: AppContext): Promise<{ account: AccountRow; keyset: KeysetRow }> {
  const account = await getAccount(c.env);
  const keyset = account ? await getActiveKeyset(c.env, account.id) : null;
  if (!account || !keyset) {
    throw new ApiError(409, "NOT_SET_UP", "The vault hasn't been set up yet.");
  }
  return { account, keyset };
}

/**
 * Checks a one-time Worker secret (setup or recovery) that hasn't been spent.
 * The attempt was counted by claimThrottleAttempt; the caller gives it back
 * once every secret the route needs has matched.
 */
async function requireUnusedToken(c: AppContext, configured: string, presented: unknown): Promise<string> {
  if (typeof presented !== "string" || !(await secretsEqual(presented, configured))) {
    throw new ApiError(403, "INVALID_TOKEN", "That token is wrong.");
  }
  const hash = await hashToken(configured);
  const used = await c.env.DB.prepare("SELECT 1 AS used FROM used_tokens WHERE token_hash = ?").bind(hash).first();
  if (used) {
    throw new ApiError(403, "TOKEN_ALREADY_USED", "That token was already used. Set a new one.");
  }
  return hash;
}

export function registerAuthRoutes(app: Hono<AppType>): void {
  app.post("/api/setup", async (c) => {
    const setupToken = c.env.SETUP_TOKEN;
    if (!setupToken) {
      throw new ApiError(404, "SETUP_DISABLED", "Setup is not enabled on this Worker.");
    }
    await claimThrottleAttempt(c, "setup");
    const body = await readJson(c, BODY_LIMITS.keyset);
    const tokenHash = await requireUnusedToken(c, setupToken, body.setupToken);
    await releaseThrottleAttempt(c, "setup");
    if (await getAccount(c.env)) {
      throw new ApiError(409, "ALREADY_SET_UP", "The vault is already set up.");
    }

    const keyset = asRecord(body.keyset, "keyset");
    const keysetId = uuidV4(keyset.id, "keyset.id");
    const kdfInput = kdf(keyset.kdf, "keyset.kdf");
    const authVerifier = base64Url(keyset.authVerifier, "keyset.authVerifier", 32).text;
    const collections = exactCollections(keyset.collections, "keyset.collections", CORE_COLLECTIONS, (entry, field) => ({
      wrappedKey: wrappedKey(entry.wrappedKey, `${field}.wrappedKey`),
      writeVerifier: base64Url(entry.writeVerifier, `${field}.writeVerifier`, 32).text
    }));
    const totp = asRecord(body.totp, "totp");
    const { seed, step } = await verifyNewTotpSeed(totp.seed, totp.code);

    const accountId = crypto.randomUUID();
    const timestamp = nowIso();
    const db = c.env.DB;
    const factor = await upsertTotpFactorStatement(c.env, { accountId, seed, usedStep: step });
    try {
      await db.batch([
        db.prepare("INSERT INTO accounts (id, change_seq, created_at) VALUES (?, 0, ?)").bind(accountId, timestamp),
        db.prepare(
          `INSERT INTO keysets (id, account_id, kdf_algorithm, kdf_iterations, kdf_salt, auth_verifier, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(keysetId, accountId, kdfInput.algorithm, kdfInput.iterations, kdfInput.salt, authVerifier, timestamp, timestamp),
        ...[...collections].map(([name, entry]) =>
          db.prepare(
            "INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier) VALUES (?, ?, ?, ?)"
          ).bind(keysetId, name, entry.wrappedKey, entry.writeVerifier)
        ),
        factor.statement,
        db.prepare("INSERT INTO used_tokens (token_hash, purpose, used_at) VALUES (?, 'setup', ?)").bind(tokenHash, timestamp),
        auditStatement(c.env, { accountId, event: "account.created", actor: "system" })
      ]);
    } catch (cause) {
      // The batch is one transaction: a concurrent setup loses on the
      // singleton account or the spent token, and nothing is written.
      if (await getAccount(c.env)) {
        throw new ApiError(409, "ALREADY_SET_UP", "The vault is already set up.");
      }
      throw cause;
    }

    const session = await createWebSession(c, accountId, { totpVerified: true });
    return c.json({ ok: true, keysetId, session: { expiresAt: session.expiresAt } }, 201);
  });

  /** Public: what a client needs to derive authKey. Nothing secret. */
  app.get("/api/auth/params", async (c) => {
    const account = await getAccount(c.env);
    const keyset = account ? await getActiveKeyset(c.env, account.id) : null;
    if (!keyset) {
      return c.json({ configured: false });
    }
    return c.json({ configured: true, keysetId: keyset.id, kdf: kdfResponse(keyset) });
  });

  app.post("/api/auth/login", async (c) => {
    await claimThrottleAttempt(c, "login");
    const body = await readJson(c, BODY_LIMITS.auth);
    const account = await getAccount(c.env);
    const keyset = account ? await getActiveKeyset(c.env, account.id) : null;

    // authKey first: it depends on the 256-bit Secret Key, so a stranger
    // never gets far enough to spend (and lock) the owner's TOTP attempts.
    if (!account || !keyset || !(await authKeyMatches(body.authKey, keyset))) {
      throw invalidCredentials();
    }
    await releaseThrottleAttempt(c, "login");

    const result = await verifyAndConsumeTotp(c.env, account.id, body.totpCode);
    if (!result.ok) {
      if (!result.alreadyLocked) {
        await audit(c.env, { accountId: account.id, event: "auth.login_totp_failed", actor: "system" });
      }
      if (result.lockedUntil) {
        throw totpLockedError(result.lockedUntil);
      }
      throw invalidCredentials();
    }

    const session = await createWebSession(c, account.id, {
      totpVerified: true,
      verifiedCredentials: { keysetId: keyset.id, keysetVersion: keyset.version, totpSeedCiphertext: result.seedCiphertext }
    });
    await audit(c.env, { accountId: account.id, event: "auth.login", actor: sessionActor(account.id, session.id) });
    await pruneExpired(c.env, account.id);
    return c.json({ ok: true, keysetId: keyset.id, session: { expiresAt: session.expiresAt } });
  });

  app.get("/api/session", (c) => {
    const failure = c.get("invalidBearer");
    if (failure) {
      throw bearerFailureError(failure);
    }
    const auth = c.get("auth");
    if (!auth) {
      return c.json({ authenticated: false });
    }
    return c.json({
      authenticated: true,
      clientType: auth.clientType,
      collections: READABLE_COLLECTIONS[auth.clientType],
      freshUntil: freshUntil(auth),
      fresh: isFresh(auth)
    });
  });

  app.post("/api/auth/logout", async (c) => {
    const auth = requireAuth(c);
    const timestamp = nowIso();
    if (auth.actorType === "web_session") {
      await c.env.DB.prepare("UPDATE web_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(timestamp, auth.actorId)
        .run();
      clearSessionCookie(c);
    } else {
      await c.env.DB.batch([
        c.env.DB.prepare("UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(timestamp, auth.actorId),
        dropCarriedMessages(c.env, auth.accountId, auth.actorId)
      ]);
    }
    await audit(c.env, { accountId: auth.accountId, event: "auth.logout", actor: auth });
    return c.json({ ok: true });
  });

  app.post("/api/auth/reauth", async (c) => {
    const auth = requireWebSession(c);
    await claimThrottleAttempt(c, "reauth");
    const body = await readJson(c, BODY_LIMITS.auth);
    // Re-verify session liveness before spending a TOTP attempt so a revoked/expired session
    // cannot burn TOTP failure counts or lock out the authenticator factor.
    await requireLiveActor(c.env, auth);
    const result = await verifyAndConsumeTotp(c.env, auth.accountId, body.totpCode);
    if (!result.ok) {
      if (!result.alreadyLocked) {
        await audit(c.env, { accountId: auth.accountId, event: "auth.reauth_failed", actor: auth });
      }
      if (result.lockedUntil) {
        throw totpLockedError(result.lockedUntil);
      }
      throw new ApiError(400, "INVALID_TOTP_CODE", "That code didn't work.");
    }
    await releaseThrottleAttempt(c, "reauth");
    const timestamp = nowIso();
    const idleCutoff = addMinutes(timestamp, -SESSION_IDLE_MINUTES);
    const freshened = await c.env.DB.prepare(
      `UPDATE web_sessions SET totp_verified_at = ?
       WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND expires_at > ? AND last_used_at > ?
         AND EXISTS (SELECT 1 FROM totp_factors WHERE account_id = ? AND seed_ciphertext = ?)
       RETURNING id`
    )
      .bind(timestamp, auth.actorId, auth.accountId, timestamp, idleCutoff, auth.accountId, result.seedCiphertext)
      .first();
    if (!freshened) {
      await requireLiveActor(c.env, auth);
      throw new ApiError(409, "CREDENTIALS_CHANGED", "The vault's authenticator changed. Sign in again.");
    }
    const fresh = { ...auth, totpVerifiedAt: timestamp };
    await audit(c.env, { accountId: auth.accountId, event: "auth.reauth", actor: fresh });
    return c.json({ ok: true, freshUntil: freshUntil(fresh), fresh: true });
  });

  app.post("/api/auth/totp/rotate", async (c) => {
    const auth = requireFreshWebSession(c);
    await claimThrottleAttempt(c, "totp_rotate");
    const body = await readJson(c, BODY_LIMITS.auth);
    await requireLiveActor(c.env, auth, { fresh: true });
    const { keyset } = await requireAccountAndKeyset(c);
    if (!(await authKeyMatches(body.authKey, keyset))) {
      await audit(c.env, { accountId: auth.accountId, event: "auth.totp_rotate_failed", actor: auth });
      throw invalidCredentials();
    }
    await releaseThrottleAttempt(c, "totp_rotate");
    const totp = asRecord(body.totp, "totp");
    const { seed, step } = await verifyNewTotpSeed(totp.seed, totp.code);
    const timestamp = nowIso();
    const idleCutoff = addMinutes(timestamp, -SESSION_IDLE_MINUTES);
    const freshCutoff = addMinutes(timestamp, -FRESH_TOTP_MINUTES);
    const factor = await conditionalUpdateTotpFactorStatement(c.env, {
      accountId: auth.accountId,
      seed,
      usedStep: step,
      conditionSql: `EXISTS (
          SELECT 1 FROM web_sessions
          WHERE id = ? AND account_id = ? AND revoked_at IS NULL
            AND expires_at > ? AND last_used_at > ?
            AND totp_verified_at IS NOT NULL AND totp_verified_at > ?
        ) AND EXISTS (
          SELECT 1 FROM keysets WHERE id = ? AND account_id = ? AND version = ? AND revoked_at IS NULL
        )`,
      conditionBindings: [
        auth.actorId,
        auth.accountId,
        timestamp,
        idleCutoff,
        freshCutoff,
        keyset.id,
        auth.accountId,
        keyset.version
      ]
    });
    // A rotation usually means the old seed may have leaked: sign every other browser out, and
    // end the codes this one made, only if this rotation won its atomic session and keyset check.
    const rotated = {
      sql: "EXISTS (SELECT 1 FROM totp_factors WHERE account_id = ? AND seed_ciphertext = ?)",
      binds: [auth.accountId, factor.seedCiphertext]
    };
    const [updated] = await c.env.DB.batch([
      factor.statement,
      c.env.DB.prepare(
        `UPDATE web_sessions SET revoked_at = ?
         WHERE account_id = ? AND revoked_at IS NULL AND id != ? AND ${rotated.sql}`
      ).bind(timestamp, auth.accountId, auth.actorId, ...rotated.binds),
      endLinkingCodes(c.env, auth.accountId, rotated)
    ]);
    if (updated?.meta.changes !== 1) {
      throw new ApiError(409, "CREDENTIALS_CHANGED", "The vault's credentials or session changed. Sign in again.");
    }
    await audit(c.env, { accountId: auth.accountId, event: "auth.totp_rotated", actor: auth });
    return c.json({ ok: true });
  });

  /**
   * Break-glass for a lost authenticator. Needs both a one-time Worker
   * secret (control of the Cloudflare account) and authKey (the master
   * password and Secret Key): neither alone is enough.
   */
  app.post("/api/auth/recover", async (c) => {
    const recoveryToken = c.env.RECOVERY_TOKEN;
    if (!recoveryToken) {
      throw new ApiError(404, "RECOVERY_DISABLED", "Recovery is not enabled on this Worker.");
    }
    await claimThrottleAttempt(c, "recover");
    const body = await readJson(c, BODY_LIMITS.auth);
    const tokenHash = await requireUnusedToken(c, recoveryToken, body.recoveryToken);
    const { account, keyset } = await requireAccountAndKeyset(c);
    if (!(await authKeyMatches(body.authKey, keyset))) {
      throw invalidCredentials();
    }
    // Both secrets matched: only now is the attempt given back, so authKey guesses stay counted.
    await releaseThrottleAttempt(c, "recover");
    const totp = asRecord(body.totp, "totp");
    const { seed, step } = await verifyNewTotpSeed(totp.seed, totp.code);
    const timestamp = nowIso();
    const factor = await conditionalUpdateTotpFactorStatement(c.env, {
      accountId: account.id,
      seed,
      usedStep: step,
      conditionSql: `EXISTS (SELECT 1 FROM used_tokens WHERE token_hash = ? AND purpose = 'recovery')
        AND EXISTS (SELECT 1 FROM keysets WHERE id = ? AND account_id = ? AND version = ? AND revoked_at IS NULL)`,
      conditionBindings: [tokenHash, keyset.id, account.id, keyset.version]
    });
    let tokenInsert: { meta: { changes: number } } | undefined;
    try {
      [tokenInsert] = await c.env.DB.batch([
        c.env.DB.prepare(
          `INSERT INTO used_tokens (token_hash, purpose, used_at)
           SELECT ?, 'recovery', ?
           WHERE EXISTS (SELECT 1 FROM keysets WHERE id = ? AND account_id = ? AND version = ? AND revoked_at IS NULL)`
        ).bind(tokenHash, timestamp, keyset.id, account.id, keyset.version),
        factor.statement,
        c.env.DB.prepare(
          `UPDATE web_sessions SET revoked_at = ?
           WHERE account_id = ? AND revoked_at IS NULL
             AND EXISTS (SELECT 1 FROM totp_factors WHERE account_id = ? AND seed_ciphertext = ?)`
        ).bind(timestamp, account.id, account.id, factor.seedCiphertext)
      ]);
    } catch (cause) {
      const used = await c.env.DB.prepare("SELECT token_hash FROM used_tokens WHERE token_hash = ?").bind(tokenHash).first();
      if (used) {
        throw new ApiError(403, "TOKEN_ALREADY_USED", "That token has already been used.");
      }
      throw cause;
    }
    if (tokenInsert?.meta.changes !== 1) {
      throw new ApiError(409, "CREDENTIALS_CHANGED", "The vault's credentials changed. Retry recovery.");
    }
    await audit(c.env, { accountId: account.id, event: "auth.totp_recovered", actor: "system" });
    const session = await createWebSession(c, account.id, {
      totpVerified: true,
      verifiedCredentials: { keysetId: keyset.id, keysetVersion: keyset.version, totpSeedCiphertext: factor.seedCiphertext }
    });
    return c.json({ ok: true, session: { expiresAt: session.expiresAt } });
  });
}
