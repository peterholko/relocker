import type { Hono } from "hono";

import { audit } from "../audit.js";
import { liveActorCondition, rejectCrossSiteFetch, requireFreshWebSession, requireLiveActor, requireWebSession } from "../auth.js";
import type { AppType, AuthContext } from "../env.js";
import { ApiError, BODY_LIMITS, readJson, type AppContext } from "../http.js";
import { nowIso } from "../time.js";
import { getActiveKeyset, kdfResponse } from "../vault-state.js";

interface BackupRow {
  id: string;
  collection: string;
  row_version: number;
  ciphertext: string;
  created_at: string;
  updated_at: string;
}

/** Bound the D1 result, JSON serialization and response inside the Worker's memory limit. */
const MAX_BACKUP_CIPHERTEXT_BYTES = 16 * 1024 * 1024;
const MAX_BACKUP_ITEMS = 10_000;

/** Records an event only if the session behind it is still signed in, with a fresh TOTP, as it is written. */
async function recordFresh(c: AppContext, auth: AuthContext, event: "vault.exported" | "vault.backup_verified"): Promise<void> {
  const timestamp = nowIso();
  const actor = liveActorCondition(auth, timestamp, { fresh: true });
  const recorded = await c.env.DB.prepare(
    `INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
     SELECT ?, ?, ?, ?, ?, ?, NULL, ? WHERE ${actor.sql}`
  )
    .bind(crypto.randomUUID(), auth.accountId, event, auth.actorType, auth.actorId, auth.clientType, timestamp, ...actor.binds)
    .run();
  if (recorded.meta.changes !== 1) {
    await requireLiveActor(c.env, auth, { fresh: true });
    throw new ApiError(401, "AUTH_REQUIRED", "Sign in to continue.");
  }
}

function megabytes(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Backups and exports (design.md: Backups). Both need a fresh TOTP and are
 * recorded. The server only hands over ciphertext: the web app seals the
 * backup, or decrypts for an export, in the browser.
 */
export function registerBackupRoutes(app: Hono<AppType>): void {
  /**
   * Everything a backup holds: every collection's wrapped key, the `agent`
   * collection's included, and every live item's ciphertext in every
   * collection. The web app never decrypts the agent's; it only stores it.
   */
  app.get("/api/backup", async (c) => {
    rejectCrossSiteFetch(c);
    const auth = requireFreshWebSession(c);
    const keyset = await getActiveKeyset(c.env, auth.accountId);
    if (!keyset) {
      throw new ApiError(409, "NOT_SET_UP", "The vault isn't set up.");
    }
    // All reads share one database snapshot. The item query itself enforces the budget, so a
    // write between the size check and the query cannot make it load an unbounded result.
    const [budget, collectionRows, itemRows, currentKeyset] = await c.env.DB.batch([
      c.env.DB.prepare(
        `SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(ciphertext)), 0) AS bytes FROM items
         WHERE account_id = ? AND keyset_id = ? AND deleted_at IS NULL AND ciphertext IS NOT NULL`
      ).bind(auth.accountId, keyset.id),
      c.env.DB.prepare(
        "SELECT collection, wrapped_key, write_verifier FROM keyset_collections WHERE keyset_id = ? ORDER BY collection"
      ).bind(keyset.id),
      c.env.DB.prepare(
        `WITH budget AS (
           SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(ciphertext)), 0) AS bytes FROM items
           WHERE account_id = ? AND keyset_id = ? AND deleted_at IS NULL AND ciphertext IS NOT NULL
         )
         SELECT items.id, items.collection, items.row_version, items.ciphertext, items.created_at, items.updated_at
         FROM items CROSS JOIN budget
         WHERE items.account_id = ? AND items.keyset_id = ? AND items.deleted_at IS NULL
           AND items.ciphertext IS NOT NULL AND budget.bytes <= ? AND budget.count <= ?
         ORDER BY items.change_seq`
      ).bind(auth.accountId, keyset.id, auth.accountId, keyset.id, MAX_BACKUP_CIPHERTEXT_BYTES, MAX_BACKUP_ITEMS),
      c.env.DB.prepare(
        "SELECT id, version FROM keysets WHERE account_id = ? AND revoked_at IS NULL"
      ).bind(auth.accountId)
    ]);
    const current = currentKeyset?.results[0] as { id: string; version: number } | undefined;
    if (!current || current.id !== keyset.id || current.version !== keyset.version) {
      throw new ApiError(409, "KEYSET_CHANGED", "The vault's keys changed. Start the backup again.");
    }
    const size = budget?.results[0] as { count: number; bytes: number } | undefined;
    if ((size?.bytes ?? 0) > MAX_BACKUP_CIPHERTEXT_BYTES || (size?.count ?? 0) > MAX_BACKUP_ITEMS) {
      throw new ApiError(
        413,
        "BACKUP_TOO_LARGE",
        `The vault holds more than one encrypted backup can: ${size?.count ?? 0} items of at most ${MAX_BACKUP_ITEMS}, and ${megabytes(size?.bytes ?? 0)} of at most ${megabytes(MAX_BACKUP_CIPHERTEXT_BYTES)}. No backup was made.`
      );
    }
    const collections = (collectionRows?.results ?? []) as { collection: string; wrapped_key: string; write_verifier: string }[];
    const results = (itemRows?.results ?? []) as unknown as BackupRow[];
    await audit(c.env, { accountId: auth.accountId, event: "vault.backed_up", actor: auth });
    return c.json({
      keysetId: keyset.id,
      version: keyset.version,
      kdf: kdfResponse(keyset),
      collections: Object.fromEntries(
        collections.map((row) => [row.collection, { wrappedKey: row.wrapped_key, writeVerifier: row.write_verifier }])
      ),
      items: results.map((row) => ({
        id: row.id,
        collection: row.collection,
        rowVersion: row.row_version,
        ciphertext: row.ciphertext,
        createdAt: row.created_at,
        updatedAt: row.updated_at
      }))
    });
  });

  /**
   * What there is to back up, how close it is to what one backup can hold, and when a backup was
   * last handed out and last read back in full. Counts and times only, which the server has anyway.
   * The times go when their activity entries do (AUDIT_RETENTION_DAYS).
   */
  app.get("/api/backup/status", async (c) => {
    const auth = requireWebSession(c);
    const keyset = await getActiveKeyset(c.env, auth.accountId);
    if (!keyset) {
      throw new ApiError(409, "NOT_SET_UP", "The vault isn't set up.");
    }
    const [sizes, events] = await c.env.DB.batch([
      c.env.DB.prepare(
        `SELECT collection, COUNT(*) AS count, COALESCE(SUM(LENGTH(ciphertext)), 0) AS bytes FROM items
         WHERE account_id = ? AND keyset_id = ? AND deleted_at IS NULL AND ciphertext IS NOT NULL GROUP BY collection`
      ).bind(auth.accountId, keyset.id),
      c.env.DB.prepare(
        `SELECT event, MAX(created_at) AS at FROM audit_events
         WHERE account_id = ? AND event IN ('vault.backed_up', 'vault.backup_verified') GROUP BY event`
      ).bind(auth.accountId)
    ]);
    const rows = (sizes?.results ?? []) as { collection: string; count: number; bytes: number }[];
    const times = new Map(((events?.results ?? []) as { event: string; at: string }[]).map((row) => [row.event, row.at]));
    return c.json({
      keysetId: keyset.id,
      counts: Object.fromEntries(rows.map((row) => [row.collection, row.count])),
      items: rows.reduce((total, row) => total + row.count, 0),
      bytes: rows.reduce((total, row) => total + row.bytes, 0),
      limits: { items: MAX_BACKUP_ITEMS, bytes: MAX_BACKUP_CIPHERTEXT_BYTES },
      preparedAt: times.get("vault.backed_up") ?? null,
      verifiedAt: times.get("vault.backup_verified") ?? null
    });
  });

  /**
   * The web app opened a backup of this vault and read every item in it. Kept apart from
   * `vault.backed_up`, which only says the ciphertext was handed over. It is the browser's word:
   * the server never sees the file. It needs a fresh TOTP like the backup itself: a session left
   * signed in must not be able to say that a backup was checked when none was.
   */
  app.post("/api/backup/verified", async (c) => {
    const auth = requireFreshWebSession(c);
    const body = await readJson(c, BODY_LIMITS.auth);
    const keyset = await getActiveKeyset(c.env, auth.accountId);
    if (!keyset || body.keysetId !== keyset.id) {
      throw new ApiError(409, "KEYSET_CHANGED", "That backup isn't of this vault's current keys.");
    }
    await recordFresh(c, auth, "vault.backup_verified");
    return c.json({ ok: true }, 201);
  });

  /**
   * Records an unencrypted export before the web app builds it from what it
   * already holds. The server can't stop a browser that holds the keys; this
   * makes the export need a fresh TOTP and leaves a trace in the activity log.
   */
  app.post("/api/export", async (c) => {
    const auth = requireFreshWebSession(c);
    const body = await readJson(c, BODY_LIMITS.auth);
    if (body.format !== "json" && body.format !== "csv") {
      throw new ApiError(400, "INVALID_REQUEST", "format: json or csv.");
    }
    await recordFresh(c, auth, "vault.exported");
    return c.json({ ok: true });
  });
}
