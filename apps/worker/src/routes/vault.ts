import { isCollection, type Collection } from "@relocker/crypto";
import type { Hono } from "hono";

import { audit, auditOnceSince, auditStatement } from "../audit.js";
import {
  FRESH_TOTP_MINUTES,
  READABLE_COLLECTIONS,
  SESSION_IDLE_MINUTES,
  endLinkingCodes,
  liveActorCondition,
  rejectCrossSiteFetch,
  requireAuth,
  isFresh,
  requireDeletable,
  requireFreshWebSession,
  requireLiveActor,
  requireReadable,
  requireWritable
} from "../auth.js";
import type { AppType, AuthContext, Env } from "../env.js";
import { ApiError, BODY_LIMITS, readJson } from "../http.js";
import { addMinutes, nowIso } from "../time.js";
import {
  base64Url,
  collection,
  exactCollections,
  itemCiphertext,
  kdf,
  positiveInteger,
  secret32,
  uuidV4,
  wrappedKey
} from "../validate.js";
import { claimThrottleAttempt, releaseThrottleAttempt } from "../throttle.js";
import {
  authKeyMatches,
  getActiveKeyset,
  getKeysetCollections,
  kdfResponse,
  matchesVerifier,
  type KeysetRow
} from "../vault-state.js";

const SYNC_MAX_ROWS = 200;
/** Stop filling a sync page once its ciphertext passes this, well inside Worker memory. */
const SYNC_MAX_BYTES = 8 * 1024 * 1024;

interface ItemRow {
  id: string;
  keyset_id: string;
  collection: Collection;
  row_version: number;
  change_seq: number;
  ciphertext: string | null;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function itemResponse(row: ItemRow) {
  return {
    id: row.id,
    keysetId: row.keyset_id,
    collection: row.collection,
    rowVersion: row.row_version,
    changeSeq: row.change_seq,
    ciphertext: row.ciphertext,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at
  };
}

async function requireActiveKeyset(env: Env, accountId: string): Promise<KeysetRow> {
  const keyset = await getActiveKeyset(env, accountId);
  if (!keyset) {
    throw new ApiError(409, "NOT_SET_UP", "The vault hasn't been set up yet.");
  }
  return keyset;
}

/**
 * Item writes must target the active keyset and carry the collection's
 * write proof, so a stolen device token alone can't overwrite items. Returns
 * the verifier the proof matched, for the write to check again (PROOF_HOLDS).
 */
async function requireWriteProof(
  env: Env,
  auth: AuthContext,
  keysetId: string,
  target: Collection,
  proof: Uint8Array
): Promise<string> {
  const keyset = await requireActiveKeyset(env, auth.accountId);
  if (keyset.id !== keysetId) {
    throw new ApiError(409, "KEYSET_CHANGED", "The vault's keys changed. Sync and unlock again.");
  }
  const row = await env.DB.prepare(
    "SELECT write_verifier FROM keyset_collections WHERE keyset_id = ? AND collection = ?"
  )
    .bind(keysetId, target)
    .first<{ write_verifier: string }>();
  if (!row || !(await matchesVerifier(proof, row.write_verifier))) {
    throw new ApiError(403, "INVALID_WRITE_PROOF", "The write proof doesn't match this collection.");
  }
  return row.write_verifier;
}

/**
 * The write proof as a condition of the write itself: the collection still has, in the active
 * keyset, the verifier the proof matched. The check above is a separate read, and the `agent`
 * collection can be removed between it and the write; without this the item would land, live,
 * in a collection the keyset no longer has. Binds: keyset ID, collection, verifier, account ID.
 */
const PROOF_HOLDS = `EXISTS (
  SELECT 1 FROM keyset_collections JOIN keysets ON keysets.id = keyset_collections.keyset_id
  WHERE keyset_collections.keyset_id = ? AND keyset_collections.collection = ? AND keyset_collections.write_verifier = ?
    AND keysets.account_id = ? AND keysets.revoked_at IS NULL
)`;

/**
 * Why a write changed nothing: the actor's own error if it died meanwhile, then the proof's own
 * answer if it no longer holds (the keys changed, or the collection is gone), and otherwise the item's.
 */
async function refusedWrite(
  env: Env,
  auth: AuthContext,
  keysetId: string,
  target: Collection,
  proof: Uint8Array,
  otherwise: () => Promise<ApiError> | ApiError,
  options: { fresh?: boolean } = {}
): Promise<ApiError> {
  try {
    await requireLiveActor(env, auth, options);
    await requireWriteProof(env, auth, keysetId, target, proof);
  } catch (error) {
    if (error instanceof ApiError) {
      return error;
    }
    throw error;
  }
  return otherwise();
}

/** After a failed compare-and-swap: was the item missing, or just changed? */
async function conflictOrMissing(env: Env, accountId: string, id: string, target: Collection): Promise<ApiError> {
  const existing = await env.DB.prepare(
    "SELECT row_version FROM items WHERE id = ? AND account_id = ? AND collection = ? AND deleted_at IS NULL"
  )
    .bind(id, accountId, target)
    .first<{ row_version: number }>();
  return existing
    ? new ApiError(409, "VERSION_CONFLICT", "The item changed since it was read. Sync and try again.")
    : new ApiError(404, "ITEM_NOT_FOUND", "No such item.");
}

function parseSince(value: string | undefined): number {
  if (value === undefined || value === "") {
    return 0;
  }
  if (!/^\d{1,15}$/u.test(value)) {
    throw new ApiError(400, "INVALID_REQUEST", "since: expected a non-negative integer.");
  }
  return Number(value);
}

export function registerVaultRoutes(app: Hono<AppType>): void {
  app.get("/api/keyset", async (c) => {
    const auth = requireAuth(c);
    const keyset = await requireActiveKeyset(c.env, auth.accountId);
    const allowed = READABLE_COLLECTIONS[auth.clientType];
    const collections = Object.fromEntries(
      (await getKeysetCollections(c.env, keyset.id))
        .filter((row) => allowed.includes(row.collection))
        .map((row) => [row.collection, { wrappedKey: row.wrapped_key, writeVerifier: row.write_verifier }])
    );
    // Recorded the first time each device reads the current keys: after linking, or after
    // a password or Secret Key change. The Apple apps read them on every sync to check
    // their pins, which would otherwise add an entry each time the app opens.
    if (auth.actorType === "device") {
      await auditOnceSince(c.env, { accountId: auth.accountId, event: "keyset.read", actor: auth }, keyset.updated_at);
    }
    return c.json({
      keysetId: keyset.id,
      version: keyset.version,
      kdf: kdfResponse(keyset),
      collections,
      updatedAt: keyset.updated_at
    });
  });

  /**
   * Every collection's wrapped key, including `agent`, for the web app's
   * master password or Secret Key change: every key must be re-wrapped under
   * the new muk. Needs a fresh TOTP, and is the only way the web app sees
   * the `agent` key.
   */
  app.get("/api/keyset/rewrap", async (c) => {
    rejectCrossSiteFetch(c);
    const auth = requireFreshWebSession(c);
    const keyset = await requireActiveKeyset(c.env, auth.accountId);
    const collections = Object.fromEntries(
      (await getKeysetCollections(c.env, keyset.id)).map((row) => [
        row.collection,
        { wrappedKey: row.wrapped_key, writeVerifier: row.write_verifier }
      ])
    );
    await audit(c.env, { accountId: auth.accountId, event: "keyset.rewrap_read", actor: auth });
    return c.json({ keysetId: keyset.id, version: keyset.version, kdf: kdfResponse(keyset), collections });
  });

  /**
   * Changes the master password or Secret Key: new KDF parameters, a new
   * authKey verifier and every collection key re-wrapped. The write proofs
   * show the client holds every collection key; the server can't check the
   * new wrapping, so the client must unwrap it again before sending.
   *
   * Compare-and-swap on the keyset version, with exactly the collections
   * the keyset has, so a concurrently added collection can't be left
   * wrapped under the old password.
   */
  app.put("/api/keyset", async (c) => {
    const auth = requireFreshWebSession(c);
    const body = await readJson(c, BODY_LIMITS.keyset);
    const keyset = await requireActiveKeyset(c.env, auth.accountId);
    if (uuidV4(body.keysetId, "keysetId") !== keyset.id) {
      throw new ApiError(409, "KEYSET_CHANGED", "The vault's keys changed. Unlock again.");
    }
    const expectedVersion = positiveInteger(body.expectedVersion, "expectedVersion");
    // A stale version is a conflict, whatever else is wrong with the request: the client should
    // fetch the keyset again (a collection may have been added since).
    if (expectedVersion !== keyset.version) {
      throw new ApiError(409, "KEYSET_VERSION_CONFLICT", "The vault's keys changed meanwhile. Fetch the keyset and retry.");
    }
    const kdfInput = kdf(body.kdf);
    if (kdfInput.salt === keyset.kdf_salt) {
      throw new ApiError(400, "INVALID_REQUEST", "kdf.salt: a new salt is required.");
    }
    const authVerifier = base64Url(body.authVerifier, "authVerifier", 32).text;
    const stored = await getKeysetCollections(c.env, keyset.id);
    const names = stored.map((row) => row.collection);
    const collections = exactCollections(body.collections, "collections", names, (entry, field) => ({
      wrappedKey: wrappedKey(entry.wrappedKey, `${field}.wrappedKey`),
      writeProof: secret32(entry.writeProof, `${field}.writeProof`).bytes
    }));
    for (const row of stored) {
      if (!(await matchesVerifier(collections.get(row.collection)!.writeProof, row.write_verifier))) {
        throw new ApiError(403, "INVALID_WRITE_PROOF", `The write proof for ${row.collection} doesn't match.`);
      }
    }

    const timestamp = nowIso();
    const changeId = crypto.randomUUID();
    const idleCutoff = addMinutes(timestamp, -SESSION_IDLE_MINUTES);
    const freshCutoff = addMinutes(timestamp, -FRESH_TOTP_MINUTES);
    const db = c.env.DB;
    // Every statement after the first applies only if the first won the
    // compare-and-swap (it set change_id to ours), all in one transaction.
    const won = "(SELECT change_id FROM keysets WHERE id = ?) = ?";
    const [swap] = await db.batch([
      db.prepare(
        `UPDATE keysets SET kdf_algorithm = ?, kdf_iterations = ?, kdf_salt = ?, auth_verifier = ?,
           version = version + 1, change_id = ?, updated_at = ?
         WHERE id = ? AND revoked_at IS NULL AND version = ?
           AND EXISTS (
             SELECT 1 FROM web_sessions
             WHERE id = ? AND account_id = ? AND revoked_at IS NULL
               AND expires_at > ? AND last_used_at > ?
               AND totp_verified_at IS NOT NULL AND totp_verified_at > ?
           )`
      ).bind(
        kdfInput.algorithm,
        kdfInput.iterations,
        kdfInput.salt,
        authVerifier,
        changeId,
        timestamp,
        keyset.id,
        expectedVersion,
        auth.actorId,
        auth.accountId,
        timestamp,
        idleCutoff,
        freshCutoff
      ),
      ...names.map((name) =>
        db.prepare(`UPDATE keyset_collections SET wrapped_key = ? WHERE keyset_id = ? AND collection = ? AND ${won}`).bind(
          collections.get(name)!.wrappedKey,
          keyset.id,
          name,
          keyset.id,
          changeId
        )
      ),
      // Other browsers were unlocked with the old master password; sign them out.
      db.prepare(
        `UPDATE web_sessions SET revoked_at = ? WHERE account_id = ? AND id != ? AND revoked_at IS NULL AND ${won}`
      ).bind(timestamp, auth.accountId, auth.actorId, keyset.id, changeId),
      endLinkingCodes(c.env, auth.accountId, { sql: won, binds: [keyset.id, changeId] })
    ]);
    if (swap?.meta.changes !== 1) {
      await requireLiveActor(c.env, auth, { fresh: true });
      throw new ApiError(409, "KEYSET_VERSION_CONFLICT", "The vault's keys changed meanwhile. Unlock again and retry.");
    }
    await audit(c.env, { accountId: auth.accountId, event: "keyset.updated", actor: auth });
    return c.json({ ok: true, version: expectedVersion + 1, updatedAt: timestamp });
  });

  /**
   * Adds a collection to the active keyset. Only the `agent` collection is
   * added this way, by the Mac service when it first links; setup creates the
   * core three. Refused if it already exists, and compare-and-swap on the
   * keyset version like a master password change.
   */
  app.post("/api/keyset/collections", async (c) => {
    const auth = requireAuth(c);
    if (auth.clientType !== "agent") {
      throw new ApiError(403, "COLLECTION_NOT_ALLOWED", "Only the Mac service adds its collection.");
    }
    const body = await readJson(c, BODY_LIMITS.keyset);
    const keyset = await requireActiveKeyset(c.env, auth.accountId);
    if (uuidV4(body.keysetId, "keysetId") !== keyset.id) {
      throw new ApiError(409, "KEYSET_CHANGED", "The vault's keys changed. Unlock again.");
    }
    const expectedVersion = positiveInteger(body.expectedVersion, "expectedVersion");
    if (expectedVersion !== keyset.version) {
      throw new ApiError(409, "KEYSET_VERSION_CONFLICT", "The vault's keys changed meanwhile. Fetch the keyset and retry.");
    }
    // The agent proves the master password and Secret Key (it derives muk to wrap the key, so it
    // has authKey too): one approved link alone can't plant a collection nobody can open.
    await claimThrottleAttempt(c, "collection");
    if (!(await authKeyMatches(body.authKey, keyset))) {
      throw new ApiError(401, "INVALID_CREDENTIALS", "The master password or Secret Key is wrong.");
    }
    await releaseThrottleAttempt(c, "collection");
    const target = collection(body.collection);
    if (target !== "agent") {
      throw new ApiError(400, "INVALID_REQUEST", "collection: only agent can be added.");
    }
    const entry = {
      wrappedKey: wrappedKey(body.wrappedKey, "wrappedKey"),
      writeVerifier: base64Url(body.writeVerifier, "writeVerifier", 32).text
    };
    if ((await getKeysetCollections(c.env, keyset.id)).some((row) => row.collection === target)) {
      throw new ApiError(409, "COLLECTION_EXISTS", "That collection already exists.");
    }

    const timestamp = nowIso();
    const changeId = crypto.randomUUID();
    const db = c.env.DB;
    const [swap, inserted] = await db.batch([
      db.prepare(
        `UPDATE keysets SET version = version + 1, change_id = ?, updated_at = ?
         WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND version = ?
           AND EXISTS (
             SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND expires_at > ?
           )`
      ).bind(changeId, timestamp, keyset.id, auth.accountId, keyset.version, auth.actorId, auth.accountId, timestamp),
      db.prepare(
        `INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier)
         SELECT ?, ?, ?, ? WHERE (SELECT change_id FROM keysets WHERE id = ?) = ?
         ON CONFLICT(keyset_id, collection) DO NOTHING
         RETURNING collection`
      ).bind(keyset.id, target, entry.wrappedKey, entry.writeVerifier, keyset.id, changeId)
    ]);
    if (swap?.meta.changes !== 1) {
      await requireLiveActor(c.env, auth);
      throw new ApiError(409, "KEYSET_VERSION_CONFLICT", "The vault's keys changed meanwhile. Fetch the keyset and retry.");
    }
    if ((inserted?.results.length ?? 0) !== 1) {
      throw new ApiError(409, "COLLECTION_EXISTS", "That collection already exists.");
    }
    await audit(c.env, { accountId: auth.accountId, event: "keyset.collection_added", actor: auth });
    return c.json({ ok: true, version: keyset.version + 1 }, 201);
  });

  /**
   * Removes the `agent` collection while it holds no live items, with a fresh
   * TOTP and a keyset compare-and-swap: the way out of an agent collection
   * that doesn't open (a bad first link), which would otherwise block every
   * master password change. The Mac service adds it again when it next links.
   */
  app.delete("/api/keyset/collections/agent", async (c) => {
    const auth = requireFreshWebSession(c);
    const body = await readJson(c, BODY_LIMITS.auth);
    const keyset = await requireActiveKeyset(c.env, auth.accountId);
    const expectedVersion = positiveInteger(body.expectedVersion, "expectedVersion");
    const live = await c.env.DB.prepare(
      "SELECT COUNT(*) AS count FROM items WHERE keyset_id = ? AND collection = 'agent' AND deleted_at IS NULL"
    )
      .bind(keyset.id)
      .first<{ count: number }>();
    if ((live?.count ?? 0) > 0) {
      throw new ApiError(409, "COLLECTION_NOT_EMPTY", "The Mac service's collection still has items.");
    }
    const db = c.env.DB;
    const present = await db
      .prepare("SELECT 1 AS present FROM keyset_collections WHERE keyset_id = ? AND collection = 'agent'")
      .bind(keyset.id)
      .first<{ present: number }>();
    if (!present) {
      throw new ApiError(404, "COLLECTION_NOT_FOUND", "There's no Mac service collection.");
    }
    const timestamp = nowIso();
    const changeId = crypto.randomUUID();
    const actor = liveActorCondition(auth, timestamp, { fresh: true });
    // The version moves only if there is a collection to remove: a request for one that's already
    // gone must not make a master password change under way look like a conflict.
    const [swap] = await db.batch([
      db.prepare(
        `UPDATE keysets SET version = version + 1, change_id = ?, updated_at = ?
         WHERE id = ? AND account_id = ? AND revoked_at IS NULL AND version = ?
           AND EXISTS (SELECT 1 FROM keyset_collections WHERE keyset_id = ? AND collection = 'agent')
           AND NOT EXISTS (SELECT 1 FROM items WHERE keyset_id = ? AND collection = 'agent' AND deleted_at IS NULL)
           AND ${actor.sql}`
      ).bind(changeId, timestamp, keyset.id, auth.accountId, expectedVersion, keyset.id, keyset.id, ...actor.binds),
      db.prepare(
        `DELETE FROM keyset_collections WHERE keyset_id = ? AND collection = 'agent'
           AND (SELECT change_id FROM keysets WHERE id = ?) = ?`
      ).bind(keyset.id, keyset.id, changeId)
    ]);
    if (swap?.meta.changes !== 1) {
      await requireLiveActor(c.env, auth, { fresh: true });
      throw new ApiError(409, "KEYSET_VERSION_CONFLICT", "The vault's keys changed meanwhile. Fetch the keyset and retry.");
    }
    await audit(c.env, { accountId: auth.accountId, event: "keyset.collection_removed", actor: auth });
    return c.json({ ok: true, version: expectedVersion + 1 });
  });

  /**
   * Everything that changed after `since`, oldest first, for the collections
   * this client may read. Clients treat a `cursor` lower than their own as
   * a rolled-back server and stop trusting it.
   */
  app.get("/api/sync", async (c) => {
    const auth = requireAuth(c);
    const since = parseSince(c.req.query("since"));
    const requested = c.req.query("collections");
    let collections: readonly Collection[] = READABLE_COLLECTIONS[auth.clientType];
    if (requested) {
      const names = requested.split(",");
      if (!names.every(isCollection)) {
        throw new ApiError(400, "INVALID_REQUEST", "collections: unknown collection.");
      }
      for (const name of names) {
        requireReadable(auth, name);
      }
      collections = [...new Set(names)];
    }
    const keyset = await requireActiveKeyset(c.env, auth.accountId);

    const db = c.env.DB;
    const placeholders = collections.map(() => "?").join(", ");
    // One batch is one transaction: the counter and the rows come from the same snapshot.
    //
    // The page is chosen from the rows' sizes, and only its own rows' ciphertext is read: the
    // first row, then each next one while the page stays within SYNC_MAX_BYTES, up to
    // SYNC_MAX_ROWS. The rows just past it come back without ciphertext, to tell the client
    // there is more. Reading every candidate's ciphertext first could mean 201 items of up to
    // 350 KB each, more than a Worker's memory.
    const [counter, page] = await db.batch([
      db.prepare("SELECT change_seq FROM accounts WHERE id = ?").bind(auth.accountId),
      db.prepare(
        `WITH candidates AS (
           SELECT id, change_seq, COALESCE(LENGTH(ciphertext), 0) AS size
           FROM items WHERE account_id = ? AND collection IN (${placeholders}) AND change_seq > ?
           ORDER BY change_seq LIMIT ?
         ), running AS (
           SELECT id, ROW_NUMBER() OVER (ORDER BY change_seq) AS position,
             SUM(size) OVER (ORDER BY change_seq ROWS UNBOUNDED PRECEDING) AS total
           FROM candidates
         ), chosen AS (
           SELECT id, position <= ? AND (position = 1 OR total <= ?) AS in_page FROM running
         )
         SELECT items.id, items.keyset_id, items.collection, items.row_version, items.change_seq,
           CASE WHEN chosen.in_page THEN items.ciphertext END AS ciphertext,
           items.created_at, items.updated_at, items.deleted_at, chosen.in_page
         FROM chosen JOIN items ON items.id = chosen.id
         ORDER BY items.change_seq`
      ).bind(auth.accountId, ...collections, since, SYNC_MAX_ROWS + 1, SYNC_MAX_ROWS, SYNC_MAX_BYTES)
    ]);
    const changeSeq = (counter?.results[0] as { change_seq: number } | undefined)?.change_seq ?? 0;
    const rows = (page?.results ?? []) as unknown as (ItemRow & { in_page: number })[];

    const items = rows.filter((row) => row.in_page).map(itemResponse);
    const hasMore = items.length < rows.length;
    return c.json({
      keysetId: keyset.id,
      items,
      hasMore,
      cursor: hasMore ? items[items.length - 1]!.changeSeq : changeSeq
    });
  });

  app.post("/api/items", async (c) => {
    const auth = requireAuth(c);
    const body = await readJson(c, BODY_LIMITS.item);
    const id = uuidV4(body.id, "id");
    const target = collection(body.collection);
    requireWritable(auth, target);
    const keysetId = uuidV4(body.keysetId, "keysetId");
    const ciphertext = itemCiphertext(body.ciphertext);
    const proof = secret32(body.writeProof, "writeProof").bytes;
    const verifier = await requireWriteProof(c.env, auth, keysetId, target, proof);

    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp);
    const db = c.env.DB;
    // The counter bump runs even if the insert loses to an ID conflict; a gap in change_seq is harmless.
    const [, inserted] = await db.batch([
      db.prepare(`UPDATE accounts SET change_seq = change_seq + 1 WHERE id = ? AND ${actor.sql}`).bind(auth.accountId, ...actor.binds),
      db.prepare(
        `INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
         SELECT ?, id, ?, ?, 1, change_seq, ?, ?, ? FROM accounts WHERE id = ? AND ${PROOF_HOLDS} AND ${actor.sql}
         ON CONFLICT(id) DO NOTHING
         RETURNING row_version, change_seq`
      ).bind(id, keysetId, target, ciphertext, timestamp, timestamp, auth.accountId, keysetId, target, verifier, auth.accountId, ...actor.binds)
    ]);
    const row = inserted?.results[0] as { row_version: number; change_seq: number } | undefined;
    if (!row) {
      throw await refusedWrite(c.env, auth, keysetId, target, proof, () => new ApiError(409, "ITEM_EXISTS", "An item with that ID already exists."));
    }
    await audit(c.env, { accountId: auth.accountId, event: "item.created", actor: auth, itemId: id });
    return c.json({ id, rowVersion: row.row_version, changeSeq: row.change_seq, updatedAt: timestamp }, 201);
  });

  app.put("/api/items/:id", async (c) => {
    const auth = requireAuth(c);
    const id = uuidV4(c.req.param("id"), "id");
    const body = await readJson(c, BODY_LIMITS.item);
    const target = collection(body.collection);
    requireWritable(auth, target);
    const keysetId = uuidV4(body.keysetId, "keysetId");
    const expected = positiveInteger(body.expectedRowVersion, "expectedRowVersion");
    const ciphertext = itemCiphertext(body.ciphertext);
    const proof = secret32(body.writeProof, "writeProof").bytes;
    const verifier = await requireWriteProof(c.env, auth, keysetId, target, proof);

    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp);
    const db = c.env.DB;
    // The client sealed this ciphertext for version expected + 1; the
    // compare-and-swap stores exactly that version or nothing.
    const [, updated] = await db.batch([
      db.prepare(`UPDATE accounts SET change_seq = change_seq + 1 WHERE id = ? AND ${actor.sql}`).bind(auth.accountId, ...actor.binds),
      db.prepare(
        `UPDATE items SET ciphertext = ?, row_version = row_version + 1, updated_at = ?,
           change_seq = (SELECT change_seq FROM accounts WHERE id = ?)
         WHERE id = ? AND account_id = ? AND collection = ? AND keyset_id = ? AND row_version = ? AND deleted_at IS NULL
           AND ${PROOF_HOLDS} AND ${actor.sql}
         RETURNING row_version, change_seq`
      ).bind(ciphertext, timestamp, auth.accountId, id, auth.accountId, target, keysetId, expected, keysetId, target, verifier, auth.accountId, ...actor.binds)
    ]);
    const row = updated?.results[0] as { row_version: number; change_seq: number } | undefined;
    if (!row) {
      throw await refusedWrite(c.env, auth, keysetId, target, proof, () => conflictOrMissing(c.env, auth.accountId, id, target));
    }
    await audit(c.env, { accountId: auth.accountId, event: "item.updated", actor: auth, itemId: id });
    return c.json({ id, rowVersion: row.row_version, changeSeq: row.change_seq, updatedAt: timestamp });
  });

  /** Drops the ciphertext and leaves a tombstone, so other devices learn of the delete. */
  app.delete("/api/items/:id", async (c) => {
    const auth = requireAuth(c);
    const id = uuidV4(c.req.param("id"), "id");
    const body = await readJson(c, BODY_LIMITS.auth);
    const target = collection(body.collection);
    requireDeletable(auth, target);
    // The web app needs a fresh TOTP; the agent isn't a web session, and the
    // collection's write proof (checked below) is its gate.
    if (auth.actorType === "web_session" && !isFresh(auth)) {
      throw new ApiError(403, "FRESH_TOTP_REQUIRED", "Enter a current TOTP code to continue.");
    }
    const keysetId = uuidV4(body.keysetId, "keysetId");
    const expected = positiveInteger(body.expectedRowVersion, "expectedRowVersion");
    const proof = secret32(body.writeProof, "writeProof").bytes;
    const verifier = await requireWriteProof(c.env, auth, keysetId, target, proof);

    const timestamp = nowIso();
    const requireFresh = auth.actorType === "web_session";
    const actor = liveActorCondition(auth, timestamp, { fresh: requireFresh });
    const db = c.env.DB;
    const [, deleted] = await db.batch([
      db.prepare(`UPDATE accounts SET change_seq = change_seq + 1 WHERE id = ? AND ${actor.sql}`).bind(auth.accountId, ...actor.binds),
      db.prepare(
        `UPDATE items SET ciphertext = NULL, deleted_at = ?, row_version = row_version + 1, updated_at = ?,
           change_seq = (SELECT change_seq FROM accounts WHERE id = ?)
         WHERE id = ? AND account_id = ? AND collection = ? AND keyset_id = ? AND row_version = ? AND deleted_at IS NULL
           AND ${PROOF_HOLDS} AND ${actor.sql}
         RETURNING row_version, change_seq`
      ).bind(timestamp, timestamp, auth.accountId, id, auth.accountId, target, keysetId, expected, keysetId, target, verifier, auth.accountId, ...actor.binds)
    ]);
    const row = deleted?.results[0] as { row_version: number; change_seq: number } | undefined;
    if (!row) {
      throw await refusedWrite(c.env, auth, keysetId, target, proof, () => conflictOrMissing(c.env, auth.accountId, id, target), { fresh: requireFresh });
    }
    await audit(c.env, { accountId: auth.accountId, event: "item.deleted", actor: auth, itemId: id });
    return c.json({ id, rowVersion: row.row_version, changeSeq: row.change_seq, deletedAt: timestamp });
  });
}
