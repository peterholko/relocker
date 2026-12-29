import type { Hono } from "hono";

import { CLIENT_AUDIT_EVENTS, CLIENT_EVENT_COLLECTIONS, auditOnceSince, clientEventStatements, type ClientAuditEvent } from "../audit.js";
import { READABLE_COLLECTIONS, requireAuth, requireLiveActor, requireWebSession } from "../auth.js";
import type { AppType } from "../env.js";
import { ApiError, BODY_LIMITS, readJson } from "../http.js";
import { nowIso, secondsUntil } from "../time.js";
import { asRecord, uuidV4 } from "../validate.js";

const PAGE_SIZE = 100;
const MAX_BATCH = 100;
/**
 * Client events each device, or each browser session, may report per day (UTC). The apps
 * report one per fill, copy or reveal, and the Mac service batches what it did, so this is far
 * above ordinary use. It bounds what one stolen token can add: rows that bury the owner's real
 * entries, and a database grown until writes, sign-in included, fail.
 */
const CLIENT_EVENTS_PER_DAY = 2_000;

/** The UTC day the limit counts in, and when the next one starts. */
function today(timestamp: string): { start: string; end: string } {
  const start = new Date(timestamp);
  start.setUTCHours(0, 0, 0, 0);
  return { start: start.toISOString(), end: new Date(start.getTime() + 24 * 60 * 60_000).toISOString() };
}

export function registerAuditRoutes(app: Hono<AppType>): void {
  /**
   * Clients report what they did (filled, copied, signed); never which site,
   * host or repository. Accepts one event, or a batch of up to 100 as
   * `{ events: [...] }`. Batches are stamped with the upload time, so the
   * server doesn't learn when each one happened. Each event must be about a
   * collection the client can read, and each device or session has a daily
   * allowance (CLIENT_EVENTS_PER_DAY); a batch is recorded whole or not at all.
   */
  app.post("/api/audit", async (c) => {
    const auth = requireAuth(c);
    const body = await readJson(c, BODY_LIMITS.keyset);
    const entries: unknown[] = Array.isArray(body.events) ? body.events : [body];
    if (entries.length === 0 || entries.length > MAX_BATCH) {
      throw new ApiError(400, "INVALID_REQUEST", `events: send 1 to ${MAX_BATCH} events.`);
    }
    const readable = READABLE_COLLECTIONS[auth.clientType];
    const events = entries.map((entry, index) => {
      const record = asRecord(entry, `events[${index}]`);
      if (!(CLIENT_AUDIT_EVENTS as readonly unknown[]).includes(record.event)) {
        throw new ApiError(400, "INVALID_REQUEST", `events[${index}].event: not a client audit event.`);
      }
      const event = record.event as ClientAuditEvent;
      if (!CLIENT_EVENT_COLLECTIONS[event].some((name) => readable.includes(name))) {
        throw new ApiError(400, "INVALID_REQUEST", `events[${index}].event: not an event this client reports.`);
      }
      const itemId =
        record.itemId === undefined || record.itemId === null ? null : uuidV4(record.itemId, `events[${index}].itemId`);
      return { event, itemId };
    });
    const timestamp = nowIso();
    const day = today(timestamp);
    const [first] = await c.env.DB.batch(
      clientEventStatements(c.env, { accountId: auth.accountId, actor: auth, events, since: day.start, limit: CLIENT_EVENTS_PER_DAY })
    );
    if (first?.meta.changes !== 1) {
      await requireLiveActor(c.env, auth);
      // Once a day per device, so the owner sees in the log that some of its events were refused.
      await auditOnceSince(c.env, { accountId: auth.accountId, event: "audit.limit_reached", actor: auth }, day.start);
      throw new ApiError(429, "TOO_MANY_EVENTS", "This device has reported as many events as it may today.", {
        "Retry-After": String(secondsUntil(day.end, timestamp))
      });
    }
    return c.json({ ok: true, recorded: events.length }, 201);
  });

  /**
   * Newest first. Pages by insertion order (rowid), not timestamp, so events
   * written in the same millisecond keep their order and none are skipped.
   */
  app.get("/api/audit", async (c) => {
    const auth = requireWebSession(c);
    const before = c.req.query("before");
    if (before !== undefined && !/^\d{1,15}$/u.test(before)) {
      throw new ApiError(400, "INVALID_REQUEST", "before: expected a cursor from a previous page.");
    }
    const { results } = await c.env.DB.prepare(
      `SELECT rowid AS seq, id, event, actor_type, actor_id, client_type, item_id, created_at FROM audit_events
       WHERE account_id = ? AND rowid < ? ORDER BY rowid DESC LIMIT ?`
    )
      .bind(auth.accountId, before === undefined ? Number.MAX_SAFE_INTEGER : Number(before), PAGE_SIZE)
      .all<Record<string, string | number | null>>();
    return c.json({
      events: results.map((row) => ({
        id: row.id,
        event: row.event,
        actorType: row.actor_type,
        actorId: row.actor_id,
        clientType: row.client_type,
        itemId: row.item_id,
        createdAt: row.created_at
      })),
      before: results.length === PAGE_SIZE ? String(results[results.length - 1]!.seq) : null
    });
  });
}
