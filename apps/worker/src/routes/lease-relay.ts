import type { Hono } from "hono";

import { liveActorCondition, requireAuth, requireLiveActor } from "../auth.js";
import { macServiceEnabled } from "../device-authorization.js";
import type { AppType, AuthContext, DeviceClientType } from "../env.js";
import { ApiError, BODY_LIMITS, readJson, type AppContext } from "../http.js";
import { addMinutes, nowIso, secondsUntil } from "../time.js";
import { base64Url, uuidV4 } from "../validate.js";

/**
 * Carries lease requests from the Mac service to the owner's iPhone, and the answers back
 * (docs/ssh-and-agent-credentials.md). The server is a letterbox: what it holds is sealed to the
 * two devices, it can't tell an approval from a decline, and the Mac starts a lease only on the
 * iPhone's signature over the exact request it is holding. So the worst a server can do here is
 * lose or delay a message.
 */

/** How long a request waits for its answer, as at the Mac (LeaseRequest.lifetime), and an offer for its Mac. */
export const RELAY_TTL_MINUTES = 10;

// The sizes of RelockerLeases' sealed format (LeaseRelay.swift). Anything else is a client that
// forgot to pad, or a message that was cut short.
/** ML-KEM-1024's encapsulation, a nonce and a tag: what surrounds a request's padded blocks. */
const REQUEST_OVERHEAD = 1568 + 12 + 16;
const REQUEST_BLOCK = 1024;
/** 32 KiB of request and the four bytes of its length. */
const MAX_REQUEST_BLOCKS = 33;
/** A nonce, the answer's kind, the request's number, an ML-DSA-87 signature, and a tag. */
const ANSWER_LENGTH = 12 + 1 + 16 + 4627 + 16;
/** An ML-DSA-87 and an ML-KEM-1024 public key. */
const PHONE_KEYS_LENGTH = 2592 + 1568;

const RESULTS = ["started", "refused", "expired"] as const;
type Result = (typeof RESULTS)[number];

interface RelayRow {
  id: string;
  phone_id: string;
  content: string;
  answer: string | null;
  result: Result | null;
  expires_at: string;
}

/**
 * The device asking, if it is of the kind this route is for. A server with the Mac service
 * turned off answers an iPhone as one without the feature does. The Mac never gets that far:
 * its token is refused with MAC_SERVICE_OFF.
 */
function requireRelayClient(c: AppContext, clientType: DeviceClientType): AuthContext {
  const auth = requireAuth(c);
  if (!macServiceEnabled(c.env)) {
    throw new ApiError(404, "NOT_FOUND", "Not found.");
  }
  if (auth.clientType !== clientType) {
    throw new ApiError(403, "CLIENT_NOT_ALLOWED", "This client can't do that.");
  }
  return auth;
}

function sealedRequest(value: unknown): string {
  const { text, bytes } = base64Url(value, "sealed");
  const padded = bytes.length - REQUEST_OVERHEAD;
  if (padded < REQUEST_BLOCK || padded > MAX_REQUEST_BLOCKS * REQUEST_BLOCK || padded % REQUEST_BLOCK !== 0) {
    throw new ApiError(400, "INVALID_REQUEST", "sealed: a sealed request never has that length.");
  }
  return text;
}

/** Writes the one row of its kind, replacing the last, if the sender (and the iPhone it names) still may. */
async function replaceRow(
  c: AppContext,
  auth: AuthContext,
  row: { kind: "request" | "phone-key"; id: string; phoneId: string; content: string }
): Promise<boolean> {
  const timestamp = nowIso();
  const actor = liveActorCondition(auth, timestamp);
  const written = await c.env.DB.prepare(
    `INSERT INTO lease_relay (account_id, kind, id, sender_id, phone_id, content, answer, result, expires_at)
     SELECT ?, ?, ?, ?, ?, ?, NULL, NULL, ?
     WHERE ${actor.sql} AND EXISTS (
       SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND client_type = 'ios' AND revoked_at IS NULL AND expires_at > ?
     )
     ON CONFLICT (account_id, kind) DO UPDATE SET
       id = excluded.id, sender_id = excluded.sender_id, phone_id = excluded.phone_id, content = excluded.content,
       answer = NULL, result = NULL, expires_at = excluded.expires_at`
  )
    .bind(
      auth.accountId,
      row.kind,
      row.id,
      auth.actorId,
      row.phoneId,
      row.content,
      addMinutes(timestamp, RELAY_TTL_MINUTES),
      ...actor.binds,
      row.phoneId,
      auth.accountId,
      timestamp
    )
    .run();
  return written.meta.changes === 1;
}

export function registerLeaseRelayRoutes(app: Hono<AppType>): void {
  // MARK: Enrolling. The owner types the keys' fingerprint at the Mac from the iPhone's screen, so
  // a server that puts its own keys here gets nowhere.

  app.put("/api/lease-relay/phone-key", async (c) => {
    const auth = requireRelayClient(c, "ios");
    const body = await readJson(c, BODY_LIMITS.leaseRelay);
    const keys = base64Url(body.keys, "keys", PHONE_KEYS_LENGTH).text;
    if (!(await replaceRow(c, auth, { kind: "phone-key", id: crypto.randomUUID(), phoneId: auth.actorId, content: keys }))) {
      await requireLiveActor(c.env, auth);
      throw new ApiError(409, "TRY_AGAIN", "The keys weren't stored. Try again.");
    }
    return c.json({ ok: true, expiresIn: RELAY_TTL_MINUTES * 60 });
  });

  app.get("/api/lease-relay/phone-key", async (c) => {
    const auth = requireRelayClient(c, "agent");
    const timestamp = nowIso();
    const row = await c.env.DB.prepare(
      "SELECT phone_id, content, expires_at FROM lease_relay WHERE account_id = ? AND kind = 'phone-key' AND expires_at > ?"
    )
      .bind(auth.accountId, timestamp)
      .first<Pick<RelayRow, "phone_id" | "content" | "expires_at">>();
    return c.json({
      offer: row ? { device: row.phone_id, keys: row.content, expiresIn: secondsUntil(row.expires_at, timestamp) } : null
    });
  });

  // MARK: A request: the Mac's side.

  app.put("/api/lease-relay/request", async (c) => {
    const auth = requireRelayClient(c, "agent");
    const body = await readJson(c, BODY_LIMITS.leaseRelay);
    const id = uuidV4(body.id, "id");
    const phoneId = uuidV4(body.device, "device");
    if (!(await replaceRow(c, auth, { kind: "request", id, phoneId, content: sealedRequest(body.sealed) }))) {
      await requireLiveActor(c.env, auth);
      // The Mac says which at once, instead of waiting ten minutes for an iPhone that can't ask.
      const phone = await c.env.DB.prepare(
        "SELECT revoked_at FROM devices WHERE id = ? AND account_id = ? AND client_type = 'ios'"
      )
        .bind(phoneId, auth.accountId)
        .first<{ revoked_at: string | null }>();
      throw phone && phone.revoked_at === null
        ? new ApiError(409, "PHONE_LINK_EXPIRED", "That iPhone's link to this vault ran out.")
        : new ApiError(409, "PHONE_REMOVED", "That iPhone isn't linked to this vault.");
    }
    return c.json({ ok: true, expiresIn: RELAY_TTL_MINUTES * 60 });
  });

  /** How the Mac's request stands. Only the answer's presence is the server's to know. */
  app.get("/api/lease-relay/request/:id", async (c) => {
    const auth = requireRelayClient(c, "agent");
    const row = await c.env.DB.prepare(
      `SELECT answer FROM lease_relay
       WHERE account_id = ? AND kind = 'request' AND id = ? AND sender_id = ? AND result IS NULL AND expires_at > ?`
    )
      .bind(auth.accountId, uuidV4(c.req.param("id"), "id"), auth.actorId, nowIso())
      .first<{ answer: string | null }>();
    if (!row) {
      return c.json({ state: "gone" });
    }
    return c.json(row.answer === null ? { state: "waiting" } : { state: "answered", answer: row.answer });
  });

  /**
   * What became of the request, for the iPhone to show. What was carried is emptied in the same
   * step: nobody needs it any more. The row stays ten minutes from then, so that an answer given
   * in the request's last seconds still gets its result.
   */
  app.put("/api/lease-relay/request/:id/result", async (c) => {
    const auth = requireRelayClient(c, "agent");
    const id = uuidV4(c.req.param("id"), "id");
    const { result } = await readJson(c, BODY_LIMITS.auth);
    if (!RESULTS.some((known) => known === result)) {
      throw new ApiError(400, "INVALID_REQUEST", `result: expected one of ${RESULTS.join(", ")}.`);
    }
    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp);
    const written = await c.env.DB.prepare(
      `UPDATE lease_relay SET result = ?, content = '', answer = NULL, expires_at = ?
       WHERE account_id = ? AND kind = 'request' AND id = ? AND sender_id = ? AND result IS NULL AND ${actor.sql}`
    )
      .bind(result, addMinutes(timestamp, RELAY_TTL_MINUTES), auth.accountId, id, auth.actorId, ...actor.binds)
      .run();
    if (written.meta.changes !== 1) {
      await requireLiveActor(c.env, auth);
      throw new ApiError(404, "REQUEST_GONE", "No such request.");
    }
    return c.json({ ok: true });
  });

  /** Withdraws a request. Doing it twice, or to one that is already gone, is fine. */
  app.delete("/api/lease-relay/request/:id", async (c) => {
    const auth = requireRelayClient(c, "agent");
    const id = uuidV4(c.req.param("id"), "id");
    const actor = liveActorCondition(auth, nowIso());
    const withdrawn = await c.env.DB.prepare(
      `DELETE FROM lease_relay WHERE account_id = ? AND kind = 'request' AND id = ? AND sender_id = ? AND ${actor.sql}`
    )
      .bind(auth.accountId, id, auth.actorId, ...actor.binds)
      .run();
    if (withdrawn.meta.changes === 0) {
      await requireLiveActor(c.env, auth);
    }
    return c.json({ ok: true });
  });

  // MARK: A request: the iPhone's side. Only the iPhone the Mac named ever sees it.

  app.get("/api/lease-relay/request", async (c) => {
    const auth = requireRelayClient(c, "ios");
    const timestamp = nowIso();
    const row = await c.env.DB.prepare(
      `SELECT id, content, answer, result, expires_at FROM lease_relay
       WHERE account_id = ? AND kind = 'request' AND phone_id = ? AND expires_at > ?`
    )
      .bind(auth.accountId, auth.actorId, timestamp)
      .first<Omit<RelayRow, "phone_id">>();
    if (!row) {
      return c.json({ request: null });
    }
    const state = row.result ?? (row.answer === null ? "waiting" : "answered");
    return c.json({
      request: {
        id: row.id,
        state,
        expiresIn: secondsUntil(row.expires_at, timestamp),
        // Once answered, there is nothing left to read.
        ...(state === "waiting" ? { sealed: row.content } : {})
      }
    });
  });

  /** The answer is written once. Sending the same one again, after a lost reply, is fine. */
  app.put("/api/lease-relay/request/:id/answer", async (c) => {
    const auth = requireRelayClient(c, "ios");
    const id = uuidV4(c.req.param("id"), "id");
    const body = await readJson(c, BODY_LIMITS.leaseRelay);
    const answer = base64Url(body.answer, "answer", ANSWER_LENGTH).text;
    const timestamp = nowIso();
    const actor = liveActorCondition(auth, timestamp);
    const written = await c.env.DB.prepare(
      `UPDATE lease_relay SET answer = ?
       WHERE account_id = ? AND kind = 'request' AND id = ? AND phone_id = ?
         AND answer IS NULL AND result IS NULL AND expires_at > ? AND ${actor.sql}`
    )
      .bind(answer, auth.accountId, id, auth.actorId, timestamp, ...actor.binds)
      .run();
    if (written.meta.changes !== 1) {
      await requireLiveActor(c.env, auth);
      const row = await c.env.DB.prepare(
        "SELECT answer FROM lease_relay WHERE account_id = ? AND kind = 'request' AND id = ? AND phone_id = ? AND expires_at > ?"
      )
        .bind(auth.accountId, id, auth.actorId, timestamp)
        .first<{ answer: string | null }>();
      if (!row) {
        throw new ApiError(404, "REQUEST_GONE", "That request ran out or was replaced.");
      }
      if (row.answer !== answer) {
        throw new ApiError(409, "ALREADY_ANSWERED", "That request already has an answer.");
      }
    }
    return c.json({ ok: true });
  });
}
