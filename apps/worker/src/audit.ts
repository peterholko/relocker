import type { Collection } from "@relocker/crypto";

import { liveActorCondition } from "./auth.js";
import type { AuthContext, Env } from "./env.js";
import type { Statement } from "./store.js";
import { addDays, nowIso } from "./time.js";

export const AUDIT_RETENTION_DAYS = 90;

/** Events the server records itself. */
export type ServerAuditEvent =
  | "account.created"
  | "auth.login"
  | "auth.login_totp_failed"
  | "auth.reauth"
  | "auth.reauth_failed"
  | "auth.logout"
  | "auth.totp_rotated"
  | "auth.totp_rotate_failed"
  | "auth.totp_recovered"
  | "keyset.read"
  | "keyset.updated"
  | "keyset.collection_added"
  | "keyset.collection_removed"
  | "keyset.rewrap_read"
  | "item.created"
  | "item.updated"
  | "item.deleted"
  | "device.approved"
  | "device.link_code"
  | "device.link_code_cancelled"
  | "device.denied"
  | "device.linked"
  | "device.revoked"
  | "session.revoked"
  /** The ciphertext for a backup was handed to a browser. Whether a file was kept, the server can't know. */
  | "vault.backed_up"
  /** A browser opened a backup file and read all of it back. */
  | "vault.backup_verified"
  | "vault.exported"
  /** A device or browser reached its daily allowance of client events; recorded once a day. */
  | "audit.limit_reached";

/** Events clients may report; nothing in them identifies a site or account. */
export const CLIENT_AUDIT_EVENTS = [
  "login.filled",
  "login.copied",
  "totp.copied",
  "totp.filled",
  "passkey.used",
  "secret.revealed",
  "secret.copied",
  // The Mac service (docs/ssh-and-agent-credentials.md). Batched and sent
  // every few minutes, so the server never learns the timing of each one.
  "ssh.signed",
  "ssh.refused",
  "github.token_minted",
  "lease.started",
  "lease.ended",
  "agent.wiped"
] as const;

export type ClientAuditEvent = (typeof CLIENT_AUDIT_EVENTS)[number];

/**
 * The collections each client event can be about. A client reports an event only about a
 * collection it can read, so a Chrome token can't claim the Mac service signed or was wiped, and
 * the agent can't claim logins were filled. Passwords are revealed and copied from logins too.
 */
export const CLIENT_EVENT_COLLECTIONS: Record<ClientAuditEvent, readonly Collection[]> = {
  "login.filled": ["logins"],
  "login.copied": ["logins"],
  "totp.copied": ["logins"],
  "totp.filled": ["logins"],
  "passkey.used": ["passkeys"],
  "secret.revealed": ["logins", "vault"],
  "secret.copied": ["logins", "vault"],
  "ssh.signed": ["agent"],
  "ssh.refused": ["agent"],
  "github.token_minted": ["agent"],
  "lease.started": ["agent"],
  "lease.ended": ["agent"],
  "agent.wiped": ["agent"]
};

/**
 * Inserts client-reported events, all or none: none when they would take this actor past `limit`
 * client events at or after `since`. The count and the inserts are one transaction when run as
 * one batch, so batches sent at once can't all slip under the limit. The first statement carries
 * the check; each later one is written only if the first was, so its `meta.changes` (1 or 0)
 * says whether the batch was recorded.
 */
export function clientEventStatements(
  env: Env,
  input: { accountId: string; actor: AuthContext; events: { event: ClientAuditEvent; itemId: string | null }[]; since: string; limit: number }
): Statement[] {
  const createdAt = nowIso();
  const actor = liveActorCondition(input.actor, createdAt);
  const rows = input.events.map((entry) => [
    crypto.randomUUID(),
    input.accountId,
    entry.event,
    input.actor.actorType,
    input.actor.actorId,
    input.actor.clientType,
    entry.itemId,
    createdAt
  ]);
  const insert = `INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
     SELECT ?, ?, ?, ?, ?, ?, ?, ?`;
  const clientEvents = CLIENT_AUDIT_EVENTS.map(() => "?").join(", ");
  return rows.map((row, index) =>
    index === 0
      ? env.DB.prepare(
          `${insert}
           WHERE ${actor.sql}
             AND (SELECT COUNT(*) FROM audit_events WHERE actor_id = ? AND created_at >= ? AND event IN (${clientEvents})) + ? <= ?`
        ).bind(...row, ...actor.binds, input.actor.actorId, input.since, ...CLIENT_AUDIT_EVENTS, rows.length, input.limit)
      : env.DB.prepare(`${insert} WHERE EXISTS (SELECT 1 FROM audit_events WHERE id = ?)`).bind(...row, rows[0]![0])
  );
}

export function auditStatement(
  env: Env,
  input: {
    accountId: string;
    event: ServerAuditEvent | ClientAuditEvent;
    actor: AuthContext | "system";
    itemId?: string | null;
  }
): Statement {
  const actor = input.actor === "system" ? null : input.actor;
  return env.DB.prepare(
    `INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    crypto.randomUUID(),
    input.accountId,
    input.event,
    actor?.actorType ?? "system",
    actor?.actorId ?? null,
    actor?.clientType ?? null,
    input.itemId ?? null,
    nowIso()
  );
}

export async function audit(env: Env, input: Parameters<typeof auditStatement>[1]): Promise<void> {
  await auditStatement(env, input).run();
}

/** Records an event unless the same actor already recorded it at or after `since`, in one statement. */
export async function auditOnceSince(env: Env, input: Parameters<typeof auditStatement>[1], since: string): Promise<void> {
  const actor = input.actor === "system" ? null : input.actor;
  await env.DB.prepare(
    `INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
     SELECT ?, ?, ?, ?, ?, ?, ?, ?
     WHERE NOT EXISTS (
       SELECT 1 FROM audit_events WHERE account_id = ? AND event = ? AND actor_id IS ? AND created_at >= ?
     )`
  )
    .bind(
      crypto.randomUUID(),
      input.accountId,
      input.event,
      actor?.actorType ?? "system",
      actor?.actorId ?? null,
      actor?.clientType ?? null,
      input.itemId ?? null,
      nowIso(),
      input.accountId,
      input.event,
      actor?.actorId ?? null,
      since
    )
    .run();
}

/**
 * Housekeeping: removes audit events past the retention window, expired linking requests/codes,
 * throttle buckets and carried lease messages, and expired or revoked web sessions no longer
 * referenced by a pending link.
 * Runs on the Worker's daily schedule, and also after web sign-in.
 */
export async function pruneExpired(env: Env, accountId?: string): Promise<void> {
  const timestamp = nowIso();
  const auditCutoff = addDays(timestamp, -AUDIT_RETENTION_DAYS);
  const sessionCutoff = addDays(timestamp, -1);
  await env.DB.batch([
    accountId
      ? env.DB.prepare("DELETE FROM audit_events WHERE account_id = ? AND created_at < ?").bind(accountId, auditCutoff)
      : env.DB.prepare("DELETE FROM audit_events WHERE created_at < ?").bind(auditCutoff),
    env.DB.prepare("DELETE FROM authorization_requests WHERE expires_at <= ?").bind(timestamp),
    env.DB.prepare("DELETE FROM authorization_codes WHERE expires_at <= ?").bind(timestamp),
    env.DB.prepare("DELETE FROM auth_throttle WHERE expires_at <= ?").bind(timestamp),
    env.DB.prepare("DELETE FROM lease_relay WHERE expires_at <= ?").bind(timestamp),
    // Sessions a pending request or code still names stay until those go (they refer to them).
    accountId
      ? env.DB.prepare(
          `DELETE FROM web_sessions WHERE account_id = ? AND (expires_at <= ? OR revoked_at IS NOT NULL)
             AND id NOT IN (SELECT session_id FROM authorization_requests)
             AND id NOT IN (SELECT session_id FROM authorization_codes WHERE session_id IS NOT NULL)`
        ).bind(accountId, sessionCutoff)
      : env.DB.prepare(
          `DELETE FROM web_sessions WHERE (expires_at <= ? OR revoked_at IS NOT NULL)
             AND id NOT IN (SELECT session_id FROM authorization_requests)
             AND id NOT IN (SELECT session_id FROM authorization_codes WHERE session_id IS NOT NULL)`
        ).bind(sessionCutoff)
  ]);
  // Keep expired devices too. The owner must still be able to revoke them, and their clients
  // must be able to receive DEVICE_REVOKED and wipe a cached vault when they reconnect.
}
