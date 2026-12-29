import type { Env } from "./env.js";
import { ApiError } from "./http.js";
import { openTotpSeed, sealTotpSeed } from "./server-keys.js";
import type { Statement } from "./store.js";
import { addMinutes, nowIso, secondsUntil } from "./time.js";
import { matchTotpCode, parseTotpSeed } from "@relocker/crypto/totp";

export const MAX_TOTP_FAILURES = 5;
/** Lockout lengths in minutes: 15 minutes, doubling up to a day. */
const LOCKOUT_MINUTES = [15, 30, 60, 120, 240, 480, 960, 1440];

interface TotpFactorRow {
  account_id: string;
  seed_ciphertext: string;
  last_used_step: number | null;
  locked_until: string | null;
}

export type TotpResult =
  | { ok: true; seedCiphertext: string }
  | { ok: false; lockedUntil: string | null; alreadyLocked?: boolean };

/** Parses a new seed and checks the code proves the authenticator has it. Returns the seed and its step. */
export async function verifyNewTotpSeed(
  seedText: unknown,
  code: unknown
): Promise<{ seed: Uint8Array; step: number }> {
  const seed = parseTotpSeed(seedText);
  if (!seed) {
    throw new ApiError(400, "INVALID_TOTP_SEED", "The TOTP seed must be Base32 of 16 to 64 bytes.");
  }
  const step = await matchTotpCode(seed, code, Date.now());
  if (step === null) {
    throw new ApiError(400, "INVALID_TOTP_CODE", "That code doesn't match the new TOTP seed.");
  }
  return { seed, step };
}

/** The statement that installs a seed, replacing any previous one and clearing lockouts. */
/** The statement that installs a seed, replacing any previous one and clearing lockouts. */
export async function upsertTotpFactorStatement(
  env: Env,
  input: { accountId: string; seed: Uint8Array; usedStep: number }
): Promise<{ statement: Statement; seedCiphertext: string }> {
  const timestamp = nowIso();
  const seedCiphertext = await sealTotpSeed(env, input.accountId, input.seed);
  const statement = env.DB.prepare(
    `INSERT INTO totp_factors (account_id, seed_ciphertext, last_used_step, failed_count, lockout_count, locked_until, created_at, updated_at)
     VALUES (?, ?, ?, 0, 0, NULL, ?, ?)
     ON CONFLICT(account_id) DO UPDATE SET
       seed_ciphertext = excluded.seed_ciphertext,
       last_used_step = excluded.last_used_step,
       failed_count = 0,
       lockout_count = 0,
       locked_until = NULL,
       updated_at = excluded.updated_at`
  ).bind(
    input.accountId,
    seedCiphertext,
    input.usedStep,
    timestamp,
    timestamp
  );
  return { statement, seedCiphertext };
}

/** Updates an existing account's seed only when an atomic SQL precondition holds. */
export async function conditionalUpdateTotpFactorStatement(
  env: Env,
  input: {
    accountId: string;
    seed: Uint8Array;
    usedStep: number;
    conditionSql: string;
    conditionBindings: unknown[];
  }
): Promise<{ statement: Statement; seedCiphertext: string }> {
  const timestamp = nowIso();
  const seedCiphertext = await sealTotpSeed(env, input.accountId, input.seed);
  const statement = env.DB.prepare(
    `UPDATE totp_factors
     SET seed_ciphertext = ?, last_used_step = ?, failed_count = 0, lockout_count = 0, locked_until = NULL, updated_at = ?
     WHERE account_id = ? AND (${input.conditionSql})`
  ).bind(seedCiphertext, input.usedStep, timestamp, input.accountId, ...input.conditionBindings);
  return { statement, seedCiphertext };
}

async function recordFailure(env: Env, accountId: string, seedCiphertext: string, timestamp: string): Promise<string | null> {
  const lockUntil = `CASE MIN(lockout_count, ${LOCKOUT_MINUTES.length - 1}) ${LOCKOUT_MINUTES.map(
    (_, index) => `WHEN ${index} THEN ?`
  ).join(" ")} END`;
  // One statement reads and updates the counters, so concurrent failures
  // can't both apply the same, shorter lockout.
  const row = await env.DB.prepare(
    `UPDATE totp_factors SET
       locked_until = CASE WHEN failed_count + 1 >= ? THEN ${lockUntil} ELSE locked_until END,
       lockout_count = CASE WHEN failed_count + 1 >= ? THEN lockout_count + 1 ELSE lockout_count END,
       failed_count = CASE WHEN failed_count + 1 >= ? THEN 0 ELSE failed_count + 1 END,
       updated_at = ?
     WHERE account_id = ? AND seed_ciphertext = ? AND (locked_until IS NULL OR locked_until <= ?)
     RETURNING locked_until`
  )
    .bind(
      MAX_TOTP_FAILURES,
      ...LOCKOUT_MINUTES.map((minutes) => addMinutes(timestamp, minutes)),
      MAX_TOTP_FAILURES,
      MAX_TOTP_FAILURES,
      timestamp,
      accountId,
      seedCiphertext,
      timestamp
    )
    .first<{ locked_until: string | null }>();
  return row?.locked_until && row.locked_until > timestamp ? row.locked_until : null;
}

/**
 * Verifies a code against the account's factor and consumes its step, so no
 * code works twice. Five failures lock the factor. Callers must already have
 * verified authKey (or hold a session that did), so strangers can't trigger
 * lockouts.
 */
export async function verifyAndConsumeTotp(env: Env, accountId: string, code: unknown): Promise<TotpResult> {
  const timestamp = nowIso();
  const factor = await env.DB.prepare(
    "SELECT account_id, seed_ciphertext, last_used_step, locked_until FROM totp_factors WHERE account_id = ?"
  )
    .bind(accountId)
    .first<TotpFactorRow>();
  if (!factor) {
    return { ok: false, lockedUntil: null };
  }
  if (factor.locked_until && factor.locked_until > timestamp) {
    return { ok: false, lockedUntil: factor.locked_until, alreadyLocked: true };
  }

  const seed = await openTotpSeed(env, accountId, factor.seed_ciphertext);
  const step = await matchTotpCode(seed, code, Date.parse(timestamp));
  if (step !== null) {
    const consumed = await env.DB.prepare(
      `UPDATE totp_factors SET last_used_step = ?, failed_count = 0, lockout_count = 0, locked_until = NULL, updated_at = ?
       WHERE account_id = ?
         AND seed_ciphertext = ?
         AND (last_used_step IS NULL OR last_used_step < ?)
         AND (locked_until IS NULL OR locked_until <= ?)
       RETURNING account_id`
    )
      .bind(step, timestamp, accountId, factor.seed_ciphertext, step, timestamp)
      .first<{ account_id: string }>();
    if (consumed) {
      return { ok: true, seedCiphertext: factor.seed_ciphertext };
    }
    // A replayed code, or one that lost a race: treat it as a failure.
  }
  return { ok: false, lockedUntil: await recordFailure(env, accountId, factor.seed_ciphertext, timestamp) };
}

export function totpLockedError(lockedUntil: string): ApiError {
  return new ApiError(429, "TOTP_LOCKED", "Too many wrong codes. TOTP is locked for now.", {
    "Retry-After": String(secondsUntil(lockedUntil, nowIso()))
  });
}
