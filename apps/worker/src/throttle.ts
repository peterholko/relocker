import type { Env } from "./env.js";
import { ApiError, type AppContext } from "./http.js";
import { clientAddress, parseAddress, withoutPort } from "./networks.js";
import { throttleBucket } from "./server-keys.js";
import { nowIso, secondsUntil } from "./time.js";

/**
 * Failed-attempt limits per client network (an IPv4 address or an IPv6 /64)
 * and fixed window. There is deliberately no global limit: anyone could use
 * one up and lock the owner out, which is the attack that checking authKey
 * before TOTP exists to prevent. A Cloudflare WAF rule adds a coarser limit.
 */
const WINDOW_MINUTES = 15;
const LIMITS = {
  login: 10,
  reauth: 10,
  setup: 5,
  recover: 5,
  totp_rotate: 5,
  /** The Mac service proving authKey to add its collection. */
  collection: 5
} as const;

export type ThrottleScope = keyof typeof LIMITS;

/**
 * The unit a throttle counts: the whole IPv4 address, or the IPv6 /64 a single host usually
 * controls. It is read as the network lock reads addresses, so an IPv4 client written inside
 * IPv6 (`::ffff:203.0.113.7`, as some proxies write it) counts as that IPv4 address.
 *
 * Text that isn't an address counts on its own: one shared bucket for everything unreadable
 * would let one stranger's failures lock every such client out, the owner included.
 */
export function clientNetwork(ip: string | undefined): string {
  const text = ip?.trim() ?? "";
  if (!text) {
    // No address at all: only a test or a local run. Cloudflare always reports one.
    return "unknown";
  }
  const address = parseAddress(withoutPort(text));
  if (!address) {
    return `unparsed:${text}`;
  }
  if (address.version === 4) {
    return [24n, 16n, 8n, 0n].map((shift) => String((address.value >> shift) & 0xffn)).join(".");
  }
  const prefix = (address.value >> 64n).toString(16).padStart(16, "0");
  return `${prefix.match(/.{4}/gu)!.join(":")}::/64`;
}

interface Window {
  bucket: string;
  expiresAt: string;
}

async function currentWindow(env: Env, scope: ThrottleScope, ip: string | undefined): Promise<Window> {
  const windowMs = WINDOW_MINUTES * 60_000;
  const index = Math.floor(Date.now() / windowMs);
  return {
    bucket: await throttleBucket(env, `${scope}|${clientNetwork(ip)}|${index}`),
    expiresAt: new Date((index + 1) * windowMs).toISOString()
  };
}

function clientIp(c: AppContext): string | undefined {
  return clientAddress(c.req.raw.headers);
}

function tooManyAttempts(window: Window): ApiError {
  return new ApiError(429, "TOO_MANY_ATTEMPTS", "Too many failed attempts. Try again later.", {
    "Retry-After": String(secondsUntil(window.expiresAt, nowIso()))
  });
}

/**
 * Counts an attempt before anything is checked, in one atomic statement, and
 * throws 429 once this network is over the limit for the window. Counting
 * first means concurrent requests can't all slip past a stale count; a
 * successful attempt gives its count back (releaseThrottleAttempt).
 */
export async function claimThrottleAttempt(c: AppContext, scope: ThrottleScope): Promise<void> {
  const window = await currentWindow(c.env, scope, clientIp(c));
  // A network already at its limit is refused on a read alone, so a flood of attempts doesn't
  // cost a write each once it is refused.
  // The count below still decides for every attempt that gets past this.
  const recorded = await c.env.DB.prepare("SELECT failures FROM auth_throttle WHERE bucket = ? AND expires_at > ?")
    .bind(window.bucket, nowIso())
    .first<number>("failures");
  if (recorded !== null && recorded >= LIMITS[scope]) {
    throw tooManyAttempts(window);
  }
  const [, counted] = await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM auth_throttle WHERE expires_at <= ?").bind(nowIso()),
    c.env.DB.prepare(
      `INSERT INTO auth_throttle (bucket, failures, expires_at) VALUES (?, 1, ?)
       ON CONFLICT(bucket) DO UPDATE SET failures = failures + 1
       RETURNING failures`
    ).bind(window.bucket, window.expiresAt)
  ]);
  const failures = (counted?.results[0] as { failures: number } | undefined)?.failures ?? 0;
  if (failures > LIMITS[scope]) {
    throw tooManyAttempts(window);
  }
}

/** The attempt succeeded: it doesn't count against the limit. */
export async function releaseThrottleAttempt(c: AppContext, scope: ThrottleScope): Promise<void> {
  const window = await currentWindow(c.env, scope, clientIp(c));
  await c.env.DB.prepare("UPDATE auth_throttle SET failures = MAX(failures - 1, 0) WHERE bucket = ?").bind(window.bucket).run();
}
