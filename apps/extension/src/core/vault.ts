import {
  base64UrlToBytes,
  bytesToBase64Url,
  decryptItem,
  deriveAccountKeys,
  isRelockerCryptoError,
  isUuidV4,
  parseSecretKey,
  unwrapCollectionKey,
  writeVerifier,
  type HostRule,
  type KdfParams,
  type LoginPayload
} from "@relocker/crypto";
import { sha256 } from "@relocker/crypto/primitives";
import { parseSiteTotpSeed, totpCode, totpSecondsRemaining, totpStep } from "@relocker/crypto/totp";

import { DeviceApiError, GarbledAnswerError, OfflineError, apiCall, type Fetcher } from "./api.js";
import { matchHosts, ownDestinations, pageAddress } from "./hosts.js";
import { fillsOfflineUntil } from "./last-sync.js";
import type { Store } from "./storage.js";

// The extension's vault: a linked Chrome device that syncs only `logins`
// ciphertext and holds only the logins key, unwrapped in memory-backed
// session storage while unlocked (design.md: Client storage, Chrome rules).

const COLLECTION = "logins";

/** What persists in chrome.storage.local. */
interface DeviceRecord {
  token: string;
  deviceId: string;
  expiresAt: string;
  /** Canonical server origin (scheme + host + non-default port) that issued this token. */
  origin: string;
}

interface KeysetRecord {
  origin: string;
  keysetId: string;
  kdf: { algorithm: "pbkdf2-sha256"; iterations: number; salt: string };
  wrappedKey: string;
  /** The logins key's check value (its write verifier), pinned on first unlock. */
  checkValue: string;
}

interface CachedRow {
  rowVersion: number;
  ciphertext: string;
}

interface PendingLink {
  origin: string;
  state: string;
  verifier: string;
  redirectUri: string;
}

/**
 * What a revocation leaves behind: nothing secret, only what lets this browser keep refusing
 * replayed ciphertext once it is linked again to the same keyset. A server that wants to roll
 * this browser back can answer DEVICE_REVOKED; without this, the new link would start from nothing.
 */
interface RetainedRecord {
  origin: string;
  keysetId: string;
  checkValue: string;
  cursor: number;
  marks: Record<string, number>;
}

const LOCAL = {
  device: "device",
  secretKey: "secretKey",
  keyset: "keyset",
  cursor: "cursor",
  /** After a revocation and a new link: the cursor this browser had reached, which the server must reach again. */
  cursorFloor: "cursorFloor",
  marks: "marks",
  rows: "rows",
  warnings: "warnings",
  problem: "problem",
  lastSyncAt: "lastSyncAt",
  /** Only a complete sync with no integrity warning can refresh this clock. */
  lastVerifiedSyncAt: "lastVerifiedSyncAt",
  incompleteSync: "incompleteSync",
  retained: "retained"
} as const;

const SESSION = {
  loginsKey: "loginsKey",
  pendingLink: "pendingLink",
  notice: "notice",
  generated: "generated",
  /** Counts locks: an unlock that sees it change while running was overtaken by a lock. */
  lockCount: "lockCount",
  /** Counts wipes (forget, revocation): work that sees it change while running must not write anything back. */
  wipeCount: "wipeCount"
} as const;

/** How many generated passwords the popup remembers, in memory, while unlocked. */
export const GENERATED_HISTORY = 10;

/**
 * The most pages one sync fetches. A server that answers `hasMore` forever can't keep a sync
 * running: what arrived is kept, and the next sync carries on from there. At 200 rows a page,
 * this is 10,000 logins.
 */
export const MAX_SYNC_PAGES = 50;

/** The most rows one sync page may carry (the honest server caps pages at 200). */
export const MAX_SYNC_PAGE_ITEMS = 1_000;

/**
 * How far past the version this browser holds a delete may be before it's suspect. Each edit adds
 * one and deletes are final, so an honest delete is a few versions on. (The Apple apps use the same.)
 */
export const TOMBSTONE_JUMP_LIMIT = 1_000;

const BACKWARDS_WARNING =
  "The server's data went backwards (a restore or tampering). This browser kept its newer copy. If you restored Relocker from a backup, forget this browser and link it again.";

const MALFORMED_PAGE_WARNING = "The server sent a malformed sync page. Nothing in that answer was used.";
const BAD_CURSOR_WARNING = "The server sent a sync position no real server reaches. Nothing in that answer was used.";
const OVERSIZED_PAGE_WARNING = "The server sent more items in one sync page than allowed. Nothing in that answer was used.";
const STUCK_SYNC_WARNING = "The server kept saying there was more without moving on, so this sync stopped.";

/**
 * Page-framing/transport warnings that do not mutate marks or cache and clear automatically
 * once a subsequent sync finishes cleanly. Integrity alerts (rollback, forged ciphertext,
 * tombstone stepping, keyset change) remain persisted until resolved.
 */
const TRANSIENT_WARNINGS = new Set<string>([
  MALFORMED_PAGE_WARNING,
  BAD_CURSOR_WARNING,
  OVERSIZED_PAGE_WARNING,
  STUCK_SYNC_WARNING
]);

const ORIGIN_MISMATCH_NOTICE =
  "This browser was linked to another server, or by an older version, so its copy was cleared. Link it again.";

function canonicalOrigin(value: unknown): string | null {
  if (typeof value !== "string" || value.trim() === "") return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

/**
 * Whether an error at unlock means the server couldn't say which keyset is current: it couldn't
 * be reached, it failed (5xx, or an answer nobody can read), or this browser's link lapsed. Only then does the cached wrapped
 * key unlock on its own. A revocation has already wiped everything, and any other answer (a
 * refusal, a rate limit) came from a server that knows what's current.
 */
function serverCantSay(error: unknown): boolean {
  if (error instanceof OfflineError || error instanceof GarbledAnswerError) return true;
  if (!(error instanceof DeviceApiError)) return false;
  return error.status >= 500 || (error.status === 401 && error.code !== "DEVICE_REVOKED");
}

/** Only transport failure or a lapsed link can justify asking to use a checked local copy. */
function cannotCheckCurrentPermissions(error: unknown): boolean {
  return error instanceof OfflineError || (error instanceof DeviceApiError && (
    error.status >= 500 || (error.status === 401 && (error.code === "TOKEN_EXPIRED" || error.code === "TOKEN_UNKNOWN"))
  ));
}

/**
 * Why the link stopped working. `expired` and `unknown` keep the cache, so
 * filling keeps working until the owner links again; a revocation wipes it.
 */
export type LinkProblem = "expired" | "unknown" | "replaced";

export interface VaultStatus {
  linked: boolean;
  hasSecretKey: boolean;
  unlocked: boolean;
  problem: LinkProblem | null;
  warnings: string[];
  syncIncomplete: boolean;
  itemCount: number;
  lastSyncAt: string | null;
  /** A one-time message, such as "this browser was removed". */
  notice: string | null;
}

export interface LoginSummary {
  id: string;
  title: string;
  username: string;
  hosts: HostRule[];
  favorite: boolean;
  hasTotp: boolean;
  /** How it matched the page, when listing matches. */
  match?: "exact" | "domain";
}

export class WrongPasswordError extends Error {
  constructor() {
    super("The master password or Secret Key is wrong.");
    this.name = "WrongPasswordError";
  }
}

export class LockedError extends Error {
  constructor(message = "Relocker is locked.") {
    super(message);
    this.name = "LockedError";
  }
}

/** A fill may continue only after a complete checked sync, or a deliberate recent offline fallback. */
export class FillFreshnessError extends Error {
  constructor(message: string, readonly code: "OFFLINE_FILL_CONFIRM" | "FILL_SYNC_INCOMPLETE" | "OFFLINE_COPY_TOO_OLD") {
    super(message);
    this.name = "FillFreshnessError";
  }
}

function randomBase64Url(length = 32): string {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(length)));
}

function toKdfParams(kdf: KeysetRecord["kdf"]): KdfParams {
  return { algorithm: kdf.algorithm, iterations: kdf.iterations, salt: base64UrlToBytes(kdf.salt) };
}

interface KeysetResponse {
  keysetId: string;
  kdf: KeysetRecord["kdf"];
  collections: Partial<Record<string, { wrappedKey: string; writeVerifier: string }>>;
}

interface SyncPage {
  keysetId: string;
  hasMore: boolean;
  cursor: number;
  items: {
    id: string;
    keysetId: string;
    collection: string;
    rowVersion: number;
    ciphertext: string | null;
    deletedAt: string | null;
  }[];
}

/**
 * Whether a row's ciphertext was sealed with this key for exactly this item and version. A
 * payload that opens but breaks the schema (a newer item format, say) still authenticated.
 */
async function authenticates(keysetId: string, itemId: string, rowVersion: number, collectionKey: Uint8Array, ciphertext: string): Promise<boolean> {
  try {
    await decryptItem({ keysetId, collection: COLLECTION, itemId, rowVersion, collectionKey, ciphertext });
    return true;
  } catch (error) {
    return isRelockerCryptoError(error, "invalid_payload");
  }
}

export class ExtensionVault {
  readonly origin: string;
  /** Serializes installing, replacing, wiping or marking a link so a late response cannot erase a newer link. */
  private linkGate: Promise<void> = Promise.resolve();

  constructor(
    private readonly local: Store,
    private readonly session: Store,
    private readonly fetcher: Fetcher,
    origin: string
  ) {
    const normalized = canonicalOrigin(origin);
    if (!normalized) {
      throw new Error(`Invalid Relocker server origin: ${origin}`);
    }
    this.origin = normalized;
  }

  private withLinkLock<T>(work: () => Promise<T>): Promise<T> {
    const previous = this.linkGate;
    let release!: () => void;
    this.linkGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    return previous.then(work).finally(release);
  }

  private static sameLink(left: DeviceRecord | undefined, right: DeviceRecord): boolean {
    return Boolean(left && left.token === right.token && left.deviceId === right.deviceId && left.origin === right.origin);
  }

  private isTrustedDevice(device: DeviceRecord | undefined): device is DeviceRecord {
    return Boolean(
      device &&
        typeof device.token === "string" &&
        device.token.length > 0 &&
        typeof device.deviceId === "string" &&
        device.deviceId.length > 0 &&
        canonicalOrigin(device.origin) === this.origin
    );
  }

  private isTrustedKeyset(keyset: KeysetRecord | undefined): keyset is KeysetRecord {
    return Boolean(keyset && canonicalOrigin(keyset.origin) === this.origin);
  }

  private isTrustedRetained(retained: RetainedRecord | undefined): retained is RetainedRecord {
    return Boolean(retained && canonicalOrigin(retained.origin) === this.origin);
  }

  /**
   * Ensures any stored link and cached vault state belong to this build's canonical origin.
   * A legacy record with no origin, or a link issued by another origin, is cleared before any
   * authenticated request can attach its bearer token or read its cached data.
   */
  private async ensureOriginScope(): Promise<DeviceRecord | null> {
    const [device, keyset, retained] = await Promise.all([
      this.local.get<DeviceRecord>(LOCAL.device),
      this.local.get<KeysetRecord>(LOCAL.keyset),
      this.local.get<RetainedRecord>(LOCAL.retained)
    ]);
    const badDevice = device !== undefined && !this.isTrustedDevice(device);
    const badKeyset = keyset !== undefined && !this.isTrustedKeyset(keyset);
    const badRetained = retained !== undefined && !this.isTrustedRetained(retained);
    if (!badDevice && !badKeyset && !badRetained) {
      return device ?? null;
    }
    return this.withLinkLock(async () => {
      const [currentDevice, currentKeyset, currentRetained] = await Promise.all([
        this.local.get<DeviceRecord>(LOCAL.device),
        this.local.get<KeysetRecord>(LOCAL.keyset),
        this.local.get<RetainedRecord>(LOCAL.retained)
      ]);
      if (
        (currentDevice !== undefined && !this.isTrustedDevice(currentDevice)) ||
        (currentKeyset !== undefined && !this.isTrustedKeyset(currentKeyset))
      ) {
        await this.wipeUnlocked(ORIGIN_MISMATCH_NOTICE, false);
        return null;
      }
      if (currentRetained !== undefined && !this.isTrustedRetained(currentRetained)) {
        await this.local.remove([LOCAL.retained]);
      }
      return currentDevice ?? null;
    });
  }

  // --- Status -----------------------------------------------------------------

  async status(): Promise<VaultStatus> {
    const device = await this.ensureOriginScope();
    const [secretKey, rows, warnings, problem, lastSyncAt, incomplete, key, notice] = await Promise.all([
      this.local.get<string>(LOCAL.secretKey),
      this.local.get<Record<string, CachedRow>>(LOCAL.rows),
      this.local.get<string[]>(LOCAL.warnings),
      this.local.get<LinkProblem>(LOCAL.problem),
      this.local.get<string>(LOCAL.lastVerifiedSyncAt),
      this.local.get<boolean>(LOCAL.incompleteSync),
      this.session.get<string>(SESSION.loginsKey),
      this.session.get<string>(SESSION.notice)
    ]);
    return {
      linked: Boolean(device),
      hasSecretKey: Boolean(secretKey),
      unlocked: Boolean(device && key),
      problem: problem ?? null,
      warnings: warnings ?? [],
      syncIncomplete: incomplete ?? false,
      itemCount: Object.keys(rows ?? {}).length,
      lastSyncAt: lastSyncAt ?? null,
      notice: notice ?? null
    };
  }

  async dismissNotice(): Promise<void> {
    await this.session.remove([SESSION.notice]);
  }

  // --- Linking (OAuth code with PKCE, approved in the web app) -------------------

  /** Starts linking: returns the approval URL to open with `chrome.identity.launchWebAuthFlow`. */
  async beginLink(redirectUri: string, label: string): Promise<string> {
    const verifier = randomBase64Url(32);
    const pending: PendingLink = { origin: this.origin, state: randomBase64Url(32), verifier, redirectUri };
    await this.session.set({ [SESSION.pendingLink]: pending });
    const params = new URLSearchParams({
      client: "chrome",
      redirect_uri: redirectUri,
      response_type: "code",
      state: pending.state,
      code_challenge: bytesToBase64Url(await sha256(new TextEncoder().encode(verifier))),
      code_challenge_method: "S256",
      label
    });
    return `${this.origin}/api/auth/authorize?${params}`;
  }

  /** Finishes linking with the URL the approval page redirected to. */
  async completeLink(responseUrl: string): Promise<void> {
    const pending = await this.session.get<PendingLink>(SESSION.pendingLink);
    await this.session.remove([SESSION.pendingLink]);
    if (!pending || canonicalOrigin(pending.origin) !== this.origin || !responseUrl.startsWith(pending.redirectUri)) {
      throw new Error("Linking didn't finish. Try again.");
    }
    const params = new URL(responseUrl).searchParams;
    if (params.get("state") !== pending.state) {
      throw new Error("Linking didn't finish. Try again.");
    }
    if (params.get("error")) {
      throw new Error("The link was denied in Relocker.");
    }
    const code = params.get("code");
    if (!code) {
      throw new Error("Linking didn't finish. Try again.");
    }
    const response = await apiCall<{ access_token: string; device_id: string; expires_in: number }>(
      this.fetcher,
      this.origin,
      "POST",
      "/api/auth/token",
      { body: { client: "chrome", code, redirect_uri: pending.redirectUri, code_verifier: pending.verifier } }
    );
    const nextDevice: DeviceRecord = {
      token: response.access_token,
      deviceId: response.device_id,
      expiresAt: new Date(Date.now() + response.expires_in * 1000).toISOString(),
      origin: this.origin
    };
    await this.withLinkLock(async () => {
      const [existingDevice, existingKeyset, existingRetained] = await Promise.all([
        this.local.get<DeviceRecord>(LOCAL.device),
        this.local.get<KeysetRecord>(LOCAL.keyset),
        this.local.get<RetainedRecord>(LOCAL.retained)
      ]);
      if (
        (existingDevice !== undefined && !this.isTrustedDevice(existingDevice)) ||
        (existingKeyset !== undefined && !this.isTrustedKeyset(existingKeyset))
      ) {
        await this.wipeUnlocked(null, false);
      } else if (existingRetained !== undefined && !this.isTrustedRetained(existingRetained)) {
        await this.local.remove([LOCAL.retained]);
      }
      await this.local.set({ [LOCAL.device]: nextDevice });
      await this.local.remove([LOCAL.problem]);
    });
  }

  /** Removes everything this browser holds. The device stays listed on the web until revoked there. */
  async forget(notice: string | null = null): Promise<void> {
    await this.withLinkLock(() => this.wipeUnlocked(notice, false));
  }

  /**
   * Deletes this browser's copy. Must be called under `withLinkLock`. It must win over an unlock
   * or a sync still running, so the lock and wipe counts are raised first and never cleared: work
   * that sees either move gives up without writing. A revocation keeps the replay protection for
   * this origin (see RetainedRecord); a forget or origin change keeps nothing.
   */
  private async wipeUnlocked(notice: string | null, keepReplayProtection: boolean): Promise<void> {
    const counts = await this.counts();
    await this.session.set({ [SESSION.lockCount]: counts.locks + 1, [SESSION.wipeCount]: counts.wipes + 1 });
    await this.session.remove([SESSION.loginsKey, SESSION.pendingLink, SESSION.notice, SESSION.generated]);
    const retained = keepReplayProtection ? await this.replayProtection() : null;
    await this.local.clear();
    if (retained) {
      await this.local.set({ [LOCAL.retained]: retained });
    }
    if (notice) {
      await this.session.set({ [SESSION.notice]: notice });
    }
  }

  /** The keyset ID, the pinned check value, the cursor and the version marks: nothing secret. */
  private async replayProtection(): Promise<RetainedRecord | null> {
    const [keyset, cursor, floor, marks, retained] = await Promise.all([
      this.local.get<KeysetRecord>(LOCAL.keyset),
      this.local.get<number>(LOCAL.cursor),
      this.local.get<number>(LOCAL.cursorFloor),
      this.local.get<Record<string, number>>(LOCAL.marks),
      this.local.get<RetainedRecord>(LOCAL.retained)
    ]);
    if (!keyset) {
      return this.isTrustedRetained(retained) ? retained : null; // Revoked again before it unlocked: keep what was kept.
    }
    if (!this.isTrustedKeyset(keyset)) {
      return null;
    }
    return {
      origin: this.origin,
      keysetId: keyset.keysetId,
      checkValue: keyset.checkValue,
      cursor: Math.max(cursor ?? 0, floor ?? 0),
      marks: marks ?? {}
    };
  }

  private async counts(): Promise<{ locks: number; wipes: number }> {
    const [locks, wipes] = await Promise.all([
      this.session.get<number>(SESSION.lockCount),
      this.session.get<number>(SESSION.wipeCount)
    ]);
    return { locks: locks ?? 0, wipes: wipes ?? 0 };
  }

  // --- Calls --------------------------------------------------------------------

  private async call<T>(method: string, path: string, body?: unknown, expectedDevice?: DeviceRecord): Promise<T> {
    const device = await this.ensureOriginScope();
    if (!device) {
      throw new Error("This browser isn't linked to Relocker.");
    }
    if (expectedDevice && !ExtensionVault.sameLink(device, expectedDevice)) {
      throw new Error("This browser's link changed while that was under way.");
    }
    try {
      return await apiCall<T>(this.fetcher, this.origin, method, path, {
        token: device.token,
        ...(body === undefined ? {} : { body })
      });
    } catch (error) {
      if (error instanceof DeviceApiError && error.status === 401) {
        await this.withLinkLock(async () => {
          const current = await this.local.get<DeviceRecord>(LOCAL.device);
          if (!ExtensionVault.sameLink(current, device)) {
            return;
          }
          if (error.code === "DEVICE_REVOKED") {
            await this.wipeUnlocked(
              "This browser was unlinked, so its copy was deleted. Link it again to use it.",
              true
            );
          } else {
            await this.local.set({ [LOCAL.problem]: error.code === "TOKEN_EXPIRED" ? "expired" : "unknown" });
          }
        });
      }
      throw error;
    }
  }

  // --- Unlocking ------------------------------------------------------------------

  /**
   * Unwraps the logins key with the master password (and, the first time,
   * the Secret Key). Works offline from the cached wrapped key. A changed
   * key check value means the server sent a different key: refused.
   */
  async unlock(masterPassword: string, secretKeyText?: string): Promise<void> {
    const dispatchedDevice = await this.ensureOriginScope();
    if (!dispatchedDevice) {
      throw new Error("This browser isn't linked to Relocker.");
    }
    // Locking (the screen, the idle alarm) or forgetting this browser while this runs must win:
    // see the checks around storing the key.
    const before = await this.counts();
    const stored = await this.local.get<string>(LOCAL.secretKey);
    let secretKey: Uint8Array;
    if (secretKeyText?.trim()) {
      secretKey = await parseSecretKey(secretKeyText);
    } else if (stored) {
      secretKey = base64UrlToBytes(stored);
    } else {
      throw new Error("Enter your Secret Key the first time you unlock.");
    }
    const pinned = await this.local.get<KeysetRecord>(LOCAL.keyset);
    // Linked again after a revocation: what this browser had seen before it (same origin only).
    const rawRetained = pinned ? undefined : await this.local.get<RetainedRecord>(LOCAL.retained);
    const retained = this.isTrustedRetained(rawRetained) ? rawRetained : undefined;
    let remote: KeysetRecord | null = null;
    try {
      const response = await this.call<KeysetResponse>("GET", "/api/keyset", undefined, dispatchedDevice);
      const entry = response.collections[COLLECTION];
      if (entry) {
        remote = {
          origin: this.origin,
          keysetId: response.keysetId,
          kdf: response.kdf,
          wrappedKey: entry.wrappedKey,
          checkValue: entry.writeVerifier
        };
      }
    } catch (error) {
      if (!pinned || !serverCantSay(error)) {
        throw error;
      }
    }
    if (remote && pinned && remote.keysetId !== pinned.keysetId) {
      await this.withLinkLock(async () => {
        const current = await this.local.get<DeviceRecord>(LOCAL.device);
        if (ExtensionVault.sameLink(current, dispatchedDevice)) {
          await this.local.set({ [LOCAL.problem]: "replaced" });
        }
      });
      throw new Error("The vault on the server was replaced. Forget this browser and link it again.");
    }
    if (remote && !isUuidV4(remote.keysetId)) {
      throw new Error("The server sent a malformed keyset.");
    }
    // The cached copy is only for when the server can't say what's current. When it can, only
    // its keyset counts: after a password change the old password must stop working here too.
    const candidates = remote ? [remote] : pinned ? [pinned] : [];
    if (candidates.length === 0) {
      throw new Error("Relocker's server can't be reached, and this browser hasn't unlocked before.");
    }

    let opened: { record: KeysetRecord; key: Uint8Array } | null = null;
    for (const candidate of candidates) {
      const key = await this.unwrap(masterPassword, secretKey, candidate);
      if (key) {
        opened = { record: candidate, key };
        break;
      }
    }
    if (!opened) {
      throw new WrongPasswordError();
    }
    // The same keyset as before a revocation: carry on from what this browser had seen.
    // Another keyset (the vault was replaced or restored) starts afresh.
    const carried = retained?.keysetId === opened.record.keysetId ? retained : null;
    try {
      const checkValue = await writeVerifier(opened.key);
      // The pin is the key itself: new KDF parameters (after a password change) are
      // accepted only if they unwrap the same key.
      const pin = pinned?.checkValue ?? carried?.checkValue;
      if (pin && checkValue !== pin) {
        throw new Error("The server sent a different logins key than this browser knows. It was refused.");
      }
      if (checkValue !== opened.record.checkValue) {
        throw new Error("The server's key check value doesn't match its key. It was refused.");
      }
      const now = await this.counts();
      if (now.wipes !== before.wipes) {
        throw new LockedError("This browser's copy was deleted while it was unlocking.");
      }
      if (now.locks !== before.locks) {
        throw new LockedError("Relocker locked while it was unlocking. Unlock again.");
      }
      await this.local.set({
        [LOCAL.keyset]: { ...opened.record, checkValue } satisfies KeysetRecord,
        [LOCAL.secretKey]: bytesToBase64Url(secretKey),
        // The cached ciphertext went with the revocation, so the next sync fetches everything
        // again; the marks still refuse older copies, and the old cursor is the floor it must reach.
        ...(carried ? { [LOCAL.marks]: carried.marks, [LOCAL.cursor]: 0, [LOCAL.cursorFloor]: carried.cursor } : {})
      });
      // The retained record stays, unread while a keyset is stored: removing it here could
      // race a revocation writing a fresh one. The next wipe replaces it; a forget deletes it.
      await this.session.set({ [SESSION.loginsKey]: bytesToBase64Url(opened.key) });
      const after = await this.counts();
      // Forgotten or revoked while the key was being stored: take back everything stored here.
      if (after.wipes !== before.wipes) {
        await this.local.remove([LOCAL.keyset, LOCAL.secretKey, ...(carried ? [LOCAL.marks, LOCAL.cursor, LOCAL.cursorFloor] : [])]);
        await this.session.remove([SESSION.loginsKey]);
        throw new LockedError("This browser's copy was deleted while it was unlocking.");
      }
      // A lock that landed while the key was being stored wins: take it back.
      if (after.locks !== before.locks) {
        await this.session.remove([SESSION.loginsKey]);
        throw new LockedError("Relocker locked while it was unlocking. Unlock again.");
      }
    } finally {
      opened.key.fill(0);
      secretKey.fill(0);
    }
    await this.sync().catch(() => undefined);
  }

  private async unwrap(masterPassword: string, secretKey: Uint8Array, record: KeysetRecord): Promise<Uint8Array | null> {
    let muk: Uint8Array | null = null;
    try {
      const keys = await deriveAccountKeys({ masterPassword, secretKey, keysetId: record.keysetId, kdf: toKdfParams(record.kdf) });
      keys.authKey.fill(0);
      muk = keys.muk;
      return await unwrapCollectionKey({ muk, keysetId: record.keysetId, collection: COLLECTION, wrappedKey: record.wrappedKey });
    } catch {
      return null;
    } finally {
      muk?.fill(0);
    }
  }

  /** Locking also forgets recently generated passwords: they may not be saved anywhere else yet. */
  async lock(): Promise<void> {
    // Count first: an unlock that stores its key after this sees the change and takes it back.
    await this.session.set({ [SESSION.lockCount]: ((await this.session.get<number>(SESSION.lockCount)) ?? 0) + 1 });
    await this.session.remove([SESSION.loginsKey, SESSION.generated]);
  }

  /** Remembers a generated password for the popup's list, newest first, while unlocked. */
  async rememberGenerated(value: string): Promise<void> {
    const before = await this.counts();
    if (!(await this.session.get<string>(SESSION.loginsKey))) {
      return;
    }
    const list = (await this.session.get<{ value: string; at: string }[]>(SESSION.generated)) ?? [];
    const next = [{ value, at: new Date().toISOString() }, ...list.filter((entry) => entry.value !== value)].slice(0, GENERATED_HISTORY);
    await this.session.set({ [SESSION.generated]: next });
    // A lock that landed meanwhile has already removed the list: this write mustn't bring it back.
    const after = await this.counts();
    if (after.locks !== before.locks || after.wipes !== before.wipes) {
      await this.session.remove([SESSION.generated]);
    }
  }

  async generatedHistory(): Promise<{ value: string; at: string }[]> {
    if (!(await this.session.get<string>(SESSION.loginsKey))) {
      return [];
    }
    return (await this.session.get<{ value: string; at: string }[]>(SESSION.generated)) ?? [];
  }

  private async key(): Promise<Uint8Array> {
    const key = await this.session.get<string>(SESSION.loginsKey);
    if (!key) {
      throw new LockedError();
    }
    return base64UrlToBytes(key);
  }

  // --- Sync -----------------------------------------------------------------------

  /**
   * Fetches login ciphertext since the cursor. Keeps a per-item version
   * mark and refuses anything older, and a cursor that goes backwards, so a
   * compromised server can't replay old ciphertext or hide a delete.
   */
  private syncRunning: Promise<{ complete: boolean }> | null = null;
  private syncQueued: Promise<{ complete: boolean }> | null = null;

  /**
   * One run at a time. Each run reads the marks at its start and writes them back at its end,
   * so two at once would let the slower one put back marks the other had raised: a server
   * holding one request open could then replay an old copy into it. A call made while a run
   * is under way gets one more run after it, shared with any other caller that's waiting.
   */
  sync(): Promise<{ complete: boolean }> {
    if (!this.syncRunning) {
      const run = this.syncOnce().finally(() => {
        if (this.syncRunning === run) {
          this.syncRunning = null;
        }
      });
      this.syncRunning = run;
      return run;
    }
    this.syncQueued ??= this.syncRunning
      .catch(() => undefined)
      .then(() => {
        this.syncQueued = null;
        return this.sync();
      });
    return this.syncQueued;
  }

  private async syncOnce(): Promise<{ complete: boolean }> {
    const dispatchedDevice = await this.ensureOriginScope();
    if (!dispatchedDevice) {
      throw new Error("This browser isn't linked to Relocker.");
    }
    const before = await this.counts();
    const keyset = await this.local.get<KeysetRecord>(LOCAL.keyset);
    if (!this.isTrustedKeyset(keyset)) {
      return { complete: false };
    }
    let cursor = (await this.local.get<number>(LOCAL.cursor)) ?? 0;
    const floor = await this.local.get<number>(LOCAL.cursorFloor);
    const marks = (await this.local.get<Record<string, number>>(LOCAL.marks)) ?? {};
    // Authenticated baseline for tombstone jump checks: starts at pre-sync marks and advances
    // only on authenticated live rows, never from unauthenticated tombstones.
    const trustedMarks: Record<string, number> = { ...marks };
    const tombstonedInSync = new Map<string, number>();
    const rows = (await this.local.get<Record<string, CachedRow>>(LOCAL.rows)) ?? {};
    const previousWarnings = (await this.local.get<string[]>(LOCAL.warnings)) ?? [];
    const runWarnings = new Set<string>();
    // Never advance the cursor without authenticating every arriving row with the unlocked key.
    // Otherwise a later release could mistake previously unchecked rows for a fully checked copy.
    const keyText = await this.session.get<string>(SESSION.loginsKey);
    if (!keyText) throw new LockedError();
    const key = base64UrlToBytes(keyText);
    let reachedEnd = false;
    let restarted = false;
    let receivedPage = false;
    try {
      for (let pages = 0; pages < MAX_SYNC_PAGES; pages += 1) {
        const page = await this.call<SyncPage>("GET", `/api/sync?since=${cursor}`, undefined, dispatchedDevice).catch((error: unknown) => {
          // An answer nobody can read is a malformed page, not a server that's away.
          if (error instanceof GarbledAnswerError) return null;
          throw error;
        });
        receivedPage = true;
        if (
          !page ||
          typeof page !== "object" ||
          Array.isArray(page) ||
          typeof page.keysetId !== "string" ||
          typeof page.hasMore !== "boolean" ||
          !Array.isArray(page.items)
        ) {
          runWarnings.add(MALFORMED_PAGE_WARNING);
          break;
        }
        if (page.keysetId !== keyset.keysetId) {
          runWarnings.add("The vault's keys changed on the server. Forget this browser and link it again.");
          break;
        }
        if (!Number.isSafeInteger(page.cursor) || page.cursor < 0) {
          runWarnings.add(BAD_CURSOR_WARNING);
          break;
        }
        if (page.items.length > MAX_SYNC_PAGE_ITEMS) {
          runWarnings.add(OVERSIZED_PAGE_WARNING);
          break;
        }
        if (page.cursor < cursor) {
          runWarnings.add(BACKWARDS_WARNING);
          // Fetch everything again, once. The marks still refuse every older copy, so this is
          // safe, and it frees a browser a server once sent too high a position: kept, that
          // position would make every later answer look like a rollback, for good.
          if (restarted) break;
          restarted = true;
          cursor = 0;
          continue;
        }
        if (page.hasMore && page.cursor === cursor) {
          runWarnings.add(STUCK_SYNC_WARNING);
          break;
        }
        const seenInPage = new Set<string>();
        for (const row of page.items) {
          await this.applyRow(row, keyset.keysetId, key, marks, trustedMarks, tombstonedInSync, seenInPage, rows, runWarnings);
        }
        cursor = page.cursor;
        if (!page.hasMore) {
          reachedEnd = true;
          break;
        }
      }
    } catch (error) {
      // Once any page has arrived, a later transport failure is an unfinished sync, not a
      // clean offline check. Refuse cached release until a future full sync completes.
      if (receivedPage) {
        await this.withLinkLock(async () => {
          const current = await this.local.get<DeviceRecord>(LOCAL.device);
          if ((await this.counts()).wipes === before.wipes && ExtensionVault.sameLink(current, dispatchedDevice)) {
            await this.local.set({ [LOCAL.incompleteSync]: true });
          }
        });
      }
      throw error;
    } finally {
      key?.fill(0);
    }
    // Linked again after a revocation: having caught up, the server must be at least where it was.
    // Checked once; after that the cursor is this browser's own again.
    if (floor !== undefined && reachedEnd && cursor < floor) {
      runWarnings.add(BACKWARDS_WARNING);
    }
    // Forgotten or revoked while this ran: write nothing back.
    const afterFetch = await this.counts();
    if (afterFetch.wipes !== before.wipes) {
      return { complete: false };
    }
    const cleanRun = reachedEnd && runWarnings.size === 0 && afterFetch.locks === before.locks;
    const warnings = new Set<string>(
      cleanRun ? previousWarnings.filter((warning) => !TRANSIENT_WARNINGS.has(warning)) : previousWarnings
    );
    for (const warning of runWarnings) {
      warnings.add(warning);
    }
    const complete = cleanRun && warnings.size === 0;
    const now = new Date().toISOString();
    await this.local.set({
      [LOCAL.cursor]: cursor,
      [LOCAL.marks]: marks,
      [LOCAL.rows]: rows,
      [LOCAL.warnings]: [...warnings],
      [LOCAL.lastSyncAt]: now,
      [LOCAL.incompleteSync]: !complete,
      ...(complete ? { [LOCAL.lastVerifiedSyncAt]: now } : {})
    });
    if (floor !== undefined && (reachedEnd || cursor >= floor)) {
      await this.local.remove([LOCAL.cursorFloor]);
    }
    // A wipe that landed while this was writing wins too: take the cache back out.
    const afterWrite = await this.counts();
    if (afterWrite.wipes !== before.wipes) {
      await this.local.remove([LOCAL.cursor, LOCAL.marks, LOCAL.rows, LOCAL.warnings, LOCAL.lastSyncAt, LOCAL.lastVerifiedSyncAt, LOCAL.incompleteSync]);
      return { complete: false };
    }
    if (afterWrite.locks !== before.locks) {
      if (complete) await this.local.remove([LOCAL.lastVerifiedSyncAt]);
      return { complete: false };
    }
    return { complete };
  }

  /**
   * Before a fill or copy, see every current change and authenticate it with this browser's key.
   * When the server cannot answer, the popup must explicitly approve one use of a recent fully
   * checked copy. A partial page or integrity warning never qualifies as being offline.
   */
  async requireFreshForRelease(allowOffline = false): Promise<void> {
    if (!(await this.ensureOriginScope())) throw new LockedError("This browser isn't linked to Relocker.");
    if (!(await this.session.get<string>(SESSION.loginsKey))) throw new LockedError();
    try {
      const result = await this.sync();
      if (!result.complete) {
        throw new FillFreshnessError("Relocker couldn't finish a full sync, so it won't fill or copy yet. Try again, or link this browser again.", "FILL_SYNC_INCOMPLETE");
      }
      return;
    } catch (error) {
      if (!cannotCheckCurrentPermissions(error)) throw error;
    }

    const [stamp, warnings, incomplete] = await Promise.all([
      this.local.get<string>(LOCAL.lastVerifiedSyncAt),
      this.local.get<string[]>(LOCAL.warnings),
      this.local.get<boolean>(LOCAL.incompleteSync)
    ]);
    if (incomplete || warnings?.length) {
      throw new FillFreshnessError("The last sync had a problem, and Relocker can't check with its server now. Go online, or link this browser again, to fill or copy.", "FILL_SYNC_INCOMPLETE");
    }
    if (!stamp || !fillsOfflineUntil(stamp, Date.now())) {
      throw new FillFreshnessError("Relocker can't check with its server, and hasn't had a full sync in the past 7 days. Go online, or link this browser again, to fill or copy.", "OFFLINE_COPY_TOO_OLD");
    }
    if (!allowOffline) {
      throw new FillFreshnessError(`Relocker can't check with its server, so this login may be out of date. Last full sync: ${new Date(stamp).toLocaleString()}.`, "OFFLINE_FILL_CONFIRM");
    }
    if (!(await this.session.get<string>(SESSION.loginsKey))) throw new LockedError();
  }

  /** Takes one sync row into the copy, or refuses it with a warning. */
  private async applyRow(
    row: SyncPage["items"][number],
    keysetId: string,
    key: Uint8Array | null,
    marks: Record<string, number>,
    trustedMarks: Record<string, number>,
    tombstonedInSync: Map<string, number>,
    seenInPage: Set<string>,
    rows: Record<string, CachedRow>,
    warnings: Set<string>
  ): Promise<void> {
    if (row.collection !== COLLECTION || row.keysetId !== keysetId || !isUuidV4(row.id) || typeof row.rowVersion !== "number" || row.rowVersion < 1) {
      warnings.add("The server sent a malformed login row. It was ignored.");
      return;
    }
    if (!Number.isSafeInteger(row.rowVersion)) {
      warnings.add("The server sent a login with a version no real server reaches. It was ignored.");
      return;
    }
    if (seenInPage.has(row.id)) {
      warnings.add("The server sent the same login twice in one sync page. The duplicate was ignored.");
      return;
    }
    seenInPage.add(row.id);
    const mark = marks[row.id];
    if (mark !== undefined && row.rowVersion < mark) {
      warnings.add("The server sent an older copy of a login than this browser already had. It was ignored.");
      return;
    }
    if (row.deletedAt || row.ciphertext === null) {
      const previousTombstone = tombstonedInSync.get(row.id);
      if (previousTombstone !== undefined) {
        if (row.rowVersion === previousTombstone) {
          delete rows[row.id];
          return;
        }
        warnings.add("The server sent conflicting deletes for a login in the same sync. The extra delete was ignored.");
        return;
      }
      // A delete carries nothing to authenticate. Compare against the pre-sync (or authenticated
      // in-sync) baseline so a server cannot step tombstones across rows or pages in one sync to
      // inflate version marks past the jump limit.
      const base = trustedMarks[row.id] ?? 0;
      let applied: number;
      if (row.rowVersion > base + TOMBSTONE_JUMP_LIMIT) {
        warnings.add("The server deleted a login at a version far beyond the one this browser had. It was removed here, and newer copies of it will still be accepted.");
        applied = Math.max(mark ?? 0, base + 1);
      } else {
        applied = row.rowVersion;
      }
      marks[row.id] = applied;
      tombstonedInSync.set(row.id, applied);
      delete rows[row.id];
      return;
    }
    if (key && !(await authenticates(keysetId, row.id, row.rowVersion, key, row.ciphertext))) {
      warnings.add("The server sent a login that doesn't decrypt with this vault's key. It was ignored.");
      return;
    }
    if (key) {
      trustedMarks[row.id] = row.rowVersion;
    }
    marks[row.id] = row.rowVersion;
    rows[row.id] = { rowVersion: row.rowVersion, ciphertext: row.ciphertext };
  }

  // --- Logins ---------------------------------------------------------------------

  /**
   * Runs work that ends in a decrypted secret, and gives its result out only if this browser
   * neither locked nor was forgotten meanwhile: a lock wins over a fill or a copy under way.
   */
  private async whileUnlocked<T>(work: () => Promise<T>): Promise<T> {
    const before = await this.counts();
    const result = await work();
    const after = await this.counts();
    if (after.locks !== before.locks || after.wipes !== before.wipes) {
      throw new LockedError("Relocker locked while that was under way. Unlock and try again.");
    }
    return result;
  }

  private decryptAll(): Promise<Map<string, LoginPayload | null>> {
    return this.whileUnlocked(() => this.decryptRows());
  }

  private async decryptRows(): Promise<Map<string, LoginPayload | null>> {
    if (!(await this.ensureOriginScope())) {
      throw new LockedError("This browser isn't linked to Relocker.");
    }
    const key = await this.key();
    const keyset = await this.local.get<KeysetRecord>(LOCAL.keyset);
    if (!this.isTrustedKeyset(keyset)) {
      key.fill(0);
      throw new LockedError("This browser isn't linked to Relocker.");
    }
    const rows = (await this.local.get<Record<string, CachedRow>>(LOCAL.rows)) ?? {};
    const result = new Map<string, LoginPayload | null>();
    try {
      for (const [id, row] of Object.entries(rows)) {
        try {
          const payload = await decryptItem({
            keysetId: keyset!.keysetId,
            collection: COLLECTION,
            itemId: id,
            rowVersion: row.rowVersion,
            collectionKey: key,
            ciphertext: row.ciphertext
          });
          result.set(id, payload.type === "login" ? payload : null);
        } catch {
          result.set(id, null);
        }
      }
    } finally {
      key.fill(0);
    }
    return result;
  }

  private static summary(id: string, payload: LoginPayload): LoginSummary {
    return {
      id,
      title: payload.title,
      username: payload.username,
      hosts: payload.hosts,
      favorite: payload.favorite,
      hasTotp: Boolean(payload.totpSeed && parseSiteTotpSeed(payload.totpSeed))
    };
  }

  /** Every readable, unarchived login, without its secrets. */
  async logins(): Promise<LoginSummary[]> {
    const all = await this.decryptAll();
    return [...all]
      .flatMap(([id, payload]) => (payload && !payload.archived ? [ExtensionVault.summary(id, payload)] : []))
      .sort((left, right) => left.title.localeCompare(right.title, undefined, { sensitivity: "base" }));
  }

  /** Logins whose hosts match the page, exact matches first. */
  async matches(url: string): Promise<LoginSummary[]> {
    const page = pageAddress(url);
    if (!page) {
      return [];
    }
    const ranked: LoginSummary[] = [];
    for (const login of await this.logins()) {
      const match = matchHosts(page.host, login.hosts);
      if (match) {
        ranked.push({ ...login, match });
      }
    }
    return ranked.sort((left, right) => Number(left.match === "domain") - Number(right.match === "domain"));
  }

  private async login(id: string): Promise<LoginPayload> {
    const payload = (await this.decryptAll()).get(id);
    if (!payload || payload.archived) {
      throw new Error("That login isn't in this browser's copy of the vault.");
    }
    return payload;
  }

  /**
   * What to fill on a page: only if the login matches the page's host as
   * the service worker sees it. Never takes the popup's word for the page.
   */
  async fillFor(id: string, url: string): Promise<{ username: string; password: string; origin: string; secure: boolean; destinations: string[] }> {
    const page = pageAddress(url);
    const login = await this.login(id);
    if (!page || !matchHosts(page.host, login.hosts)) {
      throw new Error("That login isn't for this site.");
    }
    return { username: login.username, password: login.password, origin: page.origin, secure: page.secure, destinations: ownDestinations(page.host, login.hosts) };
  }

  /** The login's current authenticator code, only for a page its hosts match. */
  async codeFor(id: string, url: string): Promise<{ code: string; origin: string; secure: boolean; destinations: string[] }> {
    const page = pageAddress(url);
    const login = await this.login(id);
    if (!page || !matchHosts(page.host, login.hosts)) {
      throw new Error("That login isn't for this site.");
    }
    const { value } = await this.secret(id, "totp");
    return { code: value, origin: page.origin, secure: page.secure, destinations: ownDestinations(page.host, login.hosts) };
  }

  secret(id: string, field: "username" | "password" | "totp"): Promise<{ value: string; secondsLeft?: number }> {
    return this.whileUnlocked(() => this.readSecret(id, field));
  }

  private async readSecret(id: string, field: "username" | "password" | "totp"): Promise<{ value: string; secondsLeft?: number }> {
    const login = await this.login(id);
    if (field === "username") return { value: login.username };
    if (field === "password") return { value: login.password };
    const seed = login.totpSeed ? parseSiteTotpSeed(login.totpSeed) : null;
    if (!seed) {
      throw new Error("That login has no authenticator code.");
    }
    try {
      return { value: await totpCode(seed, totpStep(Date.now())), secondsLeft: totpSecondsRemaining(Date.now()) };
    } finally {
      seed.fill(0);
    }
  }

  /** Reports a fill or copy for the activity log: the event and item ID only. */
  async record(event: "login.filled" | "login.copied" | "totp.copied" | "totp.filled", itemId: string): Promise<void> {
    await this.call("POST", "/api/audit", { event, itemId }).catch(() => undefined);
  }

  /** Whether the stored Secret Key is the one that failed: the popup then offers to enter another. */
  async hasStoredSecretKey(): Promise<boolean> {
    return Boolean(await this.local.get<string>(LOCAL.secretKey));
  }
}
