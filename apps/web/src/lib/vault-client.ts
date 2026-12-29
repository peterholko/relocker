import {
  COLLECTIONS,
  CORE_COLLECTIONS,
  DEFAULT_KDF_ITERATIONS,
  assertBackupCollections,
  assertItemPayload,
  authVerifier,
  isCoreCollection,
  openBackup,
  openBackupWithMuk,
  sealBackup,
  type BackupContents,
  type BackupFile,
  collectionForType,
  decryptItem,
  deriveAccountKeys,
  encryptItem,
  generateCollectionKey,
  isCollection,
  newKdfParams,
  unwrapCollectionKey,
  wrapCollectionKey,
  writeProof,
  writeVerifier,
  type Collection,
  type ItemPayload,
  type KdfParams
} from "@relocker/crypto";
import { base32Encode, base64UrlToBytes, bytesToBase64Url, isUuidV4, timingSafeEqual } from "@relocker/crypto/encoding";

import { Api, ApiError, isApiError } from "./api.js";
import { wellFormedJson } from "./text.js";

export interface KdfResponse {
  algorithm: "pbkdf2-sha256";
  iterations: number;
  salt: string;
}

interface KeysetResponse {
  keysetId: string;
  version: number;
  kdf: KdfResponse;
  collections: Partial<Record<Collection, { wrappedKey: string; writeVerifier: string }>>;
}

interface SyncRow {
  id: string;
  keysetId: string;
  collection: string;
  rowVersion: number;
  changeSeq: number;
  ciphertext: string | null;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

interface SyncPage {
  keysetId: string;
  items: SyncRow[];
  hasMore: boolean;
  cursor: number;
}

export interface VaultItem {
  id: string;
  collection: Collection;
  rowVersion: number;
  createdAt: string;
  updatedAt: string;
  /** Null when the ciphertext failed to decrypt or validate: shown, never trusted. */
  payload: ItemPayload | null;
}

export type VaultSnapshot =
  | { status: "locked" }
  | {
      status: "unlocked";
      keysetId: string;
      items: readonly VaultItem[];
      /** Things the vault noticed that the owner should know, such as a rolled-back server. */
      warnings: readonly string[];
      /** When the last sync that reached the end began: what this tab holds is at least that new. */
      syncedAt: string | null;
    };

/** The master password or Secret Key didn't open the vault's keys. */
/** The Mac service's collection key doesn't open with the master password and Secret Key. */
export class AgentKeyError extends Error {
  constructor() {
    super("The Mac service's keys on the server don't open with your master password and Secret Key. Remove them, then try again. The service adds them again when it links.");
    this.name = "AgentKeyError";
  }
}

export class WrongCredentialsError extends Error {
  constructor() {
    super("That master password or Secret Key is wrong.");
    this.name = "WrongCredentialsError";
  }
}

interface Unlocked {
  keysetId: string;
  kdf: KdfResponse;
  keys: Map<Collection, Uint8Array>;
  items: Map<string, VaultItem>;
  /** Highest row version seen per item: a lower one is a replay. */
  versions: Map<string, number>;
  /** Counts this browser's writes; `lastWrite` says when each item was last written. */
  writeEpoch?: number;
  lastWrite?: Map<string, number>;
  cursor: number;
  warnings: string[];
  syncedAt?: string;
}

function toKdfParams(kdf: KdfResponse): KdfParams {
  return { algorithm: kdf.algorithm, iterations: kdf.iterations, salt: base64UrlToBytes(kdf.salt) };
}

function wipe(bytes: Uint8Array): void {
  bytes.fill(0);
}

/**
 * The iteration count for newly derived keys: what the vault already uses, or the current
 * default when that is higher, so a vault made under an older default catches up whenever its
 * keys are wrapped again.
 */
function iterationsFor(stored: number): number {
  return Math.max(stored, DEFAULT_KDF_ITERATIONS);
}

/** Thrown when the vault locked while an action was waiting, so the action wasn't finished. */
export class VaultLockedError extends Error {
  constructor() {
    super("The vault locked before this finished, so it wasn't done. Unlock it and try again.");
    this.name = "VaultLockedError";
  }
}

/** What GET /api/backup returns: everything the server holds, as ciphertext. */
interface BackupResponse {
  keysetId: string;
  version: number;
  kdf: KdfResponse;
  collections: Partial<Record<Collection, { wrappedKey: string; writeVerifier: string }>>;
  items: BackupContents["items"];
}

export interface RestoreResult {
  restored: number;
  /** Items in the `agent` collection: the backup keeps them for the Mac service, which isn't restored here. */
  agentItems: number;
  /** Items that didn't open or validate under the backup's keys, or can't be sealed again (see restoreItems). */
  unreadable: string[];
}

export interface SetupInput {
  setupToken: string;
  masterPassword: string;
  secretKey: Uint8Array;
  totpSeed: Uint8Array;
  totpCode: string;
  /** Tests lower this to the minimum to save time. */
  iterations?: number;
}

/**
 * Everything the web app does with keys. It holds the collection keys only
 * in memory while unlocked; `lock()` wipes them. It never sends the master
 * password, Secret Key, muk or a collection key anywhere.
 */
export class VaultClient {
  private unlocked: Unlocked | null = null;
  /** A later Lock or Sign out invalidates every pending unlock and sign-in. */
  private lockEpoch = 0;
  /** Kept for the life of the page so unlocking needs only the master password. */
  private secretKey: Uint8Array | null = null;
  /** Bumped whenever the Secret Key held here changes, so views showing it re-read it. */
  secretKeyRevision = 0;
  private snapshot: VaultSnapshot = { status: "locked" };
  private readonly listeners = new Set<() => void>();
  private readonly signOutTasks = new Set<() => Promise<unknown>>();
  /** Called after the server said the session is gone, once the keys and Secret Key are wiped. */
  onSessionEnded: (() => void) | null = null;

  constructor(readonly api: Api = new Api()) {
    // A session the server ended takes the keys with it, and the Secret Key too: signing in
    // again asks for it anyway, so nothing needs the copy held here.
    api.onAuthRequired = () => {
      this.forgetSecretKey();
      this.lock();
      this.onSessionEnded?.();
    };
  }

  // --- Store -----------------------------------------------------------------

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getSnapshot = (): VaultSnapshot => this.snapshot;

  private publish(): void {
    const state = this.unlocked;
    this.snapshot = state
      ? {
          status: "unlocked",
          keysetId: state.keysetId,
          items: [...state.items.values()],
          warnings: [...state.warnings],
          syncedAt: state.syncedAt ?? null
        }
      : { status: "locked" };
    for (const listener of this.listeners) {
      listener();
    }
  }

  private assertCurrent(epoch: number): void {
    if (this.lockEpoch !== epoch) throw new VaultLockedError();
  }

  private beginUnlock(): number {
    // A newer sign-in attempt must not be replaced by an older response.
    this.lockEpoch += 1;
    return this.lockEpoch;
  }

  private clearUnlocked(): void {
    if (!this.unlocked) return;
    this.unlocked.keys.forEach(wipe);
    this.unlocked.keys.clear();
    this.unlocked.items.clear();
    this.unlocked = null;
  }

  hasSecretKey(): boolean {
    return this.secretKey !== null;
  }

  currentSecretKey(): Uint8Array | null {
    return this.secretKey ? this.secretKey.slice() : null;
  }

  // --- Sign-in ---------------------------------------------------------------

  params(): Promise<{ configured: boolean; keysetId?: string; kdf?: KdfResponse }> {
    return this.api.get("/api/auth/params");
  }

  async setup(input: SetupInput): Promise<void> {
    const epoch = this.beginUnlock();
    const keysetId = crypto.randomUUID();
    const kdf = newKdfParams(input.iterations);
    const { muk, authKey } = await deriveAccountKeys({
      masterPassword: input.masterPassword,
      secretKey: input.secretKey,
      keysetId,
      kdf
    });
    const keys = new Map<Collection, Uint8Array>();
    const collections: Record<string, { wrappedKey: string; writeVerifier: string }> = {};
    const kdfBody = { algorithm: kdf.algorithm, iterations: kdf.iterations, salt: bytesToBase64Url(kdf.salt) };
    try {
      // Setup creates the core collections; the Mac service adds `agent` when it first links.
      for (const collection of CORE_COLLECTIONS) {
        const collectionKey = generateCollectionKey();
        keys.set(collection, collectionKey);
        const wrappedKey = await wrapCollectionKey({ muk, keysetId, collection, collectionKey });
        const reopened = await unwrapCollectionKey({ muk, keysetId, collection, wrappedKey });
        if (!timingSafeEqual(reopened, collectionKey)) {
          throw new Error("A collection key did not survive wrapping.");
        }
        wipe(reopened);
        collections[collection] = { wrappedKey, writeVerifier: await writeVerifier(collectionKey) };
      }
      this.assertCurrent(epoch);
      await this.api.post("/api/setup", {
        setupToken: input.setupToken,
        keyset: { id: keysetId, kdf: kdfBody, authVerifier: await authVerifier(authKey), collections },
        totp: { seed: base32Encode(input.totpSeed), code: input.totpCode }
      });
      this.assertCurrent(epoch);
    } catch (error) {
      keys.forEach(wipe);
      throw error;
    } finally {
      wipe(muk);
      wipe(authKey);
    }
    this.secretKey = input.secretKey.slice();
    this.unlocked = {
      keysetId,
      kdf: kdfBody,
      keys,
      items: new Map(),
      versions: new Map(),
      cursor: 0,
      warnings: []
    };
    this.publish();
  }

  /** Signs in: derives authKey locally, sends it with the TOTP code, then unlocks. */
  async login(input: { masterPassword: string; secretKey: Uint8Array; totpCode: string }): Promise<void> {
    const epoch = this.beginUnlock();
    const params = await this.params();
    if (!params.configured || !params.keysetId || !params.kdf) {
      throw new ApiError(409, "NOT_SET_UP", "This vault hasn't been set up yet.");
    }
    const { muk, authKey } = await deriveAccountKeys({
      masterPassword: input.masterPassword,
      secretKey: input.secretKey,
      keysetId: params.keysetId,
      kdf: toKdfParams(params.kdf)
    });
    try {
      await this.api.post("/api/auth/login", { authKey: bytesToBase64Url(authKey), totpCode: input.totpCode });
      this.assertCurrent(epoch);
      await this.openKeyset(muk, undefined, epoch);
      this.secretKey = input.secretKey.slice();
    } finally {
      wipe(muk);
      wipe(authKey);
    }
  }

  /**
   * Break-glass for a lost authenticator: the one-time RECOVERY_TOKEN Worker
   * secret plus authKey replace the TOTP seed, then the vault opens as usual.
   */
  async recover(input: {
    recoveryToken: string;
    masterPassword: string;
    secretKey: Uint8Array;
    totpSeed: Uint8Array;
    totpCode: string;
  }): Promise<void> {
    const epoch = this.beginUnlock();
    const params = await this.params();
    if (!params.configured || !params.keysetId || !params.kdf) {
      throw new ApiError(409, "NOT_SET_UP", "This vault hasn't been set up yet.");
    }
    const { muk, authKey } = await deriveAccountKeys({
      masterPassword: input.masterPassword,
      secretKey: input.secretKey,
      keysetId: params.keysetId,
      kdf: toKdfParams(params.kdf)
    });
    try {
      await this.api.post("/api/auth/recover", {
        recoveryToken: input.recoveryToken,
        authKey: bytesToBase64Url(authKey),
        totp: { seed: base32Encode(input.totpSeed), code: input.totpCode }
      });
      this.assertCurrent(epoch);
      await this.openKeyset(muk, undefined, epoch);
      this.secretKey = input.secretKey.slice();
    } finally {
      wipe(muk);
      wipe(authKey);
    }
  }

  /** With a live session: re-derives muk from the master password and opens the keys. */
  async unlock(input: { masterPassword: string; secretKey?: Uint8Array }): Promise<void> {
    const epoch = this.beginUnlock();
    const secretKey = input.secretKey ?? this.secretKey;
    if (!secretKey) {
      throw new WrongCredentialsError();
    }
    const keyset = await this.api.get<KeysetResponse>("/api/keyset");
    const { muk, authKey } = await deriveAccountKeys({
      masterPassword: input.masterPassword,
      secretKey,
      keysetId: keyset.keysetId,
      kdf: toKdfParams(keyset.kdf)
    });
    wipe(authKey);
    try {
      await this.openKeyset(muk, keyset, epoch);
      this.secretKey = secretKey.slice();
    } finally {
      wipe(muk);
    }
  }

  private async openKeyset(muk: Uint8Array, known: KeysetResponse | undefined, epoch: number): Promise<void> {
    const keyset = known ?? (await this.api.get<KeysetResponse>("/api/keyset"));
    this.assertCurrent(epoch);
    if (!keyset.collections || CORE_COLLECTIONS.some((collection) => !keyset.collections[collection])) {
      throw new Error("The server didn't send every vault key. The vault was not opened.");
    }
    const keys = new Map<Collection, Uint8Array>();
    try {
      // The web app only ever holds the core keys; the server doesn't send it the Mac service's.
      for (const collection of CORE_COLLECTIONS) {
        const entry = keyset.collections[collection];
        if (!entry) throw new Error("A vault key is missing.");
        const key = await unwrapCollectionKey({ muk, keysetId: keyset.keysetId, collection, wrappedKey: entry.wrappedKey });
        // The key check value must match what the server holds for it.
        if ((await writeVerifier(key)) !== entry.writeVerifier) {
          wipe(key);
          throw new WrongCredentialsError();
        }
        keys.set(collection, key);
      }
    } catch (error) {
      keys.forEach(wipe);
      if (this.lockEpoch !== epoch) throw new VaultLockedError();
      if (error instanceof WrongCredentialsError) {
        throw error;
      }
      throw new WrongCredentialsError();
    }
    if (this.lockEpoch !== epoch) {
      keys.forEach(wipe);
      throw new VaultLockedError();
    }
    this.clearUnlocked();
    const state: Unlocked = {
      keysetId: keyset.keysetId,
      kdf: keyset.kdf,
      keys,
      items: new Map(),
      versions: new Map(),
      cursor: 0,
      warnings: []
    };
    this.unlocked = state;
    try {
      await this.sync();
      this.assertCurrent(epoch);
    } catch (error) {
      if (this.unlocked === state) this.lock();
      throw error;
    }
  }

  /** Wipes every key and decrypted item from memory. The session stays signed in. */
  lock(): void {
    this.lockEpoch += 1;
    this.clearUnlocked();
    this.publish();
  }

  forgetSecretKey(): void {
    if (this.secretKey) {
      wipe(this.secretKey);
    }
    this.secretKey = null;
  }

  /** Starts cleanup as sign-out begins; returns a function that unregisters it. */
  beforeSignOut(task: () => Promise<unknown>): () => void {
    this.signOutTasks.add(task);
    return () => {
      this.signOutTasks.delete(task);
    };
  }

  /** Signs out. Whether or not the server could be told, the keys and Secret Key are wiped here. */
  async signOut(): Promise<void> {
    this.forgetSecretKey();
    this.lock();
    // A stalled cleanup request must not delay session revocation. Revoking the
    // issuing session also invalidates any link code it created.
    const cleanups = [...this.signOutTasks].map((task) => {
      try {
        return Promise.resolve(task());
      } catch (error) {
        return Promise.reject(error);
      }
    });
    void Promise.allSettled(cleanups);
    await this.api.post("/api/auth/logout");
  }

  reauth(totpCode: string): Promise<{ freshUntil: string }> {
    return this.api.post("/api/auth/reauth", { totpCode });
  }

  /**
   * Runs an action that may need a fresh authenticator code. When the server asks for one,
   * `askForCode` gets it (null when the owner cancels), and the action runs once more. Never
   * once the vault has locked meanwhile: the lock is there to stop someone with a code but
   * not the master password, so a code alone must not finish what an unlocked vault started.
   */
  async withFreshCode<T>(action: () => Promise<T>, askForCode: () => Promise<string | null>): Promise<T> {
    const started = this.unlocked;
    const lockedSince = () => started !== null && this.unlocked !== started;
    try {
      return await action();
    } catch (error) {
      if (!isApiError(error, "FRESH_TOTP_REQUIRED")) {
        throw error;
      }
      for (;;) {
        if (lockedSince()) throw new VaultLockedError();
        const code = await askForCode();
        if (lockedSince()) throw new VaultLockedError();
        if (code === null) throw error;
        try {
          await this.reauth(code);
          break;
        } catch (reauthError) {
          if (!isApiError(reauthError, "INVALID_TOTP_CODE")) {
            throw reauthError;
          }
        }
      }
      if (lockedSince()) throw new VaultLockedError();
      return action();
    }
  }

  // --- Sync ------------------------------------------------------------------

  private requireUnlocked(): Unlocked {
    if (!this.unlocked) {
      throw new Error("The vault is locked.");
    }
    return this.unlocked;
  }

  private syncRunning: Promise<void> | null = null;
  private syncQueued: Promise<void> | null = null;

  /**
   * Picks up changes, one run at a time. Two runs at once could apply pages out of order, which
   * reads as the server sending an older copy, and could move the cursor back. A call made while
   * a run is under way gets one more run after it, shared with any other caller that's waiting.
   */
  sync(): Promise<void> {
    if (!this.syncRunning) {
      const run: Promise<void> = this.syncOnce().finally(() => {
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

  private static addWarning(state: Unlocked, message: string): void {
    if (!state.warnings.includes(message)) {
      state.warnings.push(message);
    }
  }

  private async syncOnce(): Promise<void> {
    const state = this.requireUnlocked();
    const startedAt = state.writeEpoch ?? 0;
    const began = new Date().toISOString();
    const MAX_SYNC_PAGES = 100;
    const MAX_SYNC_PAGE_ITEMS = 1_000;
    // Authenticated baseline for tombstone jump checks: starts at pre-sync versions and advances
    // only when a live item decrypts cleanly, never from unauthenticated tombstones.
    const trustedVersions = new Map(state.versions);
    const tombstonedInSync = new Map<string, number>();
    let since = state.cursor;
    for (let pages = 0; pages < MAX_SYNC_PAGES; pages += 1) {
      const page = await this.api.get<SyncPage>(`/api/sync?since=${since}`);
      if (this.unlocked !== state) {
        return; // Locked while syncing.
      }
      if (!page || typeof page !== "object" || Array.isArray(page) || !Array.isArray(page.items) || typeof page.hasMore !== "boolean") {
        VaultClient.addWarning(state, "The server sent a malformed sync page. Nothing in that answer was used.");
        break;
      }
      if (page.keysetId !== state.keysetId) {
        VaultClient.addWarning(state, "The vault's keys changed on the server. Sign in again.");
        break;
      }
      if (!Number.isSafeInteger(page.cursor) || page.cursor < 0) {
        VaultClient.addWarning(state, "The server sent a sync position no real server reaches. Nothing in that answer was used.");
        break;
      }
      if (page.items.length > MAX_SYNC_PAGE_ITEMS) {
        VaultClient.addWarning(state, "The server sent more items in one sync page than allowed. Nothing in that answer was used.");
        break;
      }
      if (page.cursor < since) {
        VaultClient.addWarning(
          state,
          "The server's data went backwards (a restore or tampering). Changes since then are not shown as current."
        );
        break;
      }
      if (page.hasMore && page.cursor === since) {
        VaultClient.addWarning(state, "The server kept saying there was more without moving on, so this sync stopped.");
        break;
      }
      const seenInPage = new Set<string>();
      for (const row of page.items) {
        await this.applyRow(state, row, startedAt, trustedVersions, tombstonedInSync, seenInPage);
        if (this.unlocked !== state) return;
      }
      since = page.cursor;
      if (!page.hasMore) {
        state.syncedAt = began;
        break;
      }
    }
    state.cursor = since;
    this.publish();
  }

  private async applyRow(
    state: Unlocked,
    row: SyncRow,
    syncStartedAt: number,
    trustedVersions: Map<string, number>,
    tombstonedInSync: Map<string, number>,
    seenInPage: Set<string>
  ): Promise<void> {
    const TOMBSTONE_JUMP_LIMIT = 1_000;
    if (
      this.unlocked !== state ||
      !isCollection(row.collection) ||
      row.keysetId !== state.keysetId ||
      !isUuidV4(row.id) ||
      typeof row.rowVersion !== "number" ||
      !Number.isSafeInteger(row.rowVersion) ||
      row.rowVersion < 1
    ) {
      return;
    }
    if (seenInPage.has(row.id)) {
      VaultClient.addWarning(state, "The server sent the same item twice in one sync page. The duplicate was ignored.");
      return;
    }
    seenInPage.add(row.id);
    const known = state.versions.get(row.id);
    if (known !== undefined && row.rowVersion < known) {
      // An older copy is a replay, unless this browser wrote the item while this sync was
      // under way: then the server answered the sync before the write landed.
      if ((state.lastWrite?.get(row.id) ?? -1) <= syncStartedAt) {
        VaultClient.addWarning(state, "The server sent an older copy of an item than this browser already has. It was ignored.");
      }
      return;
    }
    if (row.deletedAt || row.ciphertext === null) {
      const previousTombstone = tombstonedInSync.get(row.id);
      if (previousTombstone !== undefined) {
        if (row.rowVersion === previousTombstone) {
          state.items.delete(row.id);
          return;
        }
        VaultClient.addWarning(state, "The server sent conflicting deletes for an item in the same sync. The extra delete was ignored.");
        return;
      }
      const base = trustedVersions.get(row.id) ?? 0;
      let applied: number;
      if (row.rowVersion > base + TOMBSTONE_JUMP_LIMIT) {
        VaultClient.addWarning(
          state,
          "The server deleted an item at a version far beyond the one this browser had. It was removed here, and newer copies of it will still be accepted."
        );
        applied = Math.max(known ?? 0, base + 1);
      } else {
        applied = row.rowVersion;
      }
      state.versions.set(row.id, applied);
      tombstonedInSync.set(row.id, applied);
      state.items.delete(row.id);
      return;
    }
    const key = state.keys.get(row.collection);
    if (!key) {
      return;
    }
    let payload: ItemPayload | null = null;
    try {
      payload = await decryptItem({
        keysetId: state.keysetId,
        collection: row.collection,
        itemId: row.id,
        rowVersion: row.rowVersion,
        collectionKey: key,
        ciphertext: row.ciphertext
      });
    } catch {
      payload = null;
    }
    // Decryption can finish after a lock wiped the state. Do not retain the plaintext.
    if (this.unlocked !== state) return;
    if (payload === null) {
      // Never let unauthenticated ciphertext poison version high-water marks or clobber a valid item.
      const existing = state.items.get(row.id);
      if (existing?.payload) {
        VaultClient.addWarning(state, "The server sent an item that doesn't decrypt with this vault's key. It was ignored.");
        return;
      }
      state.items.set(row.id, {
        id: row.id,
        collection: row.collection,
        rowVersion: row.rowVersion,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
        payload: null
      });
      return;
    }
    trustedVersions.set(row.id, row.rowVersion);
    state.versions.set(row.id, row.rowVersion);
    state.items.set(row.id, {
      id: row.id,
      collection: row.collection,
      rowVersion: row.rowVersion,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
      payload
    });
  }

  // --- Items -----------------------------------------------------------------

  item(id: string): VaultItem | undefined {
    return this.unlocked?.items.get(id);
  }

  private async sealed(state: Unlocked, collection: Collection, itemId: string, rowVersion: number, payload: ItemPayload) {
    const rawKey = state.keys.get(collection);
    if (!rawKey) {
      throw new Error("This browser doesn't hold that collection's key.");
    }
    const key = rawKey.slice();
    try {
      return {
        keysetId: state.keysetId,
        collection,
        ciphertext: await encryptItem({ keysetId: state.keysetId, collection, itemId, rowVersion, collectionKey: key, payload }),
        writeProof: bytesToBase64Url(await writeProof(key))
      };
    } finally {
      wipe(key);
    }
  }

  private remember(state: Unlocked, item: VaultItem): void {
    if (this.unlocked !== state) return;
    state.items.set(item.id, item);
    state.versions.set(item.id, item.rowVersion);
    state.writeEpoch = (state.writeEpoch ?? 0) + 1;
    (state.lastWrite ??= new Map()).set(item.id, state.writeEpoch);
    this.publish();
  }

  /** The server must store exactly the version the ciphertext was sealed for. */
  private static expectVersion(actual: number, expected: number): void {
    if (actual !== expected) {
      throw new Error(`The server stored version ${actual} where ${expected} was sealed. The change wasn't recorded here; reload.`);
    }
  }

  async createItem(payload: ItemPayload): Promise<VaultItem> {
    const state = this.requireUnlocked();
    const epoch = this.lockEpoch;
    const assertStillOpen = () => {
      if (this.unlocked !== state || this.lockEpoch !== epoch) {
        throw new VaultLockedError();
      }
    };
    const collection = collectionForType(payload.type);
    const id = crypto.randomUUID();
    const sealed = await this.sealed(state, collection, id, 1, payload);
    assertStillOpen();
    const result = await this.api.post<{ rowVersion: number; updatedAt: string }>("/api/items", {
      id,
      ...sealed
    });
    assertStillOpen();
    VaultClient.expectVersion(result.rowVersion, 1);
    const item: VaultItem = {
      id,
      collection,
      rowVersion: result.rowVersion,
      createdAt: result.updatedAt,
      updatedAt: result.updatedAt,
      payload
    };
    this.remember(state, item);
    return item;
  }

  /** Re-encrypts for the next version; the server refuses it if someone else changed the item first. */
  /**
   * Saves a change. `baseRowVersion` is the version the change was made from:
   * an editor passes the version it opened, so a newer version saved
   * elsewhere meanwhile is a conflict, never silently overwritten.
   */
  async updateItem(id: string, payload: ItemPayload, baseRowVersion?: number): Promise<VaultItem> {
    const state = this.requireUnlocked();
    const epoch = this.lockEpoch;
    const assertStillOpen = () => {
      if (this.unlocked !== state || this.lockEpoch !== epoch) {
        throw new VaultLockedError();
      }
    };
    const current = state.items.get(id);
    if (!current) {
      throw new Error("That item isn't in this browser's copy of the vault.");
    }
    if (collectionForType(payload.type) !== current.collection) {
      throw new Error("An item can't change type.");
    }
    const base = baseRowVersion ?? current.rowVersion;
    try {
      const sealed = await this.sealed(state, current.collection, id, base + 1, payload);
      assertStillOpen();
      const result = await this.api.put<{ rowVersion: number; updatedAt: string }>(`/api/items/${id}`, {
        expectedRowVersion: base,
        ...sealed
      });
      assertStillOpen();
      VaultClient.expectVersion(result.rowVersion, base + 1);
      const item = { ...current, rowVersion: result.rowVersion, updatedAt: result.updatedAt, payload };
      this.remember(state, item);
      return item;
    } catch (error) {
      if (error instanceof ApiError && error.code === "VERSION_CONFLICT" && this.unlocked === state && this.lockEpoch === epoch) {
        await this.sync();
      }
      throw error;
    }
  }

  async deleteItem(id: string): Promise<void> {
    const state = this.requireUnlocked();
    const epoch = this.lockEpoch;
    const assertStillOpen = () => {
      if (this.unlocked !== state || this.lockEpoch !== epoch) {
        throw new VaultLockedError();
      }
    };
    const current = state.items.get(id);
    if (!current) {
      return;
    }
    const rawKey = state.keys.get(current.collection);
    if (!rawKey) {
      throw new Error("This browser doesn't hold that collection's key.");
    }
    const key = rawKey.slice();
    let proof: string;
    try {
      proof = bytesToBase64Url(await writeProof(key));
    } finally {
      wipe(key);
    }
    assertStillOpen();
    await this.api.delete(`/api/items/${id}`, {
      keysetId: state.keysetId,
      collection: current.collection,
      expectedRowVersion: current.rowVersion,
      writeProof: proof
    });
    assertStillOpen();
    state.items.delete(id);
    state.versions.set(id, current.rowVersion + 1);
    // A sync under way may answer with the row as it was before this delete.
    state.writeEpoch = (state.writeEpoch ?? 0) + 1;
    (state.lastWrite ??= new Map()).set(id, state.writeEpoch);
    this.publish();
  }

  // --- Credentials -----------------------------------------------------------

  async changeCredentials(input: {
    currentPassword: string;
    newPassword: string;
    newSecretKey?: Uint8Array;
    iterations?: number;
  }): Promise<void> {
    const state = this.requireUnlocked();
    const epoch = this.lockEpoch;
    const activeSecretKey = this.secretKey?.slice();
    if (!activeSecretKey) {
      throw new WrongCredentialsError();
    }
    const assertStillOpen = () => {
      if (this.unlocked !== state || this.lockEpoch !== epoch) {
        throw new VaultLockedError();
      }
    };
    let oldKeys: Map<Collection, Uint8Array> | null = null;
    let muk: Uint8Array | null = null;
    let authKey: Uint8Array | null = null;
    try {
      // Every stored collection, including `agent`, which the web app otherwise
      // never sees: all of them must be re-wrapped under the new muk, and the
      // server refuses a change that leaves any out.
      const stored = await this.api.get<KeysetResponse>("/api/keyset/rewrap");
      assertStillOpen();
      if (stored.keysetId !== state.keysetId) {
        throw new Error("The vault's keys changed. Lock and unlock again.");
      }
      oldKeys = await this.openAllCollections(input.currentPassword, activeSecretKey, stored);
      assertStillOpen();
      const secretKey = input.newSecretKey ?? activeSecretKey;
      const kdf = newKdfParams(input.iterations ?? iterationsFor(stored.kdf.iterations));
      ({ muk, authKey } = await deriveAccountKeys({
        masterPassword: input.newPassword,
        secretKey,
        keysetId: state.keysetId,
        kdf
      }));
      assertStillOpen();
      const collections: Record<string, { wrappedKey: string; writeProof: string }> = {};
      for (const [collection, key] of oldKeys) {
        const wrappedKey = await wrapCollectionKey({ muk, keysetId: state.keysetId, collection, collectionKey: key });
        const reopened = await unwrapCollectionKey({ muk, keysetId: state.keysetId, collection, wrappedKey });
        if (!timingSafeEqual(reopened, key)) {
          throw new Error("A collection key did not survive re-wrapping.");
        }
        wipe(reopened);
        collections[collection] = { wrappedKey, writeProof: bytesToBase64Url(await writeProof(key)) };
      }
      assertStillOpen();
      const kdfBody = { algorithm: kdf.algorithm, iterations: kdf.iterations, salt: bytesToBase64Url(kdf.salt) };
      try {
        await this.api.put("/api/keyset", {
          keysetId: state.keysetId,
          expectedVersion: stored.version,
          kdf: kdfBody,
          authVerifier: await authVerifier(authKey),
          collections
        });
      } catch (error) {
        // The answer can be lost after the server took the change (a dropped connection,
        // a timeout). Then the new credentials are already the real ones: telling the owner
        // it failed would have them throw the new password or kit away.
        if (isApiError(error) && error.status < 500) {
          throw error;
        }
        const params = await this.params().catch(() => null);
        if (params?.kdf?.salt !== kdfBody.salt) {
          throw error;
        }
      }
      // Do not re-populate secretKey or state if a lock or sign-out landed while PUT was in flight.
      if (this.unlocked !== state || this.lockEpoch !== epoch) {
        // The Secret Key still held is the one just replaced: it can't open the vault again, and
        // with it gone the unlock page asks for the new one.
        if (input.newSecretKey) {
          this.forgetSecretKey();
          this.publish();
        }
        return;
      }
      state.kdf = kdfBody;
      if (input.newSecretKey) {
        this.forgetSecretKey();
        this.secretKey = input.newSecretKey.slice();
      }
      this.secretKeyRevision += 1;
      this.publish();
    } finally {
      wipe(activeSecretKey);
      if (muk) wipe(muk);
      if (authKey) wipe(authKey);
      oldKeys?.forEach(wipe);
    }
  }

  /**
   * Removes the `agent` collection while it holds no items: the way out when
   * its key doesn't open with the master password (a bad first link), which
   * blocks every master password change.
   */
  async removeAgentCollection(): Promise<void> {
    const stored = await this.api.get<KeysetResponse>("/api/keyset/rewrap");
    await this.api.delete("/api/keyset/collections/agent", { expectedVersion: stored.version });
  }

  /**
   * Unwraps every collection in a rewrap response with the current
   * credentials, checking each against its stored verifier and, for the
   * core ones, against the keys already open. Wrong credentials throw
   * WrongCredentialsError.
   */
  private async openAllCollections(
    masterPassword: string,
    secretKey: Uint8Array,
    keyset: KeysetResponse
  ): Promise<Map<Collection, Uint8Array>> {
    const state = this.requireUnlocked();
    const { muk, authKey } = await deriveAccountKeys({
      masterPassword,
      secretKey,
      keysetId: keyset.keysetId,
      kdf: toKdfParams(keyset.kdf)
    });
    wipe(authKey);
    const keys = new Map<Collection, Uint8Array>();
    try {
      for (const collection of COLLECTIONS) {
        const entry = keyset.collections[collection];
        if (!entry) {
          continue;
        }
        let key: Uint8Array;
        try {
          key = await unwrapCollectionKey({ muk, keysetId: keyset.keysetId, collection, wrappedKey: entry.wrappedKey });
        } catch {
          // The core keys opened, so the password is right: the agent's key is what's wrong.
          if (collection === "agent" && keys.size > 0) {
            throw new AgentKeyError();
          }
          throw new WrongCredentialsError();
        }
        keys.set(collection, key);
        if ((await writeVerifier(key)) !== entry.writeVerifier) {
          throw new Error(`The ${collection} key doesn't match what the server holds for it.`);
        }
        const open = state.keys.get(collection);
        if (open && !timingSafeEqual(open, key)) {
          throw new Error(`The ${collection} key changed since this vault was unlocked.`);
        }
      }
      for (const collection of state.keys.keys()) {
        if (!keys.has(collection)) {
          throw new Error(`The server didn't send the ${collection} key to re-wrap.`);
        }
      }
      return keys;
    } catch (error) {
      keys.forEach(wipe);
      throw error;
    } finally {
      wipe(muk);
    }
  }

  /**
   * An encrypted backup of the whole vault (design.md: Backups). The server
   * hands over its ciphertext (with a fresh TOTP). The master password
   * derives muk again; every collection key must open under it and match its
   * check value, every item must decrypt, and every item this browser holds
   * must be there at its version or newer, before the backup is sealed.
   */
  async createBackup(
    masterPassword: string
  ): Promise<{ file: BackupFile; createdAt: string; counts: Partial<Record<Collection, number>>; unreadable: string[] }> {
    const state = this.requireUnlocked();
    const epoch = this.lockEpoch;
    const activeSecretKey = this.secretKey?.slice();
    if (!activeSecretKey) {
      throw new WrongCredentialsError();
    }
    const assertStillOpen = () => {
      if (this.unlocked !== state || this.lockEpoch !== epoch) {
        throw new VaultLockedError();
      }
    };
    let muk: Uint8Array | null = null;
    const keys = new Map<Collection, Uint8Array>();
    try {
      const server = await this.api.get<BackupResponse>("/api/backup");
      assertStillOpen();
      if (server.keysetId !== state.keysetId) {
        throw new Error("The vault's keys changed. Lock and unlock again.");
      }
      assertBackupCollections(server.collections);
      const kdf = toKdfParams(server.kdf);
      const derived = await deriveAccountKeys({ masterPassword, secretKey: activeSecretKey, keysetId: server.keysetId, kdf });
      wipe(derived.authKey);
      muk = derived.muk;
      assertStillOpen();
      for (const collection of COLLECTIONS) {
        const entry = server.collections[collection];
        if (!entry) continue;
        let key: Uint8Array;
        try {
          key = await unwrapCollectionKey({ muk, keysetId: server.keysetId, collection, wrappedKey: entry.wrappedKey });
        } catch {
          if (collection === "logins") throw new WrongCredentialsError();
          throw new Error(`The server's ${collection} key doesn't open with your master password. The backup wasn't made.`);
        }
        keys.set(collection, key);
        const verifier = await writeVerifier(key);
        assertStillOpen();
        const open = state.keys.get(collection);
        if (verifier !== entry.writeVerifier || (open && !timingSafeEqual(key, open))) {
          throw new Error(`The server's ${collection} key doesn't match this vault's. The backup wasn't made.`);
        }
      }
      assertStillOpen();
      const present = new Map(server.items.map((item) => [item.id, item.rowVersion]));
      for (const [id, version] of state.versions) {
        if (state.items.has(id) && (present.get(id) ?? 0) < version) {
          throw new Error("The server's copy is missing changes this browser has seen. The backup wasn't made; sync and try again.");
        }
      }
      // Every row the server sends is held to the newest version this browser has seen of it,
      // deleted items included: a deleted item's old ciphertext still opens, and a restore
      // would bring back what the owner removed.
      for (const item of server.items) {
        if (item.rowVersion < (state.versions.get(item.id) ?? 0)) {
          throw new Error("The server sent an older copy of an item than this browser has seen, or one that was deleted. The backup wasn't made.");
        }
      }
      for (const item of server.items) {
        // The same checks a backup's contents get when it's opened: one bad row would make the whole file unopenable.
        if (!isUuidV4(item.id) || !isCollection(item.collection) || !Number.isSafeInteger(item.rowVersion) || item.rowVersion < 1 || typeof item.ciphertext !== "string") {
          throw new Error("The server sent a malformed item. The backup wasn't made.");
        }
      }
      const unreadable: string[] = [];
      for (const item of server.items) {
        const key = keys.get(item.collection);
        try {
          if (!key) throw new Error("no key");
          await decryptItem({ keysetId: server.keysetId, collection: item.collection, itemId: item.id, rowVersion: item.rowVersion, collectionKey: key, ciphertext: item.ciphertext });
        } catch {
          unreadable.push(item.id);
        }
      }
      assertStillOpen();
      const createdAt = new Date().toISOString();
      const file = await sealBackup({
        muk,
        keysetId: server.keysetId,
        kdf,
        contents: { createdAt, keysetVersion: server.version, collections: server.collections, items: server.items }
      });
      // Offer only a file that is known to open.
      const reopened = await openBackupWithMuk(file, muk);
      assertStillOpen();
      if (reopened.items.length !== server.items.length) {
        throw new Error("The backup didn't read back as written. It wasn't saved.");
      }
      const counts: Partial<Record<Collection, number>> = {};
      for (const item of server.items) counts[item.collection] = (counts[item.collection] ?? 0) + 1;
      return { file, createdAt, counts, unreadable };
    } finally {
      wipe(activeSecretKey);
      if (muk) wipe(muk);
      keys.forEach(wipe);
    }
  }

  /**
   * Recreates a vault from a backup on a server that isn't set up yet. It
   * gets a new keyset (new ID, new KDF salt), so no ciphertext from the old
   * server can ever be replayed into it: the same collection keys are
   * wrapped again, and every item is re-encrypted. The master password and
   * Secret Key in use when the backup was made open it; the authenticator is new.
   */
  async restoreFromBackup(input: {
    setupToken: string;
    file: BackupFile;
    masterPassword: string;
    secretKey: Uint8Array;
    totpSeed: Uint8Array;
    totpCode: string;
    onProgress?: (done: number, total: number) => void;
  }): Promise<RestoreResult> {
    const epoch = this.beginUnlock();
    const { contents, keys: old } = await openBackup(input.file, { masterPassword: input.masterPassword, secretKey: input.secretKey });
    const keys = new Map<Collection, Uint8Array>();
    let fresh: { muk: Uint8Array; authKey: Uint8Array } | null = null;
    try {
      for (const collection of CORE_COLLECTIONS) {
        const entry = contents.collections[collection];
        if (!entry) {
          throw new Error(`The backup has no ${collection} key.`);
        }
        const key = await unwrapCollectionKey({ muk: old.muk, keysetId: input.file.keysetId, collection, wrappedKey: entry.wrappedKey });
        if ((await writeVerifier(key)) !== entry.writeVerifier) {
          wipe(key);
          throw new Error(`The backup's ${collection} key doesn't match its check value.`);
        }
        keys.set(collection, key);
      }
      const keysetId = crypto.randomUUID();
      const kdf = newKdfParams(iterationsFor(input.file.kdf.iterations));
      fresh = await deriveAccountKeys({ masterPassword: input.masterPassword, secretKey: input.secretKey, keysetId, kdf });
      const collections: Record<string, { wrappedKey: string; writeVerifier: string }> = {};
      for (const [collection, key] of keys) {
        const wrappedKey = await wrapCollectionKey({ muk: fresh.muk, keysetId, collection, collectionKey: key });
        const reopened = await unwrapCollectionKey({ muk: fresh.muk, keysetId, collection, wrappedKey });
        if (!timingSafeEqual(reopened, key)) {
          throw new Error("A collection key did not survive re-wrapping.");
        }
        wipe(reopened);
        collections[collection] = { wrappedKey, writeVerifier: await writeVerifier(key) };
      }
      const kdfBody = { algorithm: kdf.algorithm, iterations: kdf.iterations, salt: bytesToBase64Url(kdf.salt) };
      this.assertCurrent(epoch);
      await this.api.post("/api/setup", {
        setupToken: input.setupToken,
        keyset: { id: keysetId, kdf: kdfBody, authVerifier: await authVerifier(fresh.authKey), collections },
        totp: { seed: base32Encode(input.totpSeed), code: input.totpCode }
      });
      this.assertCurrent(epoch);
      this.secretKey = input.secretKey.slice();
      this.secretKeyRevision += 1;
      this.unlocked = { keysetId, kdf: kdfBody, keys, items: new Map(), versions: new Map(), cursor: 0, warnings: [] };
      this.publish();
    } catch (error) {
      keys.forEach(wipe);
      throw error;
    } finally {
      wipe(old.muk);
      wipe(old.authKey);
      if (fresh) {
        wipe(fresh.muk);
        wipe(fresh.authKey);
      }
    }
    return this.restoreItems(contents, input.file.keysetId, input.onProgress);
  }

  /**
   * Uploads a backup's items into this vault, which holds the same collection
   * keys: each is decrypted under the backup's keyset and re-encrypted under
   * this one, keeping its ID. Items already here are skipped, so an
   * interrupted restore can be run again. A deleted item's ID stays taken on
   * the server (its tombstone), so it comes back under a new ID, unless an
   * item with exactly its contents is already here (an earlier run's copy).
   */
  async restoreItems(
    contents: BackupContents,
    sourceKeysetId: string,
    onProgress?: (done: number, total: number) => void
  ): Promise<RestoreResult> {
    const state = this.requireUnlocked();
    await this.sync();
    const core = contents.items.filter((item) => isCoreCollection(item.collection));
    const result: RestoreResult = { restored: 0, agentItems: contents.items.length - core.length, unreadable: [] };
    let done = 0;
    onProgress?.(done, core.length);
    for (const item of core) {
      // Locked partway (the idle lock): the keys are gone, so every item left would read as damaged.
      if (this.unlocked !== state) {
        throw new VaultLockedError();
      }
      if (!state.items.has(item.id)) {
        let payload: ItemPayload | null = null;
        try {
          const opened = await decryptItem({
            keysetId: sourceKeysetId,
            collection: item.collection,
            itemId: item.id,
            rowVersion: item.rowVersion,
            collectionKey: state.keys.get(item.collection)!,
            ciphertext: item.ciphertext
          });
          // An item saved before sealing refused half a surrogate pair still opens, but can't be
          // sealed again as it is: made well-formed, as an import is, or the restore would stop
          // at it on every run. One that still can't be sealed (nested too deep for the Apple
          // apps) is skipped, and counted with the unreadable ones.
          const restorable = wellFormedJson(opened);
          assertItemPayload(restorable, item.collection);
          payload = restorable;
        } catch {
          result.unreadable.push(item.id);
        }
        if (payload) {
          const restored = payload;
          const create = async (id: string) => {
            const created = await this.api.post<{ rowVersion: number; updatedAt: string }>("/api/items", {
              id,
              ...(await this.sealed(state, item.collection, id, 1, restored))
            });
            VaultClient.expectVersion(created.rowVersion, 1);
            this.remember(state, { id, collection: item.collection, rowVersion: created.rowVersion, createdAt: created.updatedAt, updatedAt: created.updatedAt, payload: restored });
            result.restored += 1;
          };
          // Deleted here (a version but no item): its ID is a tombstone on the server.
          let idTaken = state.versions.has(item.id);
          if (!idTaken) {
            try {
              await create(item.id);
            } catch (error) {
              if (!isApiError(error, "ITEM_EXISTS")) throw error;
              idTaken = true;
            }
          }
          if (idTaken && !this.holdsSameItem(state, item.collection, restored)) {
            await create(crypto.randomUUID());
          }
        }
      }
      done += 1;
      onProgress?.(done, core.length);
    }
    return result;
  }

  /** Whether an item with exactly these contents is already here: a restore run before made it. */
  private holdsSameItem(state: Unlocked, collection: Collection, payload: ItemPayload): boolean {
    const wanted = canonicalJson(payload);
    for (const item of state.items.values()) {
      if (item.collection === collection && item.payload && canonicalJson(item.payload) === wanted) {
        return true;
      }
    }
    return false;
  }

  /** Whether a backup's core collection keys are this vault's, so its items can be restored into it. */
  holdsKeys(keys: ReadonlyMap<Collection, Uint8Array>): boolean {
    const state = this.requireUnlocked();
    return CORE_COLLECTIONS.every((collection) => {
      const mine = state.keys.get(collection);
      const theirs = keys.get(collection);
      return Boolean(mine && theirs && timingSafeEqual(mine, theirs));
    });
  }

  /** Replaces the TOTP seed. Needs the master password, because the server wants authKey. */
  async rotateTotp(input: { masterPassword: string; seed: Uint8Array; code: string }): Promise<void> {
    const state = this.requireUnlocked();
    const epoch = this.lockEpoch;
    const activeSecretKey = this.secretKey?.slice();
    if (!activeSecretKey) {
      throw new WrongCredentialsError();
    }
    let authKey: Uint8Array | null = null;
    try {
      const derived = await deriveAccountKeys({
        masterPassword: input.masterPassword,
        secretKey: activeSecretKey,
        keysetId: state.keysetId,
        kdf: toKdfParams(state.kdf)
      });
      wipe(derived.muk);
      authKey = derived.authKey;
      if (this.unlocked !== state || this.lockEpoch !== epoch) {
        throw new VaultLockedError();
      }
      await this.api.post("/api/auth/totp/rotate", {
        authKey: bytesToBase64Url(authKey),
        totp: { seed: base32Encode(input.seed), code: input.code }
      });
    } finally {
      wipe(activeSecretKey);
      if (authKey) wipe(authKey);
    }
  }
}

/** JSON with object keys sorted, so two payloads compare equal however they were built. */
function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, inner: unknown) =>
    inner && typeof inner === "object" && !Array.isArray(inner)
      ? Object.fromEntries(Object.entries(inner as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : inner
  );
}
