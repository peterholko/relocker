import {
  CORE_COLLECTIONS,
  authVerifier,
  encryptItem,
  generateCollectionKey,
  writeProof,
  writeVerifier,
  wrapCollectionKey,
  type Collection,
  type CoreCollection,
  type ItemPayload
} from "@relocker/crypto";
import { base32Encode, bytesToBase64Url, randomBytes } from "@relocker/crypto/encoding";
import { vi } from "vitest";

import { app } from "../../src/index.js";
import type { Env } from "../../src/env.js";
import type { Database, Statement, StatementResult } from "../../src/store.js";
import { totpCode, totpStep } from "@relocker/crypto/totp";

export const ORIGIN = "https://relocker.test";
export const EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop";
export const CHROME_REDIRECT = `https://${EXTENSION_ID}.chromiumapp.org/`;
export const SETUP_TOKEN = "setup-token-for-tests-0123456789";

/** Reads and changes the test's database directly, around the server. */
export class Sql {
  constructor(private readonly database: Database) {}

  /** The first row, or null. */
  get<Row = Record<string, unknown>>(sql: string, ...values: unknown[]): Promise<Row | null> {
    return this.database.prepare(sql).bind(...values).first<Row>();
  }

  async all<Row = Record<string, unknown>>(sql: string, ...values: unknown[]): Promise<Row[]> {
    return (await this.database.prepare(sql).bind(...values).all<Row>()).results;
  }

  /** How many rows it changed. */
  async run(sql: string, ...values: unknown[]): Promise<number> {
    return (await this.database.prepare(sql).bind(...values).run()).meta.changes;
  }
}

export interface TestContext {
  env: Env;
  sql: Sql;
}

export type Overrides = { [K in keyof Env]?: Env[K] | undefined };

/** The server's settings for tests, on an empty database that has its tables. */
export function contextOn(database: Database, overrides: Overrides = {}): TestContext {
  const env: Env = {
    DB: database,
    APP_ENV: "test",
    APP_ORIGIN: ORIGIN,
    CHROME_EXTENSION_IDS: EXTENSION_ID,
    // The optional Mac service is off on a real server unless it is turned on. Most tests want
    // it on; the ones about the switch itself turn it off.
    MAC_SERVICE: "on",
    SERVER_KEY_B64: btoa(String.fromCharCode(...randomBytes(32))),
    SETUP_TOKEN
  };
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined) {
      delete (env as unknown as Record<string, unknown>)[key];
    } else {
      (env as unknown as Record<string, unknown>)[key] = value;
    }
  }
  return { env, sql: new Sql(database) };
}

class WatchedStatement implements Statement {
  constructor(
    readonly text: string,
    readonly real: Statement,
    private readonly before: (texts: string[]) => Promise<void>
  ) {}

  bind(...values: unknown[]): WatchedStatement {
    return new WatchedStatement(this.text, this.real.bind(...values), this.before);
  }

  async first<Row = Record<string, unknown>>(column?: string): Promise<Row | null> {
    await this.before([this.text]);
    return column === undefined ? this.real.first<Row>() : this.real.first<Row>(column);
  }

  async all<Row = Record<string, unknown>>(): Promise<StatementResult<Row>> {
    await this.before([this.text]);
    return this.real.all<Row>();
  }

  async run(): Promise<StatementResult> {
    await this.before([this.text]);
    return this.real.run();
  }
}

interface Watcher {
  /** Runs ahead of everything the server asks its database, with the SQL of it. */
  before?(texts: string[], batch: boolean): Promise<void>;
  /** Runs after each batch, with what it handed to the server. */
  afterBatch?(texts: string[], results: StatementResult[]): void;
}

/** Puts `watcher` between the server and its database. `ctx.sql` goes around it. */
function watch(ctx: TestContext, watcher: Watcher): void {
  const real = ctx.env.DB;
  ctx.env.DB = {
    prepare: (text) => new WatchedStatement(text, real.prepare(text), async (texts) => watcher.before?.(texts, false)),
    async batch(statements) {
      const watched = statements as WatchedStatement[];
      const texts = watched.map((statement) => statement.text);
      await watcher.before?.(texts, true);
      const results = await real.batch(watched.map((statement) => statement.real));
      watcher.afterBatch?.(texts, results);
      return results;
    }
  };
}

/**
 * Does `action` once, right before the server runs the first statement that matches `pattern`:
 * something else getting in between two steps of a request. Tells whether it happened yet.
 */
export function justBefore(ctx: TestContext, pattern: RegExp, action: () => Promise<unknown>): () => boolean {
  let done = false;
  watch(ctx, {
    async before(texts) {
      if (!done && texts.some((text) => pattern.test(text))) {
        done = true;
        await action();
      }
    }
  });
  return () => done;
}

/** The same, right before the server's next batch, which is how it writes. */
export function beforeNextBatch(ctx: TestContext, action: () => Promise<unknown>): () => boolean {
  let done = false;
  watch(ctx, {
    async before(_texts, batch) {
      if (!done && batch) {
        done = true;
        await action();
      }
    }
  });
  return () => done;
}

/** The SQL of everything the server asks its database from now on. */
export function recordQueries(ctx: TestContext): string[] {
  const queries: string[] = [];
  watch(ctx, {
    async before(texts) {
      queries.push(...texts);
    }
  });
  return queries;
}

/** The rows of each batch from now on that has a statement matching `pattern`. */
export function recordBatchRows(ctx: TestContext, pattern: RegExp): Record<string, unknown>[][] {
  const batches: Record<string, unknown>[][] = [];
  watch(ctx, {
    afterBatch(texts, results) {
      if (texts.some((text) => pattern.test(text))) {
        batches.push(results.flatMap((result) => result.results));
      }
    }
  });
  return batches;
}

/** Fakes only Date, so WebCrypto and the database run normally. */
export function useClock(start = Date.parse("2026-11-26T12:00:00.000Z")) {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(start);
  return {
    advanceSeconds(seconds: number) {
      vi.setSystemTime(Date.now() + seconds * 1000);
    },
    advanceMinutes(minutes: number) {
      vi.setSystemTime(Date.now() + minutes * 60_000);
    }
  };
}

interface RequestOptions {
  json?: unknown;
  form?: Record<string, string>;
  headers?: Record<string, string>;
  /** Defaults to the vault origin; null sends no Origin header. */
  origin?: string | null;
  bearer?: string;
}

/** Talks to the app like one browser or device: keeps cookies, sends an IP and Origin. */
export class TestClient {
  readonly cookies = new Map<string, string>();

  constructor(
    private readonly env: Env,
    readonly ip = "203.0.113.7"
  ) {}

  async request(method: string, path: string, options: RequestOptions = {}): Promise<Response> {
    const headers: Record<string, string> = { "cf-connecting-ip": this.ip, ...options.headers };
    const origin = options.origin === undefined ? ORIGIN : options.origin;
    if (origin !== null) {
      headers.origin = origin;
    }
    if (options.bearer) {
      headers.authorization = `Bearer ${options.bearer}`;
    }
    if (this.cookies.size > 0) {
      headers.cookie = [...this.cookies].map(([name, value]) => `${name}=${value}`).join("; ");
    }
    let body: string | undefined;
    if (options.json !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(options.json);
    } else if (options.form) {
      headers["content-type"] = "application/x-www-form-urlencoded";
      body = new URLSearchParams(options.form).toString();
    }
    const init: RequestInit = body === undefined ? { method, headers } : { method, headers, body };
    const response = await app.request(new URL(path, ORIGIN).toString(), init, this.env);
    for (const cookie of setCookies(response)) {
      const [pair, ...attributes] = cookie.split(";");
      const [name, ...valueParts] = pair!.split("=");
      const value = valueParts.join("=");
      const expired = attributes.some((attribute: string) => /^\s*max-age=0$/iu.test(attribute));
      if (expired || value === "") {
        this.cookies.delete(name!.trim());
      } else {
        this.cookies.set(name!.trim(), value);
      }
    }
    return response;
  }

  get(path: string, options?: RequestOptions) {
    return this.request("GET", path, options);
  }

  post(path: string, json?: unknown, options: RequestOptions = {}) {
    return this.request("POST", path, { ...options, json });
  }

  put(path: string, json?: unknown, options: RequestOptions = {}) {
    return this.request("PUT", path, { ...options, json });
  }

  delete(path: string, json?: unknown, options: RequestOptions = {}) {
    return this.request("DELETE", path, { ...options, json });
  }
}

export async function currentCode(seed: Uint8Array, offsetSteps = 0): Promise<string> {
  return totpCode(seed, totpStep(Date.now()) + offsetSteps);
}

/** Setup creates the core collections; `agent` exists once the Mac service adds it. */
export type CollectionKeys = Record<CoreCollection, Uint8Array> & { agent?: Uint8Array };

export interface TestVault {
  keysetId: string;
  authKey: Uint8Array;
  muk: Uint8Array;
  collectionKeys: CollectionKeys;
  totpSeed: Uint8Array;
  /** The browser that ran setup; it holds a fresh session. */
  browser: TestClient;
}

export async function setupBody(input: {
  keysetId: string;
  authKey: Uint8Array;
  muk: Uint8Array;
  collectionKeys: CollectionKeys;
  totpSeed: Uint8Array;
  setupToken?: string;
}) {
  const collections: Record<string, { wrappedKey: string; writeVerifier: string }> = {};
  for (const collection of CORE_COLLECTIONS) {
    const collectionKey = input.collectionKeys[collection];
    collections[collection] = {
      wrappedKey: await wrapCollectionKey({ muk: input.muk, keysetId: input.keysetId, collection, collectionKey }),
      writeVerifier: await writeVerifier(collectionKey)
    };
  }
  return {
    setupToken: input.setupToken ?? SETUP_TOKEN,
    keyset: {
      id: input.keysetId,
      kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: bytesToBase64Url(randomBytes(16)) },
      authVerifier: await authVerifier(input.authKey),
      collections
    },
    totp: { seed: base32Encode(input.totpSeed), code: await currentCode(input.totpSeed) }
  };
}

/**
 * Sets up the vault the way the web app will, minus PBKDF2: the server never
 * sees the master password, so random authKey and muk values exercise it fully.
 */
export async function setUpVault(env: Env): Promise<TestVault> {
  const vault = {
    keysetId: crypto.randomUUID(),
    authKey: randomBytes(32),
    muk: randomBytes(32),
    collectionKeys: {
      logins: generateCollectionKey(),
      passkeys: generateCollectionKey(),
      vault: generateCollectionKey()
    },
    totpSeed: randomBytes(20),
    browser: new TestClient(env)
  };
  const response = await vault.browser.post("/api/setup", await setupBody(vault));
  if (response.status !== 201) {
    throw new Error(`setup failed: ${response.status} ${await response.text()}`);
  }
  return vault;
}

export async function login(env: Env, vault: TestVault, client = new TestClient(env)): Promise<TestClient> {
  const response = await client.post("/api/auth/login", {
    authKey: bytesToBase64Url(vault.authKey),
    totpCode: await currentCode(vault.totpSeed)
  });
  if (response.status !== 200) {
    throw new Error(`login failed: ${response.status} ${await response.text()}`);
  }
  return client;
}

export function loginPayload(title: string): ItemPayload {
  return {
    v: 1,
    type: "login",
    title,
    favorite: false,
    archived: false,
    hosts: [{ host: "example.com", match: "domain" }],
    username: "owner",
    password: "correct-horse-battery-staple"
  };
}

export async function itemBody(
  vault: TestVault,
  input: { id?: string; collection?: Collection; rowVersion?: number; payload?: ItemPayload }
) {
  const collection = input.collection ?? "logins";
  const id = input.id ?? crypto.randomUUID();
  const collectionKey = vault.collectionKeys[collection];
  if (!collectionKey) {
    throw new Error(`The test vault has no ${collection} collection yet.`);
  }
  return {
    id,
    keysetId: vault.keysetId,
    collection,
    ciphertext: await encryptItem({
      keysetId: vault.keysetId,
      collection,
      itemId: id,
      rowVersion: input.rowVersion ?? 1,
      collectionKey,
      payload: input.payload ?? loginPayload("Example")
    }),
    writeProof: bytesToBase64Url(await writeProof(collectionKey))
  };
}

/** Node's Headers has getSetCookie; the Workers typings used here don't declare it. */
export function setCookies(response: Response): string[] {
  return (response.headers as unknown as { getSetCookie(): string[] }).getSetCookie();
}

export async function errorCode(response: Response): Promise<string | undefined> {
  const body = (await response.clone().json<unknown>()) as { error?: { code?: string } };
  return body.error?.code;
}
