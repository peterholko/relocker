import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

import { formatSecretKey, generatePassphrase, generateSecretKey } from "@relocker/crypto";
import { bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { totpCode, totpStep } from "@relocker/crypto/totp";
import { afterAll, describe, expect, it } from "vitest";

import { app } from "../../worker/src/index.js";
import { ORIGIN, SETUP_TOKEN, createContext, type TestContext } from "../../worker/test/support/node.js";
import { Api, type Fetcher } from "../src/lib/api.js";
import { VaultClient } from "../src/lib/vault-client.js";

/**
 * The Mac service (apps/service) against the real Worker over HTTP, with the
 * web app's side played here: approving the link, reading the activity list,
 * and removing the Mac. Build the check first, then point this at it:
 *
 *   (cd apps/service && swift build)
 *   RELOCKER_LINK_CHECK_BIN="$(cd apps/service && swift build --show-bin-path)/relocker-link-check" \
 *     npx vitest run test/service.interop.test.ts
 *
 * The check uses this Mac's Secure Enclave for throwaway keys and raises no prompt.
 */
const BIN = process.env.RELOCKER_LINK_CHECK_BIN;

describe.skipIf(!BIN || !existsSync(BIN))("the Mac service against the Worker", () => {
  let server: Server | undefined;
  const folder = mkdtempSync(join(tmpdir(), "relocker-link-"));

  afterAll(async () => {
    await new Promise((resolve) => (server ? server.close(resolve) : resolve(null)));
    rmSync(folder, { recursive: true, force: true });
  });

  it("links, makes the agent collection, checks in, reports activity, and wipes when the Mac is removed", { timeout: 180_000 }, async () => {
    const ctx: TestContext = await createContext();

    // The Worker, in process, behind a real HTTP listener for the service.
    server = createServer(async (request, response) => {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(chunk as Buffer);
      const body = Buffer.concat(chunks);
      const headers = new Headers();
      for (const [name, value] of Object.entries(request.headers)) {
        if (typeof value === "string") headers.set(name, value);
      }
      const answer = await app.request(
        new URL(request.url ?? "/", ORIGIN).toString(),
        { method: request.method ?? "GET", headers, ...(body.length ? { body } : {}) },
        ctx.env
      );
      response.writeHead(answer.status, Object.fromEntries(answer.headers));
      response.end(Buffer.from(await answer.arrayBuffer()));
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const liveUrl = `http://127.0.0.1:${typeof address === "object" && address ? address.port : 0}`;

    // The owner's browser, in process.
    const cookies = new Map<string, string>();
    const browser: Fetcher = async (url, init) => {
      const headers = new Headers(init.headers);
      headers.set("origin", ORIGIN);
      if (cookies.size) headers.set("cookie", [...cookies].map(([name, value]) => `${name}=${value}`).join("; "));
      const answer = await app.request(new URL(url, ORIGIN).toString(), { ...init, headers }, ctx.env);
      for (const cookie of (answer.headers as unknown as { getSetCookie(): string[] }).getSetCookie()) {
        const [pair] = cookie.split(";");
        const [name, ...value] = pair!.split("=");
        cookies.set(name!, value.join("="));
      }
      return answer;
    };
    const owner = new VaultClient(new Api(browser));
    const masterPassword = generatePassphrase();
    const secretKey = generateSecretKey();
    const seed = randomBytes(20);
    await owner.setup({
      setupToken: SETUP_TOKEN,
      masterPassword,
      secretKey,
      totpSeed: seed,
      totpCode: await totpCode(seed, totpStep(Date.now())),
      iterations: 600_000
    });
    const versionBefore = ((await (await browser(`${ORIGIN}/api/keyset`, { method: "GET" })).json()) as { version: number }).version;

    const child = spawn(BIN!, [folder], {
      env: {
        ...process.env,
        RELOCKER_LIVE_URL: liveUrl,
        RELOCKER_LIVE_PASSWORD: masterPassword,
        RELOCKER_LIVE_SECRET_KEY: await formatSecretKey(secretKey)
      },
      stdio: ["pipe", "pipe", "pipe"]
    });
    let complaints = "";
    child.stderr.on("data", (chunk: Buffer) => (complaints += chunk.toString()));
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const next = async (word: string): Promise<string> => {
      for (;;) {
        const line = await lines.next();
        if (line.done) throw new Error(`the check ended before "${word}": ${complaints}`);
        if (line.value.startsWith(`${word} `)) return line.value.slice(word.length + 1);
      }
    };

    // The service asks to be approved at the address it was told. The owner approves in the
    // web app, which sends the browser back to the service's listener on this Mac.
    const approve = async (): Promise<void> => {
      const asked = new URL(await next("AUTHORIZE"));
      expect(asked.origin).toBe(liveUrl);
      expect(asked.searchParams.get("client")).toBe("agent");
      expect(asked.searchParams.get("redirect_uri")).toMatch(/^http:\/\/127\.0\.0\.1:\d{4,5}\/callback$/u);
      const page = await browser(`${ORIGIN}${asked.pathname}${asked.search}`, { method: "GET" });
      const html = await page.text();
      expect(page.status).toBe(200);
      const requestToken = /name="request_token" value="([^"]+)"/u.exec(html)![1]!;
      const decided = await browser(`${ORIGIN}/api/auth/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ request_token: requestToken, decision: "approve" }).toString()
      });
      expect(decided.status).toBe(303);
      const back = await fetch(decided.headers.get("location")!);
      expect(back.status).toBe(200);
    };
    await approve();

    const ready = JSON.parse(await next("READY")) as Record<string, unknown>;
    expect(ready).toEqual({
      linked: true,
      firstCheckIn: "ok",
      secondCheckIn: "ok",
      signedInBeforeLease: false,
      signedInDuringLease: true,
      lease: true,
      keys: ["commits", "deploy", "mine"]
    });

    // The server has one Mac service device, and the vault's keys gained the agent collection:
    // the version moved by one, and the web app still isn't handed that collection.
    const listed = (await (await browser(`${ORIGIN}/api/devices`, { method: "GET" })).json()) as {
      devices: { id: string; clientType: string; label: string }[];
    };
    expect(listed.devices.map((device) => [device.clientType, device.label])).toEqual([["agent", "Interop Mac"]]);
    const keyset = (await (await browser(`${ORIGIN}/api/keyset`, { method: "GET" })).json()) as {
      version: number;
      collections: Record<string, unknown>;
    };
    expect(keyset.version).toBe(versionBefore + 1);
    expect(Object.keys(keyset.collections).sort()).toEqual(["logins", "passkeys", "vault"]);

    // The activity list shows what the service did, by name, as the Mac service's.
    const { events } = (await (await browser(`${ORIGIN}/api/audit`, { method: "GET" })).json()) as {
      events: { event: string; clientType: string | null }[];
    };
    const fromService = events.filter((event) => event.clientType === "agent").map((event) => event.event);
    for (const name of ["keyset.collection_added", "lease.started", "ssh.signed", "ssh.refused"]) {
      expect(fromService, name).toContain(name);
    }

    // Linking the same Mac again replaces its earlier link: one device is listed, a new one,
    // and the Mac comes back with the same keys and a link that answers.
    child.stdin.write("link again\n");
    await approve();
    expect(JSON.parse(await next("RELINKED"))).toEqual({ linked: true, checkIn: "ok", keys: ["commits", "deploy", "mine"] });
    const relisted = (await (await browser(`${ORIGIN}/api/devices`, { method: "GET" })).json()) as {
      devices: { id: string; clientType: string }[];
    };
    expect(relisted.devices.map((device) => device.clientType)).toEqual(["agent"]);
    expect(relisted.devices[0]!.id).not.toBe(listed.devices[0]!.id);
    // The collection was made once: linking again opened it and added nothing.
    expect(((await (await browser(`${ORIGIN}/api/keyset`, { method: "GET" })).json()) as { version: number }).version).toBe(versionBefore + 1);

    // The owner links an iPhone and enrolls it at the Mac, and it approves one lease and declines
    // another, with the server carrying it all. The check plays the iPhone; its link is made here.
    const verifier = bytesToBase64Url(randomBytes(32));
    const redirect = `${ORIGIN}/auth/ios/callback`;
    const ask = new URLSearchParams({
      client: "ios",
      redirect_uri: redirect,
      response_type: "code",
      state: bytesToBase64Url(randomBytes(32)),
      code_challenge: bytesToBase64Url(await sha256(utf8(verifier))),
      code_challenge_method: "S256",
      label: "Interop iPhone"
    });
    const form = await (await browser(`${ORIGIN}/api/auth/authorize?${ask}`, { method: "GET" })).text();
    const allowed = await browser(`${ORIGIN}/api/auth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ request_token: /name="request_token" value="([^"]+)"/u.exec(form)![1]!, decision: "approve" }).toString()
    });
    const exchanged = await fetch(`${liveUrl}/api/auth/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client: "ios",
        code: new URL(allowed.headers.get("location")!).searchParams.get("code"),
        redirect_uri: redirect,
        code_verifier: verifier
      })
    });
    expect(exchanged.status).toBe(200);
    const iphone = (await exchanged.json()) as { access_token: string; device_id: string };
    child.stdin.write(`${iphone.access_token}\n`);
    expect(JSON.parse(await next("PHONE"))).toEqual({
      wrongFingerprintRefused: true,
      enrolled: true,
      leaseApprovedByPhone: true,
      startedWithinFiveSeconds: true,
      sameLeaseAfterDecline: true
    });
    // With the iPhone removed in the web app, the Mac is told at once, and nothing is left behind.
    expect((await browser(`${ORIGIN}/api/devices/${iphone.device_id}`, { method: "DELETE" })).status).toBe(200);
    child.stdin.write("the iPhone is gone\n");
    expect((JSON.parse(await next("PHONEGONE")) as { notSent: string }).notSent).toMatch(/isn't linked to your vault any more/u);
    expect(await ctx.sql.all("SELECT * FROM lease_relay")).toEqual([]);

    // The owner removes the Mac in the web app. At its next check-in the service wipes.
    const removed = await browser(`${ORIGIN}/api/devices/${relisted.devices[0]!.id}`, { method: "DELETE" });
    expect(removed.status).toBe(200);
    child.stdin.write("revoked\n");
    const result = JSON.parse(await next("RESULT")) as Record<string, unknown>;
    expect(result).toEqual({
      checkInAfterRevoke: "revoked",
      lockedByRevoke: true,
      // The lease the iPhone approved was still running.
      leaseEndedByRevoke: true,
      keysAfterWipe: ["mine"],
      linkedAfterWipe: false,
      checkInAfterWipe: "not linked"
    });
    child.stdin.end();
    await new Promise((resolve) => child.on("close", resolve));
  });
});
