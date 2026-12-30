import { execFile } from "node:child_process";
import { createPublicKey, createPrivateKey, verify } from "node:crypto";
import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { promisify } from "node:util";

import {
  formatSecretKey,
  generatePassphrase,
  generateSecretKey,
  type PasskeyAlgorithm,
  type PasskeyPayload
} from "@relocker/crypto";
import { base64UrlToBytes, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { totpCode, totpStep } from "@relocker/crypto/totp";
import { afterAll, describe, expect, it } from "vitest";

import { app } from "../../worker/src/index.js";
import { ORIGIN, SETUP_TOKEN, createContext, type TestContext } from "../../worker/test/support/node.js";
import { Api, type Fetcher } from "../src/lib/api.js";
import { VaultClient } from "../src/lib/vault-client.js";

/**
 * The Swift client (apps/apple/RelockerKit) against the real Worker over
 * HTTP, with the TypeScript web client on the other side. Build the Swift
 * checks first, then point this at the binary:
 *
 *   (cd apps/apple/RelockerKit && swift build)
 *   cd apps/web
 *   RELOCKER_CHECKS_BIN="$PWD/../apple/RelockerKit/.build/debug/relocker-checks" npx vitest run test/apple.interop.test.ts
 */
const BIN = process.env.RELOCKER_CHECKS_BIN;
const run = promisify(execFile);

describe.skipIf(!BIN || !existsSync(BIN))("the Swift client against the Worker", () => {
  let server: Server | undefined;

  afterAll(async () => {
    await new Promise((resolve) => (server ? server.close(resolve) : resolve(null)));
  });

  it("unlocks a web-made vault, sees only its collections, and creates passkeys of each key type that the web can read and verify", { timeout: 180_000 }, async () => {
    const ctx: TestContext = await createContext();

    // The Worker, in process, behind a real HTTP listener for URLSession.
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
    await owner.createItem({
      v: 1,
      type: "login",
      title: "From the web",
      favorite: false,
      archived: false,
      hosts: [{ host: "example.com", match: "domain" }],
      username: "owner@example.com",
      password: "web password",
      totpSeed: "JBSWY3DPEHPK3PXP"
    });
    await owner.createItem({ v: 1, type: "note", title: "Vault only", favorite: false, archived: false, notes: "never on a phone" });

    // Link an iPhone: the approval page, then the PKCE exchange the app would make.
    const verifier = Buffer.from(randomBytes(32)).toString("base64url");
    const params = new URLSearchParams({
      client: "ios",
      redirect_uri: `${ORIGIN}/auth/ios/callback`,
      response_type: "code",
      state: Buffer.from(randomBytes(32)).toString("base64url"),
      code_challenge: Buffer.from(await sha256(utf8(verifier))).toString("base64url"),
      code_challenge_method: "S256",
      label: "Test iPhone"
    });
    const page = await browser(`${ORIGIN}/api/auth/authorize?${params}`, { method: "GET" });
    const requestToken = /name="request_token" value="([^"]+)"/u.exec(await page.text())![1]!;
    const decided = await browser(`${ORIGIN}/api/auth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ request_token: requestToken, decision: "approve" }).toString()
    });
    const code = new URL(decided.headers.get("location")!).searchParams.get("code")!;
    const exchanged = await app.request(
      `${ORIGIN}/api/auth/token`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client: "ios", code, redirect_uri: `${ORIGIN}/auth/ios/callback`, code_verifier: verifier })
      },
      ctx.env
    );
    const token = ((await exchanged.json()) as { access_token: string }).access_token;

    const { stdout } = await run(BIN!, ["live"], {
      env: {
        ...process.env,
        RELOCKER_LIVE_URL: liveUrl,
        RELOCKER_LIVE_TOKEN: token,
        RELOCKER_LIVE_PASSWORD: masterPassword,
        RELOCKER_LIVE_SECRET_KEY: await formatSecretKey(secretKey)
      },
      timeout: 120_000
    });
    const output = JSON.parse(stdout.trim().split("\n").pop()!) as {
      logins: string[];
      passkeys: string[];
      created: {
        algorithm: PasskeyAlgorithm;
        id: string;
        credentialId: string;
        clientDataHash: string;
        authenticatorData: string;
        signature: string;
      }[];
      savedLogin: string;
      updatedLogin: string;
    };
    // Swift decrypted the web's login, saved one of its own, and never received the vault collection.
    expect([...output.logins].sort()).toEqual(["From the web", "shop.example.net"]);
    // It made one passkey of each key type.
    expect(output.created.map((made) => made.algorithm)).toEqual(["ES256", "ES384", "RS256"]);
    expect([...output.passkeys].sort()).toEqual(["ES256 on example.com", "ES384 on example.com", "RS256 on example.com"]);

    await owner.sync();
    const { events } = (await (await browser(`${ORIGIN}/api/audit`, { method: "GET" })).json()) as {
      events: { event: string; clientType: string | null; itemId: string | null }[];
    };
    // The login the iPhone saved is one the web could have made.
    expect(owner.item(output.savedLogin)).toMatchObject({ collection: "logins", rowVersion: 1 });
    expect(owner.item(output.savedLogin)?.payload).toEqual({
      v: 1,
      type: "login",
      title: "shop.example.net",
      favorite: false,
      archived: false,
      hosts: [{ host: "shop.example.net", match: "domain" }],
      username: "me@example.net",
      password: "saved on the iPhone"
    });
    // The web's own login has the new password, and everything else it had, its codes included.
    expect(owner.item(output.updatedLogin)).toMatchObject({ collection: "logins", rowVersion: 2 });
    expect(owner.item(output.updatedLogin)?.payload).toEqual({
      v: 1,
      type: "login",
      title: "From the web",
      favorite: false,
      archived: false,
      hosts: [{ host: "example.com", match: "domain" }],
      username: "owner@example.com",
      password: "saved on the iPhone",
      totpSeed: "JBSWY3DPEHPK3PXP"
    });
    for (const [event, itemId] of [["item.created", output.savedLogin], ["item.updated", output.updatedLogin]]) {
      expect(events).toContainEqual(expect.objectContaining({ event, itemId, clientType: "ios" }));
    }
    const rpIdHash = Buffer.from(await sha256(utf8("example.com")));
    for (const made of output.created) {
      // The web client decrypts and validates the passkey Swift encrypted.
      const item = owner.item(made.id);
      expect(item?.collection).toBe("passkeys");
      const passkey = item?.payload as PasskeyPayload;
      expect(passkey).toMatchObject({ type: "passkey", rpId: "example.com", credentialId: made.credentialId, algorithm: made.algorithm });

      // Node reads Swift's PKCS#8 key, and its public half is the one in the COSE key.
      const privateKey = createPrivateKey({ key: Buffer.from(base64UrlToBytes(passkey.privateKeyPkcs8)), format: "der", type: "pkcs8" });
      const publicKey = createPublicKey(privateKey);
      const jwk = publicKey.export({ format: "jwk" });
      const cose = base64UrlToBytes(passkey.publicKeyCose);
      const at = (start: number, length: number) => Buffer.from(cose.slice(start, start + length)).toString("base64url");
      if (made.algorithm === "ES256") {
        // kty 2, alg -7, crv 1, then x and y of 32 bytes each.
        expect(Buffer.from(cose.slice(0, 10)).toString("hex")).toBe("a5010203262001215820");
        expect([jwk.crv, at(10, 32), at(45, 32), cose.length]).toEqual(["P-256", jwk.x, jwk.y, 77]);
      } else if (made.algorithm === "ES384") {
        // kty 2, alg -35, crv 2, then x and y of 48 bytes each.
        expect(Buffer.from(cose.slice(0, 11)).toString("hex")).toBe("a501020338222002215830");
        expect([jwk.crv, at(11, 48), at(62, 48), cose.length]).toEqual(["P-384", jwk.x, jwk.y, 110]);
      } else {
        // kty 3, alg -257, then a 3072-bit modulus and the exponent.
        expect(Buffer.from(cose.slice(0, 11)).toString("hex")).toBe("a401030339010020590180");
        expect([jwk.kty, at(11, 384), at(397, 3), cose.length]).toEqual(["RSA", jwk.n, jwk.e, 400]);
      }

      // The assertion Swift signed, checked as a site would: the public key over
      // authenticatorData || clientDataHash, with the hash its key type names.
      const authenticatorData = Buffer.from(base64UrlToBytes(made.authenticatorData));
      // SHA-256(rpId), flags (UP, UV, BE, BS), sign count 0.
      expect(authenticatorData.equals(Buffer.concat([rpIdHash, Buffer.from([0x1d, 0, 0, 0, 0])]))).toBe(true);
      const message = Buffer.concat([authenticatorData, base64UrlToBytes(made.clientDataHash)]);
      const hash = made.algorithm === "ES384" ? "sha384" : "sha256";
      const signature = Buffer.from(base64UrlToBytes(made.signature));
      expect(verify(hash, message, publicKey, signature)).toBe(true);
      expect(verify(hash, Buffer.concat([message, Buffer.from([0])]), publicKey, signature)).toBe(false);

      expect(events.find((event) => event.event === "passkey.used" && event.itemId === made.id)).toMatchObject({ clientType: "ios" });
    }
  });
});
