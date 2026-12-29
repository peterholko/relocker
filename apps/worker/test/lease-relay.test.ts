import { bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { pruneExpired } from "../src/audit.js";
import type { DeviceClientType } from "../src/env.js";
import { CHROME_REDIRECT, ORIGIN, TestClient, createContext, errorCode, justBefore, login, migration, setUpVault, useClock, type TestContext, type TestVault } from "./harness.js";

let clock: ReturnType<typeof useClock>;
let ctx: TestContext;
let vault: TestVault;

beforeEach(async () => {
  clock = useClock();
  ctx = await createContext();
  vault = await setUpVault(ctx.env);
});

afterEach(() => {
  vi.useRealTimers();
});

const REDIRECTS: Record<DeviceClientType, string> = {
  chrome: CHROME_REDIRECT,
  ios: `${ORIGIN}/auth/ios/callback`,
  macos: `${ORIGIN}/auth/macos/callback`,
  agent: "http://127.0.0.1:51234/callback"
};

/** A linked device, with the calls this file makes as it. */
class Device {
  private readonly client: TestClient;

  constructor(
    readonly id: string,
    readonly token: string
  ) {
    this.client = new TestClient(ctx.env);
  }

  get = (path: string) => this.client.get(`/api/lease-relay/${path}`, { bearer: this.token, origin: null });
  put = (path: string, json: unknown) => this.client.put(`/api/lease-relay/${path}`, json, { bearer: this.token, origin: null });
  signOut = () => this.client.post("/api/auth/logout", undefined, { bearer: this.token, origin: null });
  remove = (path: string) => this.client.delete(`/api/lease-relay/${path}`, undefined, { bearer: this.token, origin: null });
}

async function link(client: DeviceClientType, extra: Record<string, string> = {}): Promise<Device> {
  const verifier = bytesToBase64Url(randomBytes(32));
  const params = new URLSearchParams({
    client,
    redirect_uri: REDIRECTS[client],
    response_type: "code",
    state: "S".repeat(43),
    code_challenge: bytesToBase64Url(await sha256(utf8(verifier))),
    code_challenge_method: "S256",
    label: "A device"
  });
  const page = await vault.browser.get(`/api/auth/authorize?${params}`);
  const requestToken = /name="request_token" value="([^"]+)"/u.exec(await page.text())![1]!;
  const decided = await vault.browser.request("POST", "/api/auth/authorize", {
    form: { request_token: requestToken, decision: "approve" }
  });
  const response = await new TestClient(ctx.env).post(
    "/api/auth/token",
    {
      client,
      code: new URL(decided.headers.get("location")!).searchParams.get("code"),
      redirect_uri: REDIRECTS[client],
      code_verifier: verifier,
      ...extra
    },
    { origin: null }
  );
  expect(response.status).toBe(200);
  const body = await response.json<any>();
  return new Device(body.device_id, body.access_token);
}

// The sizes RelockerLeases makes (LeaseRelay.sealedLengths, LeaseAnswerKey.sealedLength, PhoneOffer.length).
const sealed = (blocks = 1) => bytesToBase64Url(randomBytes(1596 + blocks * 1024));
const answer = () => bytesToBase64Url(randomBytes(4672));
const keys = () => bytesToBase64Url(randomBytes(4160));

async function json(response: Response): Promise<any> {
  expect(response.status).toBe(200);
  return response.json<any>();
}

async function send(mac: Device, phone: Device, content = sealed()): Promise<string> {
  const id = crypto.randomUUID();
  expect(await json(await mac.put("request", { id, device: phone.id, sealed: content }))).toEqual({ ok: true, expiresIn: 600 });
  return id;
}

const rows = () => ctx.sql.all("SELECT kind, id, content, answer, result FROM lease_relay ORDER BY kind");

describe("carrying a lease request", () => {
  it("takes a request to the iPhone, an answer to the Mac, and the result back", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    expect(await json(await phone.get("request"))).toEqual({ request: null });

    const content = sealed(3);
    const id = await send(mac, phone, content);
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "waiting" });
    clock.advanceSeconds(10);
    expect(await json(await phone.get("request"))).toEqual({ request: { id, state: "waiting", expiresIn: 590, sealed: content } });

    const given = answer();
    expect(await json(await phone.put(`request/${id}/answer`, { answer: given }))).toEqual({ ok: true });
    // The iPhone needn't read it again, and the Mac gets exactly what was written.
    expect(await json(await phone.get("request"))).toEqual({ request: { id, state: "answered", expiresIn: 590 } });
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "answered", answer: given });

    expect(await json(await mac.put(`request/${id}/result`, { result: "started" }))).toEqual({ ok: true });
    expect(await json(await phone.get("request"))).toEqual({ request: { id, state: "started", expiresIn: 600 } });
    // Nothing that was carried is left once the Mac has reported.
    expect(await rows()).toEqual([{ kind: "request", id, content: "", answer: null, result: "started" }]);
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "gone" });
  });

  it("holds one request: a new one replaces the last, answer and all", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const first = await send(mac, phone);
    expect((await phone.put(`request/${first}/answer`, { answer: answer() })).status).toBe(200);
    const second = await send(mac, phone);
    expect(await rows()).toHaveLength(1);
    expect(await json(await mac.get(`request/${first}`))).toEqual({ state: "gone" });
    expect(await json(await mac.get(`request/${second}`))).toEqual({ state: "waiting" });
    // An answer to the one that was replaced goes nowhere, and can't land on the new one.
    const late = await phone.put(`request/${first}/answer`, { answer: answer() });
    expect([late.status, await errorCode(late)]).toEqual([404, "REQUEST_GONE"]);
    expect(await errorCode(await mac.put(`request/${first}/result`, { result: "started" }))).toBe("REQUEST_GONE");
    expect(await json(await mac.get(`request/${second}`))).toEqual({ state: "waiting" });
  });

  it("writes an answer once, and forgives sending the same one again", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const id = await send(mac, phone);
    const given = answer();
    for (const _ of [1, 2]) {
      expect((await phone.put(`request/${id}/answer`, { answer: given })).status).toBe(200);
    }
    const other = await phone.put(`request/${id}/answer`, { answer: answer() });
    expect([other.status, await errorCode(other)]).toEqual([409, "ALREADY_ANSWERED"]);
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "answered", answer: given });
    // Nor once the Mac has said how it ended.
    await mac.put(`request/${id}/result`, { result: "refused" });
    expect(await errorCode(await phone.put(`request/${id}/answer`, { answer: given }))).toBe("ALREADY_ANSWERED");
    expect(await errorCode(await mac.put(`request/${id}/result`, { result: "started" }))).toBe("REQUEST_GONE");
  });

  it("serves nothing after ten minutes, and still passes on how it ended", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const id = await send(mac, phone);
    clock.advanceSeconds(599);
    expect((await json(await phone.get("request"))).request.expiresIn).toBe(1);
    clock.advanceSeconds(1);
    expect(await json(await phone.get("request"))).toEqual({ request: null });
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "gone" });
    expect(await errorCode(await phone.put(`request/${id}/answer`, { answer: answer() }))).toBe("REQUEST_GONE");

    expect((await mac.put(`request/${id}/result`, { result: "expired" })).status).toBe(200);
    expect(await json(await phone.get("request"))).toEqual({ request: { id, state: "expired", expiresIn: 600 } });
    clock.advanceMinutes(10);
    expect(await json(await phone.get("request"))).toEqual({ request: null });
    expect(await rows()).toHaveLength(1);
    await pruneExpired(ctx.env);
    expect(await rows()).toHaveLength(0);
  });

  it("lets the Mac withdraw a request, more than once", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const id = await send(mac, phone);
    expect((await mac.remove(`request/${crypto.randomUUID()}`)).status).toBe(200);
    expect(await rows()).toHaveLength(1);
    for (const _ of [1, 2]) {
      expect((await mac.remove(`request/${id}`)).status).toBe(200);
    }
    expect(await rows()).toHaveLength(0);
    expect(await json(await phone.get("request"))).toEqual({ request: null });
  });

  it("takes only the lengths the sealed format makes", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const id = crypto.randomUUID();
    const refused = async (response: Response) => expect([response.status, await errorCode(response)]).toEqual([400, "INVALID_REQUEST"]);
    for (const length of [0, 1596, 1596 + 1023, 1596 + 1025, 1596 + 34 * 1024]) {
      await refused(await mac.put("request", { id, device: phone.id, sealed: bytesToBase64Url(randomBytes(length)) }));
    }
    await refused(await mac.put("request", { id, device: phone.id, sealed: `${sealed()}=` }));
    await refused(await mac.put("request", { id: "1", device: phone.id, sealed: sealed() }));
    await refused(await mac.put("request", { id, device: "phone", sealed: sealed() }));
    expect(sealed(33)).toHaveLength(47_184);
    expect((await mac.put("request", { id, device: phone.id, sealed: sealed(33) })).status).toBe(200);
    for (const length of [0, 4671, 4673]) {
      await refused(await phone.put(`request/${id}/answer`, { answer: bytesToBase64Url(randomBytes(length)) }));
    }
    await refused(await mac.put(`request/${id}/result`, { result: "approved" }));
    for (const length of [2592, 4159, 4161]) {
      await refused(await phone.put("phone-key", { keys: bytesToBase64Url(randomBytes(length)) }));
    }
    expect((await mac.put("request", { id, device: phone.id, sealed: "A".repeat(60_000) })).status).toBe(413);
  });
});

describe("who may carry what", () => {
  it("shows a request to the one iPhone it names, and to nobody else", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const other = await link("ios");
    const id = await send(mac, phone);
    expect(await json(await other.get("request"))).toEqual({ request: null });
    expect(await errorCode(await other.put(`request/${id}/answer`, { answer: answer() }))).toBe("REQUEST_GONE");
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "waiting" });
  });

  it("keeps each route to its own kind of device, and the web app out of all of them", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const id = await send(mac, phone);
    const macOnly: [string, string, unknown?][] = [
      ["GET", "phone-key"],
      ["PUT", "request", { id: crypto.randomUUID(), device: phone.id, sealed: sealed() }],
      ["GET", `request/${id}`],
      ["PUT", `request/${id}/result`, { result: "started" }],
      ["DELETE", `request/${id}`]
    ];
    const phoneOnly: [string, string, unknown?][] = [
      ["PUT", "phone-key", { keys: keys() }],
      ["GET", "request"],
      ["PUT", `request/${id}/answer`, { answer: answer() }]
    ];
    const chrome = await link("chrome");
    const macApp = await link("macos");
    const call = (client: TestClient, [method, path, body]: [string, string, unknown?], bearer?: string) =>
      client.request(method, `/api/lease-relay/${path}`, { ...(body ? { json: body } : {}), ...(bearer ? { bearer } : {}) });
    for (const [routes, outsiders] of [
      [macOnly, [phone.token, chrome.token, macApp.token]],
      [phoneOnly, [mac.token, chrome.token, macApp.token]]
    ] as const) {
      for (const route of routes) {
        for (const token of outsiders) {
          const refused = await call(new TestClient(ctx.env), route, token);
          expect([route[1], refused.status, await errorCode(refused)]).toEqual([route[1], 403, "CLIENT_NOT_ALLOWED"]);
        }
        const web = await call(vault.browser, route);
        expect([route[1], web.status, await errorCode(web)]).toEqual([route[1], 403, "CLIENT_NOT_ALLOWED"]);
        expect((await call(new TestClient(ctx.env), route)).status).toBe(401);
      }
    }
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "waiting" });
  });

  it("is absent for the iPhone, and refused to the Mac, while the Mac service is off", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    await send(mac, phone);
    ctx.env.MAC_SERVICE = "off";
    for (const response of [await phone.get("request"), await phone.put("phone-key", { keys: keys() })]) {
      expect([response.status, await errorCode(response)]).toEqual([404, "NOT_FOUND"]);
    }
    const refused = await mac.get("phone-key");
    expect([refused.status, await errorCode(refused)]).toEqual([403, "MAC_SERVICE_OFF"]);
  });

  it("tells the Mac at once when the iPhone can't ask any more", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const waiting = await send(mac, phone);
    const attempt = (device: string) => mac.put("request", { id: crypto.randomUUID(), device, sealed: sealed() });
    const chrome = await link("chrome");
    for (const device of [crypto.randomUUID(), chrome.id, mac.id]) {
      const refused = await attempt(device);
      expect([refused.status, await errorCode(refused)]).toEqual([409, "PHONE_REMOVED"]);
    }
    // A refused request leaves the one before it alone.
    expect(await json(await mac.get(`request/${waiting}`))).toEqual({ state: "waiting" });

    await ctx.sql.run("UPDATE devices SET expires_at = ? WHERE id = ?", new Date().toISOString(), phone.id);
    const expired = await attempt(phone.id);
    expect([expired.status, await errorCode(expired)]).toEqual([409, "PHONE_LINK_EXPIRED"]);
    expect((await vault.browser.delete(`/api/devices/${phone.id}`)).status).toBe(200);
    expect(await errorCode(await attempt(phone.id))).toBe("PHONE_REMOVED");
  });

  it("drops what it carries when either device is removed", async () => {
    for (const removed of ["mac", "phone"] as const) {
      const mac = await link("agent");
      const phone = await link("ios");
      await send(mac, phone);
      await phone.put("phone-key", { keys: keys() });
      expect(await rows()).toHaveLength(2);
      // Removing some other device doesn't touch it.
      const other = await link("chrome");
      expect((await vault.browser.delete(`/api/devices/${other.id}`)).status).toBe(200);
      expect(await rows()).toHaveLength(2);
      expect((await vault.browser.delete(`/api/devices/${(removed === "mac" ? mac : phone).id}`)).status).toBe(200);
      // The keys are the iPhone's own, so only its removal takes them.
      expect((await rows()).map((row) => row.kind)).toEqual(removed === "mac" ? ["phone-key"] : []);
      expect(await errorCode(await (removed === "mac" ? mac.get("phone-key") : phone.get("request")))).toBe("DEVICE_REVOKED");
    }
  });

  it("drops what it carries when either device signs itself out", async () => {
    for (const leaving of ["mac", "phone"] as const) {
      const mac = await link("agent");
      const phone = await link("ios");
      const id = await send(mac, phone);
      await phone.put("phone-key", { keys: keys() });
      await phone.put(`request/${id}/answer`, { answer: answer() });
      expect(await rows()).toHaveLength(2);
      const out = await (leaving === "mac" ? mac : phone).signOut();
      expect(out.status).toBe(200);
      expect((await rows()).map((row) => row.kind)).toEqual(leaving === "mac" ? ["phone-key"] : []);
      if (leaving === "phone") {
        expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "gone" });
      }
      await ctx.sql.run("DELETE FROM lease_relay");
    }
  });

  it("leaves the messages alone when a removal is refused", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    await send(mac, phone);
    clock.advanceMinutes(11);
    const stale = await vault.browser.delete(`/api/devices/${phone.id}`);
    expect([stale.status, await errorCode(stale)]).toEqual([403, "FRESH_TOTP_REQUIRED"]);
    expect(await rows()).toHaveLength(1);
  });

  it("drops a Mac's request when the Mac links again", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const id = await send(mac, phone);
    const again = await link("agent", { previous_device_token: mac.token });
    expect(await rows()).toHaveLength(0);
    expect(await json(await again.get(`request/${id}`))).toEqual({ state: "gone" });
  });

  it("stops a write whose device is removed while it is on its way", async () => {
    const mac = await link("agent");
    const phone = await link("ios");
    const id = await send(mac, phone);
    // The answer passes the token check, and the iPhone is removed before the write runs.
    const removed = justBefore(ctx, /^UPDATE lease_relay SET answer/u, () =>
      ctx.sql.run("UPDATE devices SET revoked_at = ? WHERE id = ?", new Date().toISOString(), phone.id)
    );
    const refused = await phone.put(`request/${id}/answer`, { answer: answer() });
    expect([refused.status, await errorCode(refused)]).toEqual([401, "DEVICE_REVOKED"]);
    expect(removed()).toBe(true);
    expect(await rows()).toMatchObject([{ answer: null }]);
  });
});

describe("offering the iPhone's keys to the Mac", () => {
  it("hands over the latest iPhone's keys for ten minutes, with its device", async () => {
    const mac = await link("agent");
    const first = await link("ios");
    const second = await link("ios");
    expect(await json(await mac.get("phone-key"))).toEqual({ offer: null });
    expect((await first.put("phone-key", { keys: keys() })).status).toBe(200);
    const offered = keys();
    expect(await json(await second.put("phone-key", { keys: offered }))).toEqual({ ok: true, expiresIn: 600 });
    expect(await json(await mac.get("phone-key"))).toEqual({ offer: { device: second.id, keys: offered, expiresIn: 600 } });
    // Enrolling and asking don't get in each other's way.
    const id = await send(mac, second);
    expect((await json(await mac.get("phone-key"))).offer.keys).toBe(offered);
    expect(await json(await mac.get(`request/${id}`))).toEqual({ state: "waiting" });
    clock.advanceMinutes(10);
    expect(await json(await mac.get("phone-key"))).toEqual({ offer: null });
  });
});

describe("a vault that never used the Mac service", () => {
  it("has nothing carried, and everything else works as before", async () => {
    ctx.env.MAC_SERVICE = "";
    const phone = await link("ios");
    expect((await phone.get("request")).status).toBe(404);
    expect((await vault.browser.delete(`/api/devices/${phone.id}`)).status).toBe(200);
    clock.advanceMinutes(1);
    await login(ctx.env, vault);
    await pruneExpired(ctx.env);
    expect(await rows()).toEqual([]);
  });

  it("can have the migration applied twice", async () => {
    for (const query of migration("0003_lease_relay.sql")) {
      await ctx.sql.run(query);
    }
    expect(await rows()).toEqual([]);
  });
});
