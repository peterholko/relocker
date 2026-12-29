import { formatSecretKey, generateSecretKey } from "@relocker/crypto";
import { bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Link } from "react-router-dom";

import {
  EmergencyKit,
  ErrorText,
  MasterPasswordInput,
  PassphraseChooser,
  QrCode,
  SecretKeyConfirm,
  Spinner,
  TotpEnroll,
  WithHelp,
  printKit,
  useSecretKeyText
} from "../components/common.js";
import { ApiError } from "../lib/api.js";
import { formatDateTime, forgetRememberedSecretKey, rememberSecretKey, rememberedSecretKey } from "../lib/browser.js";
import { linkPayload } from "../lib/link-code.js";
import { AgentKeyError } from "../lib/vault-client.js";
import { useSnapshot, useVault } from "../lib/vault-context.js";

interface SessionEntry {
  id: string;
  current: boolean;
  userAgent: string | null;
  createdAt: string;
  lastUsedAt: string;
}

interface DeviceEntry {
  id: string;
  clientType: "chrome" | "ios" | "macos" | "agent";
  label: string;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
}

const CLIENT_NAMES = {
  chrome: "Chrome extension",
  ios: "iPhone",
  macos: "Mac",
  agent: "Mac service",
  web: "Web"
} as const;

function describeBrowser(userAgent: string | null): string {
  if (!userAgent) return "Unknown browser";
  const browser = /Edg\//u.test(userAgent)
    ? "Edge"
    : /Chrome\//u.test(userAgent)
      ? "Chrome"
      : /Firefox\//u.test(userAgent)
        ? "Firefox"
        : /Safari\//u.test(userAgent)
          ? "Safari"
          : "Browser";
  const os = /Mac OS X/u.test(userAgent) ? "macOS" : /iPhone|iPad/u.test(userAgent) ? "iOS" : /Windows/u.test(userAgent) ? "Windows" : /Linux/u.test(userAgent) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

interface LinkOffer {
  code: string;
  verifier: string;
  /** When the code stops working, on this browser's clock: the moment it arrived plus the server's lifetime. */
  expiresAt: number;
  secretKey: string | null;
  /** Off the screen while cancelling or after a failed cancel, so it's still watched until cleared. */
  hidden: boolean;
  /** True only when a cancel call couldn't reach the server, so the code may still be active. */
  cancelFailed: boolean;
}

/** The server's SCAN_LINKING setting, as GET /api/devices reports it. */
type ScanLinking = "on" | "no-secret-key" | "off";

/**
 * Approval in advance: a one-time code, shown as a QR code for the iPhone app to scan, so the phone
 * never signs in to the website. It works once, for five minutes, and needs a fresh authenticator
 * code, like the approval page. Taking it off the screen cancels it on the server.
 */
function LinkByCode({ mode, onLinked }: { mode: Exclude<ScanLinking, "off">; onLinked: () => void }) {
  const { client, withFresh } = useVault();
  const [offer, setOffer] = useState<LinkOffer | null>(null);
  // Chosen before the code is made, so a code without the Secret Key never shows one first.
  const [includeKey, setIncludeKey] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [linked, setLinked] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [baseline, setBaseline] = useState<Set<string>>(new Set());
  /** The code that may still work on the server, for cancelling it when the page goes away. */
  const liveCode = useRef<string | null>(null);

  /** Tells the server to stop the code. False when it was already used; null when the server wasn't reached. */
  const cancelCode = useCallback(
    async (code: string, keepalive = false): Promise<boolean | null> => {
      try {
        const answer = await client.api.request<{ cancelled: boolean }>("POST", "/api/devices/link-code/cancel", { code }, { keepalive });
        return answer.cancelled;
      } catch {
        return null;
      }
    },
    [client]
  );

  /** Whether an iPhone has been linked since the code was made. If so, the code is done. */
  const checkLinked = useCallback(async (): Promise<boolean> => {
    try {
      const { devices } = await client.api.get<{ devices: DeviceEntry[] }>("/api/devices");
      const fresh = devices.find((device) => device.clientType === "ios" && !baseline.has(device.id));
      if (!fresh) return false;
      // Normally the code was just used and this changes nothing. If the iPhone was linked some
      // other way, the code is still out, so it's stopped rather than left to run down.
      const code = liveCode.current;
      liveCode.current = null;
      if (code) void cancelCode(code);
      setOffer(null);
      setLinked(`${fresh.label}, ${formatDateTime(fresh.createdAt)}`);
      onLinked();
      return true;
    } catch {
      return false;
    }
  }, [client, baseline, onLinked, cancelCode]);

  // Count down, and watch for the iPhone to appear so the code can be taken off the screen.
  const watching = offer !== null;
  useEffect(() => {
    if (!watching) return;
    const tick = window.setInterval(() => setNow(Date.now()), 1000);
    const poll = window.setInterval(() => void checkLinked(), 3000);
    return () => {
      window.clearInterval(tick);
      window.clearInterval(poll);
    };
  }, [watching, checkLinked]);

  const remaining = offer ? Math.max(0, Math.round((offer.expiresAt - now) / 1000)) : 0;
  useEffect(() => {
    if (offer && remaining === 0) {
      liveCode.current = null;
      setOffer(null);
    }
  }, [offer, remaining]);

  // Signing out cancels it first, while the session still lets the page do so.
  useEffect(
    () =>
      client.beforeSignOut(async () => {
        const code = liveCode.current;
        if (!code) return;
        liveCode.current = null;
        await cancelCode(code);
      }),
    [client, cancelCode]
  );

  const cancelOffer = useCallback(
    async (code: string, keepalive = false) => {
      // Off the screen and Secret Key dropped from React state first; then stop it on the server.
      setOffer((current) =>
        current?.code === code ? { ...current, secretKey: null, hidden: true, cancelFailed: false } : current
      );
      const cancelled = await cancelCode(code, keepalive);
      if (!mounted.current) return;
      if (cancelled === null) {
        // Still out: keep watching until it expires or a retry succeeds.
        setOffer((current) =>
          current?.code === code ? { ...current, secretKey: null, hidden: true, cancelFailed: true } : current
        );
        return;
      }
      if (liveCode.current === code) liveCode.current = null;
      // Not cancelled means it was used first: say which device, so it can be unlinked.
      if (cancelled || !(await checkLinked())) {
        setOffer((current) => (current?.code === code ? null : current));
      }
    },
    [cancelCode, checkLinked]
  );

  // Leaving the page, closing the tab or reloading cancels a code that's still out.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    const drop = () => {
      const code = liveCode.current;
      if (!code) return;
      liveCode.current = null;
      setOffer(null);
      void cancelCode(code, true);
    };
    window.addEventListener("pagehide", drop);
    return () => {
      mounted.current = false;
      window.removeEventListener("pagehide", drop);
      drop();
    };
  }, [cancelCode]);

  // Backgrounding the tab takes the code off the screen and cancels it on the server too.
  useEffect(() => {
    const hideOnBackground = () => {
      if (!document.hidden) return;
      const code = liveCode.current;
      if (code) {
        void cancelOffer(code, true);
      } else {
        setOffer((current) => (current ? { ...current, secretKey: null, hidden: true } : current));
      }
    };
    document.addEventListener("visibilitychange", hideOnBackground);
    return () => document.removeEventListener("visibilitychange", hideOnBackground);
  }, [cancelOffer]);

  const hide = async () => {
    if (!offer) return;
    await cancelOffer(offer.code);
  };

  const show = async () => {
    setError(null);
    setLinked(null);
    setBusy(true);
    try {
      if (liveCode.current) {
        void cancelCode(liveCode.current);
        liveCode.current = null;
      }
      const verifier = bytesToBase64Url(randomBytes(32));
      const codeChallenge = bytesToBase64Url(await sha256(utf8(verifier)));
      const created = await withFresh(
        () => client.api.post<{ code: string; expiresIn: number }>("/api/devices/link-code", { client: "ios", codeChallenge }),
        "Show a code that links an iPhone"
      );
      if (!mounted.current) {
        void cancelCode(created.code, true);
        return;
      }
      liveCode.current = created.code;
      const arrived = Date.now();
      // A server set to no-secret-key never gets the Secret Key into a code, whatever the checkbox says.
      const key = mode === "on" && includeKey ? client.currentSecretKey() : null;
      // The devices already linked, so only a new one counts as this code being used.
      const { devices } = await client.api.get<{ devices: DeviceEntry[] }>("/api/devices");
      if (!mounted.current || document.hidden) {
        if (liveCode.current === created.code) liveCode.current = null;
        void cancelCode(created.code, true);
        key?.fill(0);
        return;
      }
      const formattedKey = key ? await formatSecretKey(key) : null;
      key?.fill(0);
      if (!mounted.current || document.hidden) {
        if (liveCode.current === created.code) liveCode.current = null;
        void cancelCode(created.code, true);
        return;
      }
      setBaseline(new Set(devices.map((device) => device.id)));
      setNow(Date.now());
      setOffer({
        code: created.code,
        verifier,
        expiresAt: arrived + created.expiresIn * 1000,
        secretKey: formattedKey,
        hidden: false,
        cancelFailed: false
      });
    } catch (cause) {
      if (liveCode.current) {
        void cancelCode(liveCode.current);
        liveCode.current = null;
      }
      setError(cause);
    } finally {
      setBusy(false);
    }
  };

  const shown = offer && !offer.hidden ? offer : null;
  const clock = `${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, "0")}`;

  return (
    <div className="stack">
      <WithHelp
        help={
          <>
            <p>This shows a one-time QR code to scan with the Relocker app, so you never sign in on the phone.</p>
            <p>{mode === "on"
              ? "The iPhone then asks for your Secret Key and master password. If the code includes your Secret Key, it asks only for the master password."
              : "The iPhone then asks for your Secret Key and master password. This server never puts the Secret Key in link codes."}</p>
          </>
        }
      >
        <h2>Link an iPhone</h2>
      </WithHelp>
      {shown ? (
        <div className="enroll">
          <QrCode value={linkPayload(window.location.origin, shown.code, shown.verifier, shown.secretKey)} label="iPhone link code" />
          <div className="stack">
            <p>
              On your iPhone, open Relocker and tap <strong>Scan a code from your computer</strong>.
            </p>
            <p className="hint">
              Works once, for {clock} more. Anyone who scans it first can link their own device
              {shown.secretKey ? " and has your Secret Key" : ""}. Keep it off screen shares and photos.
            </p>
            <button type="button" className="ghost small align-start" onClick={() => void hide()}>
              Cancel the code
            </button>
          </div>
        </div>
      ) : (
        <>
          {linked ? <p className="notice">Linked: {linked}. If that wasn't you, unlink it below.</p> : null}
          {offer?.cancelFailed ? (
            <div className="notice soon stack">
              <p>
                The server couldn't be reached to cancel the code, so it may still work for {clock}.
              </p>
              <button type="button" className="ghost small align-start" onClick={() => void hide()}>
                Try cancelling again
              </button>
            </div>
          ) : null}
          {mode === "on" ? (
            <label className="check">
              <input type="checkbox" checked={includeKey} disabled={busy} onChange={(event) => setIncludeKey(event.target.checked)} />
              <span>Include my Secret Key. Anyone who sees the code can copy it.</span>
            </label>
          ) : null}
          <button type="button" className="primary align-start" disabled={busy} onClick={show}>
            {busy ? <Spinner label="Preparing" /> : "Show a link code"}
          </button>
        </>
      )}
      <ErrorText error={error} />
    </div>
  );
}

export function DevicesPage() {
  const { client, withFresh } = useVault();
  const [data, setData] = useState<{ scanLinking: ScanLinking; sessions: SessionEntry[]; devices: DeviceEntry[] } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => {
    client.api.get<{ scanLinking: ScanLinking; sessions: SessionEntry[]; devices: DeviceEntry[] }>("/api/devices").then(setData, setError);
  }, [client]);
  useEffect(load, [load]);

  const revoke = async (path: string, what: string) => {
    setError(null);
    try {
      await withFresh(() => client.api.delete(path), what);
      load();
    } catch (cause) {
      setError(cause);
    }
  };

  return (
    <main className="narrow">
      <section className="card stack">
        <WithHelp
          help={`The Chrome extension and the ${data?.scanLinking === "off" ? "Apple apps" : "Mac app"} open a page here where you approve them. Linked devices get only encrypted items, and unlock them on the device.`}
        >
          <h1>Devices</h1>
        </WithHelp>
        <p className="hint">
          {data?.scanLinking === "off"
            ? "Link the Chrome extension and the Apple apps from the device itself."
            : "Link the Chrome extension and the Mac app from the device itself. Link an iPhone with a code from this page."}
        </p>
        {data && data.scanLinking !== "off" ? <LinkByCode mode={data.scanLinking} onLinked={load} /> : null}
        <ErrorText error={error} />
        {!data ? <Spinner label="Loading" /> : null}
        {data ? (
          <>
            <h2>Linked devices</h2>
            {data.devices.length === 0 ? <p className="empty">None yet.</p> : null}
            <ul className="entries">
              {data.devices.map((device) => (
                <li key={device.id}>
                  <div>
                    <strong>{device.label}</strong>{" "}
                    <span className="hint">{CLIENT_NAMES[device.clientType] ?? device.clientType}</span>{" "}
                    {Date.parse(device.expiresAt) <= Date.now() ? <span className="badge">Expired</span> : null}
                    <p className="hint">
                      Linked {formatDateTime(device.createdAt)} · last used {device.lastUsedAt ? formatDateTime(device.lastUsedAt) : "never"} · expires{" "}
                      {formatDateTime(device.expiresAt)}
                    </p>
                    {device.clientType === "agent" ? (
                      // Shown before unlinking, since the entry is gone afterwards.
                      <p className="hint">
                        Unlinking deletes this Mac's agent keys the next time its Relocker service is unlocked and online. If the Mac is lost or
                        compromised, also remove its SSH keys from your servers and GitHub, and replace the GitHub App's private key.
                      </p>
                    ) : Date.parse(device.expiresAt) <= Date.now() ? (
                      <p className="hint">Unlink this device to wipe its cached vault when it reconnects.</p>
                    ) : null}
                    {device.clientType === "ios" && data.devices.some((other) => other.clientType === "agent") ? (
                      // The Mac keeps its own list of who may approve leases, and isn't told of this.
                      <p className="hint">
                        If this iPhone approves leases for a Mac, also run <code>relocker phone rm</code> there. Unlinking doesn't remove it from the Mac.
                      </p>
                    ) : null}
                  </div>
                  <button type="button" className="danger small" onClick={() => revoke(`/api/devices/${device.id}`, `Unlink ${device.label}`)}>
                    Unlink
                  </button>
                </li>
              ))}
            </ul>
            <h2>Browser sessions</h2>
            <ul className="entries">
              {data.sessions.map((session) => (
                <li key={session.id}>
                  <div>
                    <strong>{describeBrowser(session.userAgent)}</strong> {session.current ? <span className="badge">This browser</span> : null}
                    <p className="hint">
                      Signed in {formatDateTime(session.createdAt)} · active {formatDateTime(session.lastUsedAt)}
                    </p>
                  </div>
                  {session.current ? null : (
                    <button
                      type="button"
                      className="danger small"
                      onClick={() => revoke(`/api/sessions/${session.id}`, `Sign out ${describeBrowser(session.userAgent)}`)}
                    >
                      Sign out
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </section>
    </main>
  );
}

function ChangeCredentials() {
  const { client, withFresh } = useVault();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState<string | null>(null);
  const [replaceSecretKey, setReplaceSecretKey] = useState(false);
  // useState, not useMemo: React may drop a memo, and a key regenerated after the kit
  // was confirmed would lock the vault under a key nobody holds.
  const [newSecretKey] = useState(() => generateSecretKey());
  const newSecretKeyText = useSecretKeyText(replaceSecretKey ? newSecretKey : null);
  const [kitConfirmed, setKitConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState(false);
  const onPassword = useCallback((value: string | null) => setNewPassword(value), []);

  if (done) {
    return (
      <div className="stack">
        <p className="notice">
          Changed. Other browsers were signed out. Linked devices keep working. The Chrome extension will ask for the new master
          password{replaceSecretKey ? " and Secret Key" : ""}.
        </p>
      </div>
    );
  }

  return (
    <form
      className="stack"
      onSubmit={async (event) => {
        event.preventDefault();
        // A new Secret Key takes effect only once it has been typed back from the saved kit.
        if (!newPassword || (replaceSecretKey && !kitConfirmed)) return;
        setBusy(true);
        setError(null);
        try {
          await withFresh(
            () =>
              client.changeCredentials({
                currentPassword,
                newPassword,
                ...(replaceSecretKey ? { newSecretKey } : {})
              }),
            replaceSecretKey ? "Change the master password and Secret Key" : "Change the master password"
          );
          if (replaceSecretKey && rememberedSecretKey()) {
            rememberSecretKey(await formatSecretKey(newSecretKey));
          }
          setDone(true);
        } catch (cause) {
          setError(cause);
          setBusy(false);
        }
      }}
    >
      {error instanceof AgentKeyError ? (
        <div className="notice soon stack">
          <p>{error.message}</p>
          <button
            type="button"
            className="ghost small align-start"
            onClick={async () => {
              try {
                await withFresh(() => client.removeAgentCollection(), "Remove the Mac service's keys");
                setError(null);
              } catch (cause) {
                setError(cause);
              }
            }}
          >
            Remove the Mac service's keys
          </button>
        </div>
      ) : null}
      <label className="field">
        <span>Current master password</span>
        <MasterPasswordInput value={currentPassword} onChange={setCurrentPassword} />
      </label>
      <PassphraseChooser onChange={onPassword} />
      <label className="check">
        <input
          type="checkbox"
          checked={replaceSecretKey}
          onChange={(event) => {
            setReplaceSecretKey(event.target.checked);
            setKitConfirmed(false);
          }}
        />
        <span>Also replace my Secret Key (if someone may have seen it)</span>
      </label>
      {replaceSecretKey && newSecretKeyText ? (
        <div className="stack">
          <EmergencyKit secretKeyText={newSecretKeyText} createdAt={new Date()} />
          <div className="row no-print">
            <button type="button" className="ghost" onClick={(event) => printKit(event.currentTarget)}>
              Print the new kit
            </button>
          </div>
          {kitConfirmed ? <p className="notice">New Secret Key confirmed.</p> : <SecretKeyConfirm secretKey={newSecretKey} onConfirmed={() => setKitConfirmed(true)} />}
        </div>
      ) : null}
      {/* An AgentKeyError is explained above, with its way out. */}
      <ErrorText error={error instanceof AgentKeyError ? null : error} />
      <div className="row end">
        <button
          type="submit"
          className="primary"
          disabled={busy || !currentPassword || !newPassword || (replaceSecretKey && !kitConfirmed)}
        >
          {busy ? <Spinner label="Changing" /> : "Change"}
        </button>
      </div>
    </form>
  );
}

function RotateTotp() {
  const { client, withFresh } = useVault();
  const [open, setOpen] = useState(false);
  const [seed] = useState(() => randomBytes(20));
  const [masterPassword, setMasterPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState(false);
  if (done) {
    return <p className="notice">Your authenticator was replaced. Remove the old Relocker entry from the app.</p>;
  }
  if (!open) {
    return (
      <button type="button" className="ghost align-start" onClick={() => setOpen(true)}>
        Move to a new authenticator
      </button>
    );
  }
  return (
    <form
      className="stack"
      onSubmit={async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
          await withFresh(() => client.rotateTotp({ masterPassword, seed, code }), "Move to a new authenticator");
          setDone(true);
        } catch (cause) {
          setError(cause);
          setCode("");
          setBusy(false);
        }
      }}
    >
      <TotpEnroll seed={seed} code={code} onCode={setCode}>
        <label className="field">
          <span>Master password</span>
          <MasterPasswordInput value={masterPassword} onChange={setMasterPassword} />
        </label>
      </TotpEnroll>
      <ErrorText error={error} />
      <div className="row end">
        <button type="submit" className="primary" disabled={busy || !masterPassword || code.length !== 6}>
          Replace authenticator
        </button>
      </div>
    </form>
  );
}

function SecretKeyOnThisBrowser() {
  const { client, withFresh } = useVault();
  const [remembered, setRemembered] = useState(() => rememberedSecretKey() !== null);
  const [kitText, setKitText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  // Re-check whenever the Secret Key held here changes (a replacement in "Change master password").
  const revision = useSyncExternalStore(client.subscribe, () => client.secretKeyRevision);
  const hasKey = useSyncExternalStore(client.subscribe, () => client.hasSecretKey());
  useEffect(() => setKitText(null), [revision, hasKey]);
  useEffect(() => {
    if (!kitText) return;
    const hide = () => {
      if (document.hidden) setKitText(null);
    };
    document.addEventListener("visibilitychange", hide);
    return () => document.removeEventListener("visibilitychange", hide);
  }, [kitText]);

  const revealSecretKeyText = async (what: string): Promise<string | null> => {
    setError(null);
    setBusy(true);
    try {
      await withFresh(async () => {
        const info = await client.api.get<{ fresh?: boolean; freshUntil?: string | null }>("/api/session");
        const isFresh =
          typeof info.fresh === "boolean"
            ? info.fresh
            : Boolean(info.freshUntil && Date.parse(info.freshUntil) > Date.now());
        if (!isFresh) {
          throw new ApiError(403, "FRESH_TOTP_REQUIRED", "Enter a current authenticator code to continue.");
        }
        await client.api.post("/api/audit", { event: "secret.revealed" }).catch(() => undefined);
      }, what);
      if (!mounted.current) return null;
      const raw = client.currentSecretKey();
      if (!raw) return null;
      try {
        return await formatSecretKey(raw);
      } finally {
        raw.fill(0);
      }
    } catch (cause) {
      if (mounted.current && !(cause instanceof ApiError && cause.code === "FRESH_TOTP_REQUIRED")) {
        setError(cause);
      }
      return null;
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const toggleKit = async () => {
    if (kitText) {
      setKitText(null);
      setError(null);
      return;
    }
    const formatted = await revealSecretKeyText("Show your Emergency Kit");
    if (mounted.current && formatted) setKitText(formatted);
  };

  const rememberOnBrowser = async () => {
    const formatted = await revealSecretKeyText("Remember your Secret Key on this browser");
    if (mounted.current && formatted) {
      rememberSecretKey(formatted);
      setRemembered(true);
    }
  };

  return (
    <div className="stack">
      <p>
        {remembered
          ? "This browser remembers your Secret Key."
          : "This browser doesn't remember your Secret Key."}
      </p>
      <div className="row">
        {remembered ? (
          <button
            type="button"
            className="ghost"
            onClick={() => {
              forgetRememberedSecretKey();
              setRemembered(false);
              setError(null);
            }}
          >
            Forget it on this browser
          </button>
        ) : hasKey ? (
          <button type="button" className="ghost" disabled={busy} onClick={() => void rememberOnBrowser()}>
            Remember it on this browser
          </button>
        ) : null}
        {hasKey ? (
          <button type="button" className="ghost" disabled={busy} onClick={() => void toggleKit()}>
            {kitText ? "Hide Emergency Kit" : "Show Emergency Kit"}
          </button>
        ) : null}
      </div>
      <ErrorText error={error} />
      {kitText ? (
        <>
          <EmergencyKit secretKeyText={kitText} createdAt={new Date()} />
          <div className="row no-print">
            <button type="button" className="ghost" onClick={(event) => printKit(event.currentTarget)}>
              Print
            </button>
          </div>
        </>
      ) : null}
    </div>
  );
}

/** Which build this is, put in by vite.config.ts. The server delivers this page, so it's the one deployed. */
declare const __RELOCKER_BUILD__: { version: string; builtAt: string; label: string };

export function SettingsPage() {
  return (
    <main className="narrow stack">
      <h1 className="no-print">Settings</h1>
      <section className="card stack">
        <WithHelp
          help={
            <>
              <p>A second, random key that only your devices hold. With your master password, it makes your vault impossible to guess, even for someone who copies the server.</p>
              <p>If this browser remembers it, signing in here needs only your master password and a code.</p>
            </>
          }
        >
          <h2>Secret Key</h2>
        </WithHelp>
        <SecretKeyOnThisBrowser />
      </section>
      <section className="card stack">
        <WithHelp
          help={
            <>
              <p>Your items aren't encrypted again. The change re-wraps the keys that protect them.</p>
              <p>Your Secret Key protects you if the master password is ever guessed, but a strong master password still matters.</p>
              <p>Backups you already have still open with the old master password and Secret Key.</p>
            </>
          }
        >
          <h2>Change master password</h2>
        </WithHelp>
        <ChangeCredentials />
      </section>
      <section className="card stack no-print">
        <h2>Authenticator</h2>
        <RotateTotp />
      </section>
      <section className="card stack no-print">
        <WithHelp help="Make an encrypted backup, check that a backup file opens, or export what this browser can read, unencrypted, to leave Relocker.">
          <h2>Backup and export</h2>
        </WithHelp>
        <p>
          <Link to="/backup">Back up or export</Link>
        </p>
      </section>
      <p className="hint no-print">
        Web app version {__RELOCKER_BUILD__.label}, built {new Date(__RELOCKER_BUILD__.builtAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}.
      </p>
    </main>
  );
}

interface AuditEvent {
  id: string;
  event: string;
  actorType: string;
  clientType: string | null;
  itemId: string | null;
  createdAt: string;
}

const EVENT_LABELS: Record<string, string> = {
  "account.created": "Vault created",
  "auth.login": "Signed in",
  "auth.login_totp_failed": "Wrong authenticator code at sign-in",
  "auth.reauth": "Confirmed with a code",
  "auth.reauth_failed": "Wrong authenticator code",
  "auth.logout": "Signed out",
  "auth.totp_rotated": "Authenticator replaced",
  "auth.totp_rotate_failed": "Wrong master password when replacing authenticator",
  "auth.totp_recovered": "Authenticator recovered",
  "keyset.read": "Keys fetched",
  "keyset.rewrap_read": "Keys fetched for password change",
  "keyset.updated": "Master password changed",
  "item.created": "Item added",
  "item.updated": "Item changed",
  "item.deleted": "Item deleted",
  "device.approved": "Device approved",
  "device.link_code": "iPhone link code shown",
  "device.link_code_cancelled": "iPhone link code cancelled",
  "device.denied": "Device denied",
  "device.linked": "Device linked",
  "device.revoked": "Device unlinked",
  "session.revoked": "Browser signed out",
  "vault.backed_up": "Encrypted backup prepared for download",
  "vault.backup_verified": "Backup file opened and checked",
  "vault.exported": "Unencrypted export requested",
  "login.filled": "Login filled",
  "login.copied": "Login copied",
  "totp.copied": "Code copied",
  "totp.filled": "Code filled",
  "passkey.used": "Passkey used",
  "keyset.collection_added": "Mac service keys added",
  "keyset.collection_removed": "Mac service keys removed",
  "ssh.signed": "Commit signed by an agent",
  "ssh.refused": "Agent signing refused",
  "github.token_minted": "GitHub token issued to an agent",
  "lease.started": "Agent lease started",
  "lease.ended": "Agent lease ended",
  "agent.wiped": "Mac service wiped",
  "secret.revealed": "Secret shown",
  "secret.copied": "Secret copied",
  "audit.limit_reached": "A device reported too many events today, so the rest weren't recorded"
};

export function AuditPage() {
  const { client } = useVault();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [before, setBefore] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(
    async (cursor: string | null) => {
      try {
        const page = await client.api.get<{ events: AuditEvent[]; before: string | null }>(
          `/api/audit${cursor ? `?before=${encodeURIComponent(cursor)}` : ""}`
        );
        setEvents((current) => (cursor ? [...current, ...page.events] : page.events));
        setBefore(page.before);
        setLoaded(true);
      } catch (cause) {
        setError(cause);
      }
    },
    [client]
  );
  useEffect(() => {
    void load(null);
  }, [load]);
  const snapshot = useSnapshot();
  const snapshotTitles = new Map(
    snapshot.status === "unlocked" ? snapshot.items.map((item) => [item.id, item.payload?.title ?? ""] as const) : []
  );
  return (
    <main className="narrow">
      <section className="card stack">
        <WithHelp help="The server records what happened and which item ID, never titles or websites. The names shown here come from your decrypted vault.">
          <h1>Activity</h1>
        </WithHelp>
        <ErrorText error={error} />
        {!loaded ? <Spinner label="Loading" /> : null}
        <ul className="entries">
          {events.map((event) => (
            <li key={event.id}>
              <div>
                <strong>{EVENT_LABELS[event.event] ?? event.event}</strong>
                {event.itemId && snapshotTitles.get(event.itemId) ? <span> · {snapshotTitles.get(event.itemId)}</span> : null}
                <p className="hint">
                  {formatDateTime(event.createdAt)} · {event.clientType ? CLIENT_NAMES[event.clientType as keyof typeof CLIENT_NAMES] ?? event.clientType : "Server"}
                </p>
              </div>
            </li>
          ))}
        </ul>
        {before ? (
          <button type="button" className="ghost align-start" onClick={() => load(before)}>
            Show older
          </button>
        ) : null}
      </section>
    </main>
  );
}
