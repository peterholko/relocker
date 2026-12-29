import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode
} from "react";

import { clearCopiedSecretNow } from "./browser.js";
import { VaultClient, type VaultSnapshot } from "./vault-client.js";

export const IDLE_LOCK_MINUTES = 15;

/** Every open tab of the vault listens here, so Lock and Sign out reach all of them. */
const TABS_CHANNEL = "relocker.tabs";

type TabMessage = { kind: "locked" } | { kind: "signed-out"; confirmed: boolean };

export interface SessionInfo {
  configured: boolean;
  authenticated: boolean;
}

interface VaultContextValue {
  client: VaultClient;
  session: SessionInfo | null;
  refreshSession: () => Promise<SessionInfo>;
  markSignedIn: () => void;
  markSignedOut: () => void;
  /** Locks this tab and every other open tab of the vault. */
  lock: () => void;
  /**
   * Signs out in every open tab. False when the server couldn't be told: the keys are gone from
   * this tab, but the session is still signed in, and `signOutFailed` says so.
   */
  signOut: () => Promise<boolean>;
  signOutFailed: boolean;
  /**
   * Runs an action; if the server wants a fresh TOTP code, asks for one, then retries once.
   * `what` names the action in the prompt, so a code is never typed without knowing what it allows.
   */
  withFresh: <T>(action: () => Promise<T>, what?: string) => Promise<T>;
}

const VaultContext = createContext<VaultContextValue | null>(null);

interface FreshPrompt {
  what: string | undefined;
  resolve: (code: string | null) => void;
}

export function VaultProvider({ children }: { children: ReactNode }) {
  const [client] = useState(() => new VaultClient());
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [freshPrompt, setFreshPrompt] = useState<FreshPrompt | null>(null);
  const [signOutFailed, setSignOutFailed] = useState(false);
  const pendingPrompt = useRef<FreshPrompt | null>(null);
  const channel = useRef<BroadcastChannel | null>(null);

  const markSignedOut = useCallback(
    () => setSession((previous) => ({ configured: previous?.configured ?? true, authenticated: false })),
    []
  );

  const refreshSession = useCallback(async () => {
    const [params, current] = await Promise.all([
      client.params(),
      client.api.get<{ authenticated: boolean }>("/api/session")
    ]);
    const next = { configured: params.configured, authenticated: current.authenticated };
    setSession(next);
    if (!next.authenticated) {
      client.lock();
    }
    return next;
  }, [client]);

  useEffect(() => {
    // The client has already wiped its keys and Secret Key; the page goes back to signing in.
    client.onSessionEnded = () => {
      setSession((previous) => (previous ? { ...previous, authenticated: false } : previous));
    };
    refreshSession().catch(() => setSession({ configured: true, authenticated: false }));
  }, [client, refreshSession]);

  // The idle lock runs here, not in the app's layout: the vault can be unlocked on screens
  // outside it (a restore's last step, /reauth), and it must lock there too.
  useIdleLock(client);

  // A lock ends a code prompt that is waiting, as if cancelled: whatever asked for it started
  // while the vault was open, and a code alone must not finish it now.
  useEffect(
    () =>
      client.subscribe(() => {
        if (client.getSnapshot().status === "locked") {
          clearCopiedSecretNow();
          pendingPrompt.current?.resolve(null);
        } else {
          setSignOutFailed(false);
        }
      }),
    [client]
  );

  // Lock and Sign out in one tab reach the others. The idle lock doesn't: each tab keeps its own
  // idle time, and the one in use shouldn't lock because another sat idle.
  useEffect(() => {
    if (typeof BroadcastChannel === "undefined") return;
    const opened = new BroadcastChannel(TABS_CHANNEL);
    channel.current = opened;
    opened.onmessage = (event: MessageEvent<TabMessage>) => {
      const message = event.data;
      if (message?.kind === "locked") {
        client.lock();
      } else if (message?.kind === "signed-out") {
        client.lock();
        client.forgetSecretKey();
        if (message.confirmed) markSignedOut();
      }
    };
    return () => {
      opened.close();
      if (channel.current === opened) channel.current = null;
    };
  }, [client, markSignedOut]);

  const tell = useCallback((message: TabMessage) => channel.current?.postMessage(message), []);

  const lock = useCallback(() => {
    client.lock();
    tell({ kind: "locked" });
  }, [client, tell]);

  const signOut = useCallback(async () => {
    const pending = client.signOut();
    // Other tabs discard their decrypted vaults before cleanup or network work finishes.
    tell({ kind: "signed-out", confirmed: false });
    try {
      await pending;
    } catch {
      // The client wiped its keys and Secret Key all the same; only the server didn't hear.
      setSignOutFailed(true);
      tell({ kind: "signed-out", confirmed: false });
      return false;
    }
    setSignOutFailed(false);
    tell({ kind: "signed-out", confirmed: true });
    markSignedOut();
    return true;
  }, [client, tell, markSignedOut]);

  const askForCode = useCallback(
    (what: string | undefined) =>
      new Promise<string | null>((resolve) => {
        const prompt: FreshPrompt = {
          what,
          resolve: (code) => {
            if (pendingPrompt.current === prompt) {
              pendingPrompt.current = null;
              setFreshPrompt(null);
            }
            resolve(code);
          }
        };
        pendingPrompt.current?.resolve(null);
        pendingPrompt.current = prompt;
        setFreshPrompt(prompt);
      }),
    []
  );

  const withFresh = useCallback(
    <T,>(action: () => Promise<T>, what?: string): Promise<T> => client.withFreshCode(action, () => askForCode(what)),
    [client, askForCode]
  );

  const value = useMemo<VaultContextValue>(
    () => ({
      client,
      session,
      refreshSession,
      markSignedIn: () => {
        setSignOutFailed(false);
        setSession({ configured: true, authenticated: true });
      },
      markSignedOut,
      lock,
      signOut,
      signOutFailed,
      withFresh
    }),
    [client, session, refreshSession, markSignedOut, lock, signOut, signOutFailed, withFresh]
  );

  return (
    <VaultContext.Provider value={value}>
      {children}
      {freshPrompt ? <FreshTotpDialog what={freshPrompt.what} onDone={freshPrompt.resolve} /> : null}
    </VaultContext.Provider>
  );
}

export function useVault(): VaultContextValue {
  const value = useContext(VaultContext);
  if (!value) {
    throw new Error("useVault needs a VaultProvider.");
  }
  return value;
}

export function useSnapshot(): VaultSnapshot {
  const { client } = useVault();
  return useSyncExternalStore(client.subscribe, client.getSnapshot);
}

/** Locks after IDLE_LOCK_MINUTES without input, also catching up after the tab was hidden. */
function useIdleLock(client: VaultClient): void {
  const lastActivity = useRef(Date.now());
  useEffect(() => {
    const check = () => {
      if (client.getSnapshot().status === "unlocked" && Date.now() - lastActivity.current > IDLE_LOCK_MINUTES * 60_000) {
        client.lock();
      }
    };
    // Input after a long gap doesn't undo it: a Mac waking from sleep can deliver a key press or
    // a click before the timer below has run. Captured, so it's checked before anything on the
    // page acts on it.
    const touch = () => {
      check();
      lastActivity.current = Date.now();
    };
    const events = ["pointerdown", "keydown", "wheel", "touchstart"] as const;
    for (const event of events) {
      window.addEventListener(event, touch, { capture: true, passive: true });
    }
    document.addEventListener("visibilitychange", check);
    window.addEventListener("focus", check);
    const timer = setInterval(check, 15_000);
    return () => {
      for (const event of events) {
        window.removeEventListener(event, touch, { capture: true });
      }
      document.removeEventListener("visibilitychange", check);
      window.removeEventListener("focus", check);
      clearInterval(timer);
    };
  }, [client]);
}

function FreshTotpDialog({ what, onDone }: { what: string | undefined; onDone: (code: string | null) => void }) {
  const [code, setCode] = useState("");
  return (
    <div className="dialog-backdrop" role="presentation">
      <form
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="fresh-title"
        onSubmit={(event) => {
          event.preventDefault();
          onDone(code.trim());
        }}
      >
        <h2 id="fresh-title">Confirm it's you</h2>
        {what ? (
          <p>
            To continue: <strong>{what}</strong>
          </p>
        ) : null}
        <p className="hint">One code covers sensitive actions for 10 minutes.</p>
        <label className="field">
          <span>Authenticator code</span>
          <input
            autoFocus
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            value={code}
            onChange={(event) => setCode(event.target.value.replace(/\D/gu, ""))}
            required
          />
        </label>
        <div className="row end">
          <button type="button" className="ghost" onClick={() => onDone(null)}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={code.length !== 6}>
            Confirm
          </button>
        </div>
      </form>
    </div>
  );
}
