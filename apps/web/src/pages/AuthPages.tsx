import { formatSecretKey, parseSecretKey } from "@relocker/crypto";
import { randomBytes } from "@relocker/crypto/encoding";
import { useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";

import { ErrorText, MasterPasswordInput, Spinner, TotpEnroll, WithHelp } from "../components/common.js";
import { parseKeyText } from "../lib/errors.js";
import { forgetRememberedSecretKey, rememberSecretKey, rememberedSecretKey, replaceRememberedSecretKey, safeNext } from "../lib/browser.js";
import { WrongCredentialsError } from "../lib/vault-client.js";
import { useVault } from "../lib/vault-context.js";

function useGoNext() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const { hash } = useLocation();
  return () => {
    const next = safeNext(params.get("next"));
    if (next.serverRoute) {
      window.location.assign(next.path);
    } else {
      navigate(`${next.path}${hash}`, { replace: true });
    }
  };
}

function SecretKeyInput({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <label className="field">
      <span>Secret Key</span>
      <input
        className="mono"
        autoComplete="off"
        autoCapitalize="characters"
        spellCheck={false}
        placeholder="RLSK-…"
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
      <small className="hint">It's on your Emergency Kit.</small>
    </label>
  );
}

export function LoginPage() {
  const { client, markSignedIn } = useVault();
  const goNext = useGoNext();
  const [remembered, setRemembered] = useState(() => rememberedSecretKey());
  const [masterPassword, setMasterPassword] = useState("");
  const [secretKeyText, setSecretKeyText] = useState("");
  const [code, setCode] = useState("");
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  return (
    <main className="narrow entry">
      <form
        className="card stack"
        onSubmit={async (event) => {
          event.preventDefault();
          setBusy(true);
          setError(null);
          try {
            const text = remembered ?? secretKeyText;
            const secretKey = await parseKeyText(parseSecretKey, text);
            await client.login({ masterPassword, secretKey, totpCode: code });
            if (!remembered && remember) {
              rememberSecretKey(text);
            }
            markSignedIn();
            goNext();
          } catch (cause) {
            setError(cause);
            setCode("");
            setBusy(false);
          }
        }}
      >
        <h1>Sign in</h1>
        <label className="field">
          <span>Master password</span>
          <MasterPasswordInput autoFocus value={masterPassword} onChange={setMasterPassword} />
        </label>
        {remembered ? (
          <p className="hint">
            Using the Secret Key saved on this browser.{" "}
            <button
              type="button"
              className="link"
              onClick={() => {
                forgetRememberedSecretKey();
                setRemembered(null);
              }}
            >
              Use a different one
            </button>
          </p>
        ) : (
          <>
            <SecretKeyInput value={secretKeyText} onChange={setSecretKeyText} />
            <label className="check">
              <input type="checkbox" checked={remember} onChange={(event) => setRemember(event.target.checked)} />
              <span>Remember the Secret Key on this browser</span>
            </label>
          </>
        )}
        <label className="field">
          <span>Authenticator code</span>
          <input
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChange={(event) => setCode(event.target.value.replace(/\D/gu, ""))}
          />
        </label>
        <ErrorText error={error} />
        <div className="row between">
          <Link className="hint" to="/recover">
            Lost your authenticator?
          </Link>
          <button type="submit" className="primary" disabled={busy || !masterPassword || code.length !== 6}>
            {busy ? <Spinner label="Unlocking" /> : "Sign in"}
          </button>
        </div>
      </form>
    </main>
  );
}

export function UnlockPage() {
  const { client, signOut, signOutFailed } = useVault();
  const goNext = useGoNext();
  const navigate = useNavigate();
  // The key that last opened the vault in this tab comes first: a saved one may be older (the
  // Secret Key was replaced elsewhere, then typed in here). After a reload only the saved one is left.
  const [typeKey, setTypeKey] = useState(false);
  const inMemory = client.hasSecretKey() && !typeKey;
  const [remembered, setRemembered] = useState(() => (inMemory ? null : rememberedSecretKey()));
  const needsSecretKey = !inMemory && !remembered;
  const [masterPassword, setMasterPassword] = useState("");
  const [secretKeyText, setSecretKeyText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  return (
    <main className="narrow entry">
      <form
        className="card stack"
        onSubmit={async (event) => {
          event.preventDefault();
          setBusy(true);
          setError(null);
          try {
            const text = inMemory ? null : (remembered ?? secretKeyText);
            const secretKey = text ? await parseKeyText(parseSecretKey, text) : undefined;
            await client.unlock({ masterPassword, ...(secretKey ? { secretKey } : {}) });
            // A typed key that opened the vault replaces a saved one that didn't.
            if (secretKey && !remembered) replaceRememberedSecretKey(await formatSecretKey(secretKey));
            goNext();
          } catch (cause) {
            setError(cause);
            setBusy(false);
          }
        }}
      >
        <WithHelp help="You're still signed in. Locking clears the keys that open your items from this tab.">
          <h1>Unlock</h1>
        </WithHelp>
        {signOutFailed ? (
          <p className="error" role="alert">
            Signing out didn't reach the server, so this browser is still signed in. The vault is locked. Sign out again
            when the server can be reached.
          </p>
        ) : null}
        <label className="field">
          <span>Master password</span>
          <MasterPasswordInput autoFocus value={masterPassword} onChange={setMasterPassword} />
        </label>
        {needsSecretKey ? <SecretKeyInput value={secretKeyText} onChange={setSecretKeyText} /> : null}
        {remembered ? (
          <p className="hint">
            Using the Secret Key saved on this browser.{" "}
            <button type="button" className="link" onClick={() => setRemembered(null)}>
              Type it instead
            </button>
          </p>
        ) : null}
        <ErrorText error={error} />
        {inMemory && error instanceof WrongCredentialsError ? (
          <p className="hint">
            If your Secret Key was replaced, this tab still has the old one.{" "}
            <button
              type="button"
              className="link"
              onClick={() => {
                setTypeKey(true);
                setError(null);
              }}
            >
              Type the new Secret Key
            </button>
          </p>
        ) : null}
        <div className="row between">
          <button
            type="button"
            className="ghost"
            onClick={async () => {
              if (await signOut()) navigate("/login", { replace: true });
            }}
          >
            Sign out
          </button>
          <button type="submit" className="primary" disabled={busy || !masterPassword}>
            {busy ? <Spinner label="Unlocking" /> : "Unlock"}
          </button>
        </div>
      </form>
    </main>
  );
}

/**
 * Lost authenticator. Needs the RECOVERY_TOKEN set on the Worker (proof of
 * Cloudflare access) and the master password with the Secret Key.
 */
export function RecoverPage() {
  const { client, markSignedIn } = useVault();
  const navigate = useNavigate();
  const seed = useMemo(() => randomBytes(20), []);
  const [recoveryToken, setRecoveryToken] = useState("");
  const [masterPassword, setMasterPassword] = useState("");
  // A saved Secret Key is used, never shown, as on the sign-in page.
  const [remembered, setRemembered] = useState(() => rememberedSecretKey());
  const [secretKeyText, setSecretKeyText] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return (
    <main className="narrow entry">
      <form
        className="card stack"
        onSubmit={async (event) => {
          event.preventDefault();
          setBusy(true);
          setError(null);
          try {
            const secretKey = await parseKeyText(parseSecretKey, remembered ?? secretKeyText);
            await client.recover({ recoveryToken: recoveryToken.trim(), masterPassword, secretKey, totpSeed: seed, totpCode: code });
            // A typed key that worked replaces a saved one, which would otherwise fail every later unlock.
            if (!remembered) replaceRememberedSecretKey(await formatSecretKey(secretKey));
            markSignedIn();
            navigate("/", { replace: true });
          } catch (cause) {
            setError(cause);
            setCode("");
            setBusy(false);
          }
        }}
      >
        <WithHelp help="Set the secret with wrangler. It proves you control the Cloudflare account. Your master password and Secret Key are still needed, and you scan a new authenticator entry below.">
          <h1>Replace a lost authenticator</h1>
        </WithHelp>
        <p>
          Set a one-time <code>RECOVERY_TOKEN</code> secret on the Worker, then enter it here. Other browsers are signed
          out. Delete the secret afterwards.
        </p>
        <label className="field">
          <span>Recovery token</span>
          <input type="password" autoComplete="off" value={recoveryToken} onChange={(event) => setRecoveryToken(event.target.value)} />
        </label>
        <label className="field">
          <span>Master password</span>
          <MasterPasswordInput value={masterPassword} onChange={setMasterPassword} />
        </label>
        {remembered ? (
          <p className="hint">
            Using the Secret Key saved on this browser.{" "}
            <button type="button" className="link" onClick={() => setRemembered(null)}>
              Type it instead
            </button>
          </p>
        ) : (
          <SecretKeyInput value={secretKeyText} onChange={setSecretKeyText} />
        )}
        <TotpEnroll seed={seed} code={code} onCode={setCode} />
        <ErrorText error={error} />
        <div className="row between">
          <Link className="button ghost" to="/login">
            Back to sign in
          </Link>
          <button type="submit" className="primary" disabled={busy || !recoveryToken || !masterPassword || code.length !== 6}>
            {busy ? <Spinner label="Recovering" /> : "Replace authenticator"}
          </button>
        </div>
      </form>
    </main>
  );
}

/** Reached from the device approval page: a fresh TOTP, no unlocking needed. */
export function ReauthPage() {
  const { client } = useVault();
  const goNext = useGoNext();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return (
    <main className="narrow entry">
      <form
        className="card stack"
        onSubmit={async (event) => {
          event.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await client.reauth(code);
            goNext();
          } catch (cause) {
            setError(cause);
            setCode("");
            setBusy(false);
          }
        }}
      >
        <h1>Confirm it's you</h1>
        <label className="field">
          <span>Authenticator code</span>
          <input
            autoFocus
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChange={(event) => setCode(event.target.value.replace(/\D/gu, ""))}
          />
        </label>
        <ErrorText error={error} />
        <div className="row end">
          <button type="submit" className="primary" disabled={busy || code.length !== 6}>
            Continue
          </button>
        </div>
      </form>
    </main>
  );
}
