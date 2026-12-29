import { formatSecretKey, generateSecretKey } from "@relocker/crypto";
import { randomBytes } from "@relocker/crypto/encoding";
import { useCallback, useState } from "react";
import { useNavigate } from "react-router-dom";

import {
  EmergencyKit,
  ErrorText,
  PassphraseChooser,
  SecretKeyConfirm,
  Spinner,
  TotpEnroll,
  WithHelp,
  printKit,
  useSecretKeyText
} from "../components/common.js";
import { rememberSecretKey } from "../lib/browser.js";
import { useVault } from "../lib/vault-context.js";
import { RestoreFlow } from "./RestorePage.js";

type Step = "token" | "password" | "kit" | "confirm" | "totp";

const STEPS: Step[] = ["token", "password", "kit", "confirm", "totp"];

export function SetupPage() {
  const { client, markSignedIn } = useVault();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>("token");
  const [setupToken, setSetupToken] = useState("");
  const [masterPassword, setMasterPassword] = useState<string | null>(null);
  // useState, not useMemo: React may drop a memo, and a Secret Key regenerated after the kit was
  // saved would create the vault under a key nobody holds.
  const [secretKey] = useState(() => generateSecretKey());
  const [totpSeed] = useState(() => randomBytes(20));
  const secretKeyText = useSecretKeyText(secretKey);
  const [createdAt] = useState(() => new Date());
  const [code, setCode] = useState("");
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const onPassword = useCallback((value: string | null) => setMasterPassword(value), []);
  const [restoring, setRestoring] = useState(false);

  const finish = async () => {
    if (!masterPassword) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await client.setup({ setupToken: setupToken.trim(), masterPassword, secretKey, totpSeed, totpCode: code });
      if (remember) {
        rememberSecretKey(await formatSecretKey(secretKey));
      }
      markSignedIn();
      navigate("/", { replace: true });
    } catch (cause) {
      setError(cause);
      setBusy(false);
    }
  };

  if (restoring) {
    return (
      <main className="narrow entry">
        <header className="page-header">
          <h1>Restore your vault</h1>
        </header>
        <RestoreFlow onCancel={() => setRestoring(false)} />
      </main>
    );
  }

  return (
    <main className="narrow entry">
      <header className="page-header no-print">
        <h1>Set up your vault</h1>
        <ol className="steps" aria-label="Progress">
          {STEPS.map((name, index) => (
            <li key={name} aria-current={name === step ? "step" : undefined} className={STEPS.indexOf(step) > index ? "done" : ""}>
              {index + 1}
            </li>
          ))}
        </ol>
      </header>

      {step === "token" ? (
        <form
          className="card stack"
          onSubmit={(event) => {
            event.preventDefault();
            setStep("password");
          }}
        >
          <WithHelp help="The token works once. It makes sure that only you can set up this server.">
            <p>
              Enter the <code>SETUP_TOKEN</code> secret you set on the Worker. Delete it afterwards.
            </p>
          </WithHelp>
          <label className="field">
            <span>Setup token</span>
            <input type="password" autoComplete="off" value={setupToken} onChange={(event) => setSetupToken(event.target.value)} />
          </label>
          <div className="row between">
            <button type="button" className="ghost" onClick={() => setRestoring(true)}>
              Restore from a backup instead
            </button>
            <button type="submit" className="primary" disabled={!setupToken.trim()}>
              Continue
            </button>
          </div>
        </form>
      ) : null}

      {step === "password" ? (
        <section className="card stack">
          <WithHelp help="It never leaves this browser, and you type it to unlock the vault. Your Secret Key protects you if it is ever guessed, but a strong master password still matters.">
            <h2>Choose a master password</h2>
          </WithHelp>
          <p>Nobody can reset it.</p>
          <PassphraseChooser onChange={onPassword} />
          <div className="row between">
            <button type="button" className="ghost" onClick={() => setStep("token")}>
              Back
            </button>
            <button type="button" className="primary" disabled={!masterPassword} onClick={() => setStep("kit")}>
              Continue
            </button>
          </div>
        </section>
      ) : null}

      {step === "kit" ? (
        <section className="stack">
          <div className="card stack no-print">
            <WithHelp help="The Secret Key is a second, random key that only your devices hold. With your master password, it makes your vault impossible to guess, even for someone who copies the server.">
              <h2>Save your Emergency Kit</h2>
            </WithHelp>
            <p>
              You need this <strong>Secret Key</strong> on each new device. Print the kit or write the key down, and keep it
              offline.
            </p>
          </div>
          {secretKeyText ? <EmergencyKit secretKeyText={secretKeyText} createdAt={createdAt} /> : <Spinner label="Making your Secret Key" />}
          <div className="row between no-print">
            <button type="button" className="ghost" onClick={() => setStep("password")}>
              Back
            </button>
            <div className="row">
              <button type="button" className="ghost" onClick={(event) => printKit(event.currentTarget)}>
                Print
              </button>
              <button type="button" className="primary" onClick={() => setStep("confirm")}>
                I've saved it
              </button>
            </div>
          </div>
        </section>
      ) : null}

      {step === "confirm" ? (
        <section className="card stack">
          <WithHelp help="This proves your copy is readable before anything depends on it.">
            <h2>Check your copy</h2>
          </WithHelp>
          <SecretKeyConfirm secretKey={secretKey} onConfirmed={() => setStep("totp")} />
          <button type="button" className="ghost align-start" onClick={() => setStep("kit")}>
            Show the kit again
          </button>
        </section>
      ) : null}

      {step === "totp" ? (
        <section className="card stack">
          <WithHelp help="Signing in also needs a code from your authenticator app, so a stolen master password and Secret Key aren't enough.">
            <h2>Add your authenticator</h2>
          </WithHelp>
          <TotpEnroll seed={totpSeed} code={code} onCode={setCode}>
            <label className="check">
              <input type="checkbox" checked={remember} onChange={(event) => setRemember(event.target.checked)} />
              <span>Remember the Secret Key on this browser (only on a computer that's yours alone)</span>
            </label>
          </TotpEnroll>
          <ErrorText error={error} />
          <div className="row between">
            <button type="button" className="ghost" onClick={() => setStep("confirm")} disabled={busy}>
              Back
            </button>
            <button type="button" className="primary" disabled={code.length !== 6 || busy} onClick={finish}>
              {busy ? <Spinner label="Creating your vault" /> : "Create vault"}
            </button>
          </div>
        </section>
      ) : null}
    </main>
  );
}
