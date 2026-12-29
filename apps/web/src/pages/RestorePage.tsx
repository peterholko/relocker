import { formatSecretKey } from "@relocker/crypto";
import { randomBytes } from "@relocker/crypto/encoding";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { ErrorText, MasterPasswordInput, Spinner, TotpEnroll, WithHelp } from "../components/common.js";
import { describeCounts, openBackupFile, readBackupFile, wipeBackupKeys } from "../lib/backup.js";
import { formatDateTime, replaceRememberedSecretKey } from "../lib/browser.js";
import type { RestoreResult } from "../lib/vault-client.js";
import { useSnapshot, useVault } from "../lib/vault-context.js";

/** An opened backup as this page keeps it: the Secret Key it opened with, but none of its keys. */
type Opened = Omit<Awaited<ReturnType<typeof openBackupFile>>, "keys">;

/**
 * Recreates a vault from an encrypted backup on a server that isn't set up:
 * the same master password and Secret Key open it, with a new authenticator.
 * Linked devices must forget their copies and link again afterwards.
 */
export function RestoreFlow({ onCancel }: { onCancel: () => void }) {
  const { client, markSignedIn } = useVault();
  const snapshot = useSnapshot();
  const navigate = useNavigate();
  const [setupToken, setSetupToken] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  const [secretKeyText, setSecretKeyText] = useState("");
  const [opened, setOpened] = useState<Opened | null>(null);
  const [totpSeed] = useState(() => randomBytes(20));
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<[number, number] | null>(null);
  const [result, setResult] = useState<RestoreResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  // Nothing on this screen unlocks the vault except creating it, so once it has been unlocked it exists.
  const [created, setCreated] = useState(false);
  const unlocked = snapshot.status === "unlocked";
  useEffect(() => {
    if (unlocked) setCreated(true);
  }, [unlocked]);

  // The copy of the Secret Key and TOTP seed this page holds go when the page does or the vault locks.
  const openedRef = useRef<Opened | null>(null);
  openedRef.current = opened;
  useEffect(
    () => () => {
      openedRef.current?.secretKey.fill(0);
      totpSeed.fill(0);
    },
    [totpSeed]
  );
  useEffect(() => {
    if (created && !unlocked) {
      openedRef.current?.secretKey.fill(0);
      totpSeed.fill(0);
      setOpened(null);
      setPassword("");
      setSecretKeyText("");
      setSetupToken("");
      setCode("");
    }
  }, [created, unlocked, totpSeed]);
  const drop = () => {
    opened?.secretKey.fill(0);
    setOpened(null);
  };

  const openVault = () => {
    markSignedIn();
    navigate("/", { replace: true });
  };

  if (result) {
    return (
      <section className="card stack">
        <WithHelp key="restored" help="Devices you linked before still hold a copy that belongs to the old server.">
          <h2>Restored</h2>
        </WithHelp>
        <p className="notice">
          {result.restored} {result.restored === 1 ? "item" : "items"} restored.
          {result.agentItems ? ` ${result.agentItems} Mac service items stay in the backup for the service.` : ""}
        </p>
        {result.unreadable.length ? <p className="error">{result.unreadable.length} items in the backup couldn't be read and were skipped.</p> : null}
        <p>
          On each device linked before, choose <strong>Forget this device</strong> (or browser), then link it again.
        </p>
        <button type="button" className="primary align-start" onClick={openVault}>
          Open the vault
        </button>
      </section>
    );
  }

  if (created && !unlocked) {
    // The idle lock (or a lock from another tab) came before the restore finished.
    return (
      <section className="card stack">
        <h2>The vault locked itself</h2>
        <p>
          The vault was created, but it locked before every item was restored. Unlock it, then use{" "}
          <strong>Settings → Back up or export → Check a backup</strong> with this file to restore the rest.
        </p>
        <button type="button" className="primary align-start" onClick={openVault}>
          Unlock the vault
        </button>
      </section>
    );
  }

  if (!opened) {
    return (
      <form
        className="card stack"
        onSubmit={async (event) => {
          event.preventDefault();
          if (!file) return;
          setBusy(true);
          setError(null);
          try {
            // The restore unwraps the keys again from the file; this page keeps none of them.
            const { keys, ...rest } = await openBackupFile(await readBackupFile(file), password, secretKeyText);
            wipeBackupKeys({ keys });
            setOpened(rest);
          } catch (cause) {
            setError(cause);
          } finally {
            setBusy(false);
          }
        }}
      >
        <WithHelp help="This server's vault is empty. A Relocker backup recreates yours here.">
          <h2>Restore from a backup</h2>
        </WithHelp>
        <p>
          Use the master password and Secret Key from when the backup was made.
        </p>
        <label className="field">
          <span>Setup token</span>
          <input type="password" autoComplete="off" value={setupToken} onChange={(event) => setSetupToken(event.target.value)} />
        </label>
        <label className="field">
          <span>Backup file</span>
          <input type="file" accept=".json,application/json" onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
        </label>
        <label className="field">
          <span>Master password</span>
          <MasterPasswordInput value={password} onChange={setPassword} />
        </label>
        <label className="field">
          <span>Secret Key</span>
          <input className="mono" autoComplete="off" spellCheck={false} placeholder="RLSK-…" value={secretKeyText} onChange={(event) => setSecretKeyText(event.target.value)} />
        </label>
        <ErrorText error={error} />
        <div className="row between">
          <button type="button" className="ghost" onClick={onCancel}>
            Set up a new vault instead
          </button>
          <button type="submit" className="primary" disabled={busy || !file || !password || !secretKeyText || !setupToken.trim()}>
            {busy ? <Spinner label="Opening the backup" /> : "Open backup"}
          </button>
        </div>
      </form>
    );
  }

  return (
    <section className="card stack">
      {/* The keys keep help that's open on one screen from staying open on the next. */}
      <WithHelp key="authenticator" help="A backup doesn't hold your authenticator, so restoring sets up a new one for signing in.">
        <h2>Add your authenticator</h2>
      </WithHelp>
      <p className="notice">
        The backup opened: made {formatDateTime(opened.summary.createdAt)}, with {describeCounts(opened.summary.counts)}.
      </p>
      <p>Your master password and Secret Key stay the same.</p>
      {unlocked ? null : <TotpEnroll seed={totpSeed} code={code} onCode={setCode} />}
      <ErrorText error={error} />
      {error && unlocked ? (
        <p className="notice soon">The vault was created, but not every item reached it. Resume to upload the rest.</p>
      ) : null}
      {progress ? (
        <p role="status">
          Restoring {progress[0]} of {progress[1]}…
        </p>
      ) : null}
      <div className="row between">
        <button type="button" className="ghost" disabled={busy} onClick={drop}>
          Back
        </button>
        <button
          type="button"
          className="primary"
          disabled={busy || (!unlocked && code.length !== 6)}
          onClick={async () => {
            setBusy(true);
            setError(null);
            try {
              // Once setup has succeeded, the vault exists: carry on with its items, never set up again.
              const result =
                client.getSnapshot().status === "unlocked"
                  ? await client.restoreItems(opened.contents, opened.file.keysetId, (done, total) => setProgress([done, total]))
                  : await client.restoreFromBackup({
                      setupToken: setupToken.trim(),
                      file: opened.file,
                      masterPassword: password,
                      secretKey: opened.secretKey,
                      totpSeed,
                      totpCode: code,
                      onProgress: (done, total) => setProgress([done, total])
                    });
              // The backup's key is the vault's key now: a different one saved on this browser would fail every unlock.
              replaceRememberedSecretKey(await formatSecretKey(opened.secretKey));
              // The client holds its own copy now.
              opened.secretKey.fill(0);
              setResult(result);
              setPassword("");
              setSecretKeyText("");
            } catch (cause) {
              setError(cause);
              setBusy(false);
            }
          }}
        >
          {busy ? <Spinner label="Restoring" /> : unlocked ? "Resume restoring" : "Restore vault"}
        </button>
      </div>
    </section>
  );
}
