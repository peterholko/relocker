import { useCallback, useEffect, useMemo, useState } from "react";

import { ErrorText, MasterPasswordInput, Spinner, WithHelp } from "../components/common.js";
import {
  BACKUP_NEARLY_FULL,
  backupFill,
  changedSince,
  describeCounts,
  exportCoverage,
  exportJson,
  exportLoginsCsv,
  openBackupFile,
  readBackupFile,
  wipeBackupKeys,
  type BackupStatus,
  type ExportCoverage,
  type OpenedBackup
} from "../lib/backup.js";
import { datedName, download, formatDateTime } from "../lib/browser.js";
import { VaultLockedError } from "../lib/vault-client.js";
import { useSnapshot, useVault } from "../lib/vault-context.js";

/** A checked backup as the page keeps it: no keys, only whether they are this vault's. */
type CheckedBackup = Omit<OpenedBackup, "keys" | "secretKey"> & { sameKeys: boolean };

/** Backups and exports (design.md: Backups). Everything is built in this tab; the server only sees ciphertext. */
export function BackupPage() {
  const { client } = useVault();
  const [status, setStatus] = useState<BackupStatus | null>(null);
  // Only context for what the page offers, so a failure to load it isn't an error worth showing.
  const refresh = useCallback(() => {
    client.api.get<BackupStatus>("/api/backup/status").then(setStatus, () => setStatus(null));
  }, [client]);
  useEffect(refresh, [refresh]);
  return (
    <main className="narrow stack">
      <h1>Backup and export</h1>
      <details className="card">
        <summary>What each file holds</summary>
        <Coverage macService={Boolean(status?.counts.agent)} />
        <p className="hint">
          Copies of the server's database are separate. Cloudflare can go back 30 days on a paid plan and 7 on the free one. They hold
          ciphertext, and bring back old devices and settings too.
        </p>
      </details>
      <section className="card stack">
        <WithHelp
          help={
            <>
              <p>One file with every item the server holds for this vault, still encrypted.</p>
              <p>Backups from before you changed your master password or Secret Key open only with the old ones. Keep those somewhere safe, away from the file, for as long as you keep it.</p>
              <p>Nobody else can decrypt your vault, so nobody else can rebuild it for you.</p>
            </>
          }
        >
          <h2>Encrypted backup</h2>
        </WithHelp>
        <CreateBackup status={status} onPrepared={refresh} />
      </section>
      <section className="card stack">
        <WithHelp help="This opens the file in this tab with its master password and Secret Key. The page can't see whether a download was saved, so checking the file is how you know.">
          <h2>Check a backup</h2>
        </WithHelp>
        <CheckBackup onVerified={refresh} />
      </section>
      <section className="card stack">
        <WithHelp
          help={
            <>
              <p>Use this to move to another password manager. It isn't a complete copy.</p>
              <p>The ' in the CSV stops a spreadsheet from running a value as a formula. Another password manager may keep it as part of the password.</p>
            </>
          }
        >
          <h2>Unencrypted export</h2>
        </WithHelp>
        <PlainExport macServiceItems={status?.counts.agent ?? 0} />
      </section>
    </main>
  );
}

const COVERAGE: readonly (readonly [what: string, backup: string, json: string, csv: string])[] = [
  ["Logins", "Yes", "Yes", "Yes, with one website each"],
  ["API keys, certificates and notes", "Yes", "Yes", "No"],
  ["Passkeys", "Yes", "Not the private keys, so they can't sign in", "No"],
  ["Items that can't be read", "Yes, as found", "No", "No"],
  ["Deleted items, devices, your authenticator and activity", "No", "No", "No"]
];
/** Shown only to a vault that has some: one that never used the service never reads about it. */
const MAC_SERVICE_COVERAGE: (typeof COVERAGE)[number] = ["The Mac service's items", "Yes, but this app doesn't restore them", "No", "No"];

/** The three files side by side, so that none is taken for more than it is. */
function Coverage({ macService }: { macService: boolean }) {
  return (
    <div className="table-scroll">
      <table className="coverage">
        <thead>
          <tr>
            <th scope="col">What</th>
            <th scope="col">Encrypted backup</th>
            <th scope="col">JSON export</th>
            <th scope="col">CSV export</th>
          </tr>
        </thead>
        <tbody>
          {(macService ? [...COVERAGE, MAC_SERVICE_COVERAGE] : COVERAGE).map(([what, ...cells]) => (
            <tr key={what}>
              <th scope="row">{what}</th>
              {cells.map((cell, index) => (
                <td key={index}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CreateBackup({ status, onPrepared }: { status: BackupStatus | null; onPrepared: () => void }) {
  const { client, withFresh } = useVault();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);
  const [unreadable, setUnreadable] = useState(0);
  const fill = status ? backupFill(status) : 0;

  return (
    <form
      className="stack"
      onSubmit={async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        setDone(null);
        try {
          const { file, createdAt, counts, unreadable: damaged } = await withFresh(() => client.createBackup(password), "Download an encrypted backup");
          if (client.getSnapshot().status !== "unlocked") {
            throw new VaultLockedError();
          }
          const name = datedName("relocker-backup", "json");
          download(name, `${JSON.stringify(file)}\n`);
          setPassword("");
          setDone(`Your browser was asked to save ${name}, with ${describeCounts(counts)} as of ${formatDateTime(createdAt)}.`);
          setUnreadable(damaged.length);
          onPrepared();
        } catch (cause) {
          setError(cause);
        } finally {
          setBusy(false);
        }
      }}
    >
      <p>
        It opens only with the master password and Secret Key you have now. If you change either, make a new
        backup. Keep it somewhere other than this computer.
      </p>
      {status ? (
        <p className="hint">
          {status.verifiedAt
            ? `Last checked ${formatDateTime(status.verifiedAt)}.`
            : "No backup checked in the last 90 days."}{" "}
          {status.preparedAt ? `Last prepared ${formatDateTime(status.preparedAt)}.` : ""}
        </p>
      ) : null}
      {status && fill >= BACKUP_NEARLY_FULL ? (
        <p className={fill > 1 ? "notice expired" : "notice soon"}>
          {fill > 1
            ? "This vault is too large for one encrypted backup, so none can be made."
            : `This vault fills ${Math.floor(fill * 100)}% of one encrypted backup. Past that, none can be made.`}{" "}
          {status.items} of {status.limits.items} items, {megabytes(status.bytes)} of {megabytes(status.limits.bytes)} MB. Delete items you don't need, and
          keep copies of the server's database.
        </p>
      ) : null}
      <label className="field">
        <span>Master password</span>
        <MasterPasswordInput value={password} onChange={setPassword} />
      </label>
      <ErrorText error={error} />
      {done ? <p className="notice">{done} Check it below to confirm it saved.</p> : null}
      {done && unreadable ? (
        <p className="notice expired">
          {unreadable} {unreadable === 1 ? "item" : "items"} on the server didn't open, and {unreadable === 1 ? "is" : "are"} in the backup as found. They may have been damaged or tampered with.
        </p>
      ) : null}
      <button type="submit" className="primary align-start" disabled={busy || !password}>
        {busy ? <Spinner label="Making the backup" /> : "Download encrypted backup"}
      </button>
    </form>
  );
}

function megabytes(bytes: number): string {
  return (bytes / (1024 * 1024)).toFixed(1);
}

function CheckBackup({ onVerified }: { onVerified: () => void }) {
  const { client, withFresh } = useVault();
  const snapshot = useSnapshot();
  const [file, setFile] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [opened, setOpened] = useState<CheckedBackup | null>(null);
  const [restored, setRestored] = useState<string | null>(null);
  const summary = opened?.summary ?? null;
  // Items in the backup that this vault doesn't have, when the backup holds this vault's keys.
  const missing = useMemo(() => {
    if (!opened || snapshot.status !== "unlocked" || !opened.sameKeys) return null;
    const here = new Set(snapshot.items.map((item) => item.id));
    return opened.contents.items.filter((item) => item.collection !== "agent" && !here.has(item.id)).length;
  }, [opened, snapshot]);
  // And the other way round: what the vault has gained since the backup was made.
  const behind = useMemo(
    () => (opened?.sameKeys && snapshot.status === "unlocked" ? changedSince(opened.contents, snapshot.items) : 0),
    [opened, snapshot]
  );

  return (
    <form
      className="stack"
      onSubmit={async (event) => {
        event.preventDefault();
        if (!file) return;
        setBusy(true);
        setError(null);
        setOpened(null);
        setRestored(null);
        try {
          const { keys, secretKey: backupSecretKey, ...result } = await openBackupFile(await readBackupFile(file), password, secretKey);
          // The keys answer one question, whether this is this vault's backup; then they're wiped,
          // not kept in the page. A restore uses the vault's own keys.
          let sameKeys = false;
          try {
            sameKeys = client.getSnapshot().status === "unlocked" && client.holdsKeys(keys);
          } finally {
            wipeBackupKeys({ keys });
            backupSecretKey.fill(0);
          }
          setOpened({ ...result, sameKeys });
          setPassword("");
          setSecretKey("");
          // Recorded only for a file read back in full, of this vault as it is now. The check
          // itself stands whether or not the server takes the note.
          const now = client.getSnapshot();
          if (sameKeys && result.summary.unreadable.length === 0 && now.status === "unlocked" && now.keysetId === result.summary.keysetId) {
            withFresh(() => client.api.post("/api/backup/verified", { keysetId: now.keysetId }), "Note that this backup was checked").then(
              onVerified,
              () => undefined
            );
          }
        } catch (cause) {
          setError(cause);
        } finally {
          setBusy(false);
        }
      }}
    >
      <p>Shows what's in a backup file. Nothing is changed.</p>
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
        <input className="mono" autoComplete="off" spellCheck={false} placeholder="RLSK-…" value={secretKey} onChange={(event) => setSecretKey(event.target.value)} />
      </label>
      <ErrorText error={error} />
      {summary ? (
        <p className={summary.unreadable.length ? "notice expired" : "notice"}>
          It opens. Made {formatDateTime(summary.createdAt)}, with {describeCounts(summary.counts)}.
          {summary.unreadable.length ? ` ${summary.unreadable.length} of them didn't open: they're damaged.` : " Every key and item checked out."}
        </p>
      ) : null}
      {summary?.counts.agent ? (
        <p className="hint">
          {summary.counts.agent} Mac service {summary.counts.agent === 1 ? "item stays" : "items stay"} in the file: the web app doesn't restore{" "}
          {summary.counts.agent === 1 ? "it" : "them"}.
        </p>
      ) : null}
      {behind ? (
        <p className="notice soon">
          {behind} {behind === 1 ? "item was" : "items were"} added or changed since it was made.
        </p>
      ) : null}
      {opened && missing ? (
        <div className="row">
          <button
            type="button"
            className="ghost"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                const result = await client.restoreItems(opened.contents, opened.file.keysetId);
                setRestored(`Restored ${result.restored} ${result.restored === 1 ? "item" : "items"} into this vault.`);
              } catch (cause) {
                setError(cause);
              } finally {
                setBusy(false);
              }
            }}
          >
            Restore {missing} missing {missing === 1 ? "item" : "items"} into this vault
          </button>
        </div>
      ) : null}
      {restored ? <p className="notice">{restored}</p> : null}
      <button type="submit" className="ghost align-start" disabled={busy || !file || !password || !secretKey}>
        {busy ? <Spinner label="Opening" /> : "Check backup"}
      </button>
    </form>
  );
}

interface ExportResult {
  name: string;
  coverage: ExportCoverage;
  syncedAt: string | null;
  /** Whether this tab picked up everything on the server just before writing the file. */
  current: boolean;
}

function PlainExport({ macServiceItems }: { macServiceItems: number }) {
  const { client, withFresh } = useVault();
  const [understood, setUnderstood] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<ExportResult | null>(null);

  const run = async (format: "json" | "csv") => {
    setError(null);
    setResult(null);
    setBusy(true);
    try {
      await withFresh(
        () => client.api.post("/api/export", { format }),
        format === "json" ? "Export readable items, unencrypted" : "Export logins, unencrypted"
      );
      // Another browser may have added something since this tab last looked. A sync that fails
      // doesn't stop someone leaving with what is here, but the page says so.
      const asked = new Date().toISOString();
      await client.sync().catch(() => undefined);
      // The items are read now, not when the button was drawn: asking for a code can take any
      // time, and a vault that locked meanwhile exports nothing.
      const current = client.getSnapshot();
      if (current.status !== "unlocked") {
        throw new VaultLockedError();
      }
      const name = format === "json" ? datedName("relocker-export", "json") : datedName("relocker-logins", "csv");
      if (format === "json") {
        download(name, exportJson(current.items, new Date(), current.syncedAt));
      } else {
        download(name, exportLoginsCsv(current.items), "text/csv");
      }
      setResult({
        name,
        coverage: exportCoverage(current.items, format),
        syncedAt: current.syncedAt,
        current: current.syncedAt !== null && current.syncedAt >= asked
      });
    } catch (cause) {
      setError(cause);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <p className="notice soon">
        This writes your passwords and secrets to a file anyone can read. After importing it elsewhere, delete it and empty the
        Trash. Passkeys can't be moved this way, so keep this vault until you have new ones at each site.
      </p>
      <label className="check">
        <input type="checkbox" checked={understood} onChange={(event) => setUnderstood(event.target.checked)} />
        <span>I understand the file isn't encrypted</span>
      </label>
      <ErrorText error={error} />
      {result ? <ExportNotice result={result} macServiceItems={macServiceItems} /> : null}
      <div className="row">
        <button type="button" className="ghost" disabled={!understood || busy} onClick={() => void run("json")}>
          Export readable items (JSON)
        </button>
        <button type="button" className="ghost" disabled={!understood || busy} onClick={() => void run("csv")}>
          Export logins (CSV)
        </button>
      </div>
      <p className="hint">
        In the CSV, a value a spreadsheet could run as a formula, such as one starting with =, +, - or @, gets a ' in front. Check
        such passwords after importing.
      </p>
    </div>
  );
}

/** What was asked of the browser, what is in the file, and what isn't. */
function ExportNotice({ result, macServiceItems }: { result: ExportResult; macServiceItems: number }) {
  const { coverage } = result;
  const count = (number: number, one: string, many: string) => (number ? [`${number} ${number === 1 ? one : many}`] : []);
  const json = result.name.endsWith(".json");
  const left = [
    ...(json
      ? count(coverage.omitted.passkeys, "passkey's private key", "passkeys' private keys")
      : count(coverage.omitted.passkeys, "passkey", "passkeys")),
    ...count(coverage.omitted.otherKinds, "API key, certificate or note", "API keys, certificates or notes"),
    ...count(coverage.omitted.unreadable, "item that couldn't be read", "items that couldn't be read"),
    ...count(macServiceItems, "Mac service item", "Mac service items")
  ];
  return (
    <>
      <p className="notice">
        Your browser was asked to save {result.name}, with {describeCounts(coverage.counts)}
        {result.syncedAt ? ` as of ${formatDateTime(result.syncedAt)}` : ""}. Check that the file is there.
      </p>
      {left.length ? <p className="notice soon">Not in it: {left.join(", ")}.</p> : null}
      {result.current ? null : (
        <p className="notice expired">Relocker couldn't sync first, so changes made on other devices may be missing.</p>
      )}
    </>
  );
}
