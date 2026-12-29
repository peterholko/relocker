import { generatePassword, type HostRule, type ItemPayload, type ItemType } from "@relocker/crypto";
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { ErrorText } from "../components/common.js";
import { parseHost } from "../lib/browser.js";
import { isSharedSuffix } from "../lib/hosts.js";
import { readCertificate } from "../lib/certificates.js";
import { TYPE_LABELS, isCreatableType, normalizeTotpSeed } from "../lib/items.js";
import { clearUnsaved, confirmLeave, useUnsavedChanges } from "../lib/unsaved.js";
import { useSnapshot, useVault } from "../lib/vault-context.js";

/** Everything the form edits, as strings, whatever the type. */
interface Draft {
  type: ItemType;
  title: string;
  favorite: boolean;
  archived: boolean;
  notes: string;
  username: string;
  password: string;
  totpSeed: string;
  hosts: { text: string; match: HostRule["match"] }[];
  service: string;
  secretValue: string;
  keyId: string;
  endpoint: string;
  scopes: string;
  commonName: string;
  certificatePem: string;
  chainPem: string;
  privateKeyPem: string;
  passphrase: string;
  /** API keys: YYYY-MM-DD from the date field. Certificates read theirs from the PEM. */
  expiresAt: string;
}

function emptyDraft(type: ItemType): Draft {
  return {
    type,
    title: "",
    favorite: false,
    archived: false,
    notes: "",
    username: "",
    password: "",
    totpSeed: "",
    hosts: [{ text: "", match: "domain" }],
    service: "",
    secretValue: "",
    keyId: "",
    endpoint: "",
    scopes: "",
    commonName: "",
    certificatePem: "",
    chainPem: "",
    privateKeyPem: "",
    passphrase: "",
    expiresAt: ""
  };
}

function toDraft(payload: ItemPayload): Draft {
  const draft = { ...emptyDraft(payload.type), title: payload.title, favorite: payload.favorite, archived: payload.archived, notes: payload.notes ?? "" };
  switch (payload.type) {
    case "login":
      return {
        ...draft,
        username: payload.username,
        password: payload.password,
        totpSeed: payload.totpSeed ?? "",
        hosts: payload.hosts.length ? payload.hosts.map((rule) => ({ text: rule.host, match: rule.match })) : draft.hosts
      };
    case "api_key":
      return {
        ...draft,
        service: payload.service,
        secretValue: payload.secretValue,
        keyId: payload.keyId ?? "",
        endpoint: payload.endpoint ?? "",
        scopes: payload.scopes?.join(", ") ?? "",
        expiresAt: payload.expiresAt?.slice(0, 10) ?? ""
      };
    case "certificate":
      return {
        ...draft,
        commonName: payload.commonName ?? "",
        certificatePem: payload.certificatePem,
        chainPem: payload.chainPem ?? "",
        privateKeyPem: payload.privateKeyPem ?? "",
        passphrase: payload.passphrase ?? ""
      };
    default:
      return draft;
  }
}

/** Optional fields are left out when empty, so the payload stays minimal. */
function optional<K extends string>(key: K, value: string): Partial<Record<K, string>> {
  return value.trim() ? ({ [key]: value } as Record<K, string>) : {};
}

/** The payload fields each type's form edits. Everything else in the original is kept as it was. */
const EDITED_FIELDS: Record<string, readonly string[]> = {
  common: ["v", "type", "title", "favorite", "archived", "notes"],
  login: ["hosts", "username", "password", "totpSeed"],
  api_key: ["service", "secretValue", "keyId", "endpoint", "scopes", "expiresAt"],
  certificate: ["certificatePem", "commonName", "chainPem", "privateKeyPem", "passphrase", "expiresAt"],
  note: []
};

/**
 * Saves what the form changed without losing what it doesn't show: fields a
 * newer client added, an imported certificate's expiry when its PEM can't be
 * read, or an API key's exact expiry time when the date wasn't changed.
 */
function keepUnedited(edited: ItemPayload | string, original: ItemPayload | undefined, draft: Draft): ItemPayload | string {
  if (typeof edited === "string" || !original || original.type !== edited.type || edited.type === "passkey") {
    return edited;
  }
  const editable = new Set([...EDITED_FIELDS.common!, ...(EDITED_FIELDS[edited.type] ?? [])]);
  const kept = Object.fromEntries(Object.entries(original).filter(([key]) => !editable.has(key)));
  const result = { ...kept, ...edited } as ItemPayload & { expiresAt?: string };
  if (original.type === "api_key" && original.expiresAt && draft.expiresAt === original.expiresAt.slice(0, 10)) {
    result.expiresAt = original.expiresAt;
  }
  if (original.type === "certificate" && original.expiresAt && !result.expiresAt && draft.certificatePem.trim() === original.certificatePem.trim()) {
    result.expiresAt = original.expiresAt;
  }
  return result;
}

/** Builds and validates the payload; returns a message instead when something is wrong. */
function toPayload(draft: Draft, original: ItemPayload | undefined): ItemPayload | string {
  return keepUnedited(buildPayload(draft, original), original, draft);
}

function buildPayload(draft: Draft, original: ItemPayload | undefined): ItemPayload | string {
  if (!draft.title.trim()) {
    return "Give the item a title.";
  }
  const common = {
    v: 1 as const,
    title: draft.title.trim(),
    favorite: draft.favorite,
    archived: draft.archived,
    ...optional("notes", draft.notes)
  };
  switch (draft.type) {
    case "login": {
      const hosts: HostRule[] = [];
      for (const entry of draft.hosts) {
        if (!entry.text.trim()) continue;
        const host = parseHost(entry.text);
        if (!host) return `"${entry.text}" isn't a website address.`;
        // Saved, it would be a login the extension never fills.
        if (entry.match === "domain" && isSharedSuffix(host)) return sharedSuffixProblem(host);
        if (!hosts.some((rule) => rule.host === host && rule.match === entry.match)) hosts.push({ host, match: entry.match });
      }
      let totpSeed: string | null = null;
      if (draft.totpSeed.trim()) {
        totpSeed = normalizeTotpSeed(draft.totpSeed);
        if (!totpSeed) return "The authenticator key should be Base32 text or an otpauth:// link.";
      }
      return {
        ...common,
        type: "login",
        hosts,
        username: draft.username,
        password: draft.password,
        ...(totpSeed ? { totpSeed } : {})
      };
    }
    case "api_key":
      if (!draft.service.trim() || !draft.secretValue) return "An API key needs a service and a secret.";
      if (draft.expiresAt && !/^\d{4}-\d{2}-\d{2}$/u.test(draft.expiresAt)) return "The expiry date isn't a date.";
      return {
        ...common,
        type: "api_key",
        service: draft.service.trim(),
        secretValue: draft.secretValue,
        ...optional("keyId", draft.keyId),
        ...optional("endpoint", draft.endpoint),
        ...(draft.scopes.trim() ? { scopes: draft.scopes.split(/[\s,]+/u).filter(Boolean) } : {}),
        ...optional("expiresAt", draft.expiresAt)
      };
    case "certificate": {
      if (!draft.certificatePem.trim()) return "Paste the certificate in PEM form.";
      // The domain and expiry come from the certificate itself when it can be read.
      const info = readCertificate(draft.certificatePem);
      return {
        ...common,
        type: "certificate",
        certificatePem: draft.certificatePem.trim(),
        ...optional("commonName", draft.commonName.trim() || info?.commonName || ""),
        ...(info ? { expiresAt: info.notAfter.toISOString() } : {}),
        ...optional("chainPem", draft.chainPem),
        ...optional("privateKeyPem", draft.privateKeyPem),
        ...optional("passphrase", draft.passphrase)
      };
    }
    case "note":
      return { ...common, type: "note" };
    case "passkey":
      // Only the title, notes and flags are editable; the credential stays as the device made it.
      if (original?.type !== "passkey") return "Passkeys are created by your Apple devices.";
      {
        const { notes: _notes, ...credential } = original;
        return { ...credential, ...common, type: "passkey" };
      }
    case "ssh_key":
    case "github_app":
      return "The Mac service manages SSH keys and GitHub Apps.";
  }
}

/** Why an "and subdomains" rule on this host won't do, and what will. */
function sharedSuffixProblem(host: string): string {
  return host.includes(".")
    ? `Many unrelated sites end in "${host}", so the Chrome extension won't fill it. Enter the site's own address (such as example.${host}), or choose "exactly this host".`
    : `The Chrome extension won't fill "${host}" with "and subdomains". Choose "exactly this host".`;
}

/** The warning for one website row while it's being typed, or null. */
function hostRuleProblem(entry: Draft["hosts"][number]): string | null {
  const host = entry.match === "domain" ? parseHost(entry.text) : null;
  return host && isSharedSuffix(host) ? sharedSuffixProblem(host) : null;
}

function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string | undefined }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint ? <small className="hint">{hint}</small> : null}
    </label>
  );
}

export function ItemEditor() {
  const { client } = useVault();
  const snapshot = useSnapshot();
  const navigate = useNavigate();
  const { id, type } = useParams();
  // The Chrome extension's "Add login for this site" sends only the site's host, after the # so
  // that the server never sees it. `?host=` is how extensions built before that sent it.
  const { hash } = useLocation();
  const [search] = useSearchParams();
  const existing = id && snapshot.status === "unlocked" ? snapshot.items.find((item) => item.id === id) : undefined;
  const original = existing?.payload ?? undefined;
  // The version this edit started from: saving against it means a change made elsewhere
  // meanwhile is a conflict, never silently overwritten.
  const [baseVersion, setBaseVersion] = useState(() => existing?.rowVersion);
  const [initial, setInitial] = useState<Draft>(() => {
    if (original) return toDraft(original);
    const draft = emptyDraft((type as ItemType | undefined) ?? "login");
    const host = draft.type === "login" ? parseHost(new URLSearchParams(hash.slice(1)).get("host") ?? search.get("host") ?? "") : null;
    return host ? { ...draft, title: host, hosts: [{ text: host, match: isSharedSuffix(host) ? "exact" : "domain" }] } : draft;
  });
  const [draft, setDraft] = useState<Draft>(initial);
  const changedElsewhere = Boolean(existing && baseVersion !== undefined && existing.rowVersion > baseVersion);
  const loadLatest = () => {
    if (!existing?.payload) return;
    const latest = toDraft(existing.payload);
    setInitial(latest);
    setDraft(latest);
    setBaseVersion(existing.rowVersion);
    setError(null);
  };
  const dirty = useMemo(() => JSON.stringify(draft) !== JSON.stringify(initial), [draft, initial]);
  useUnsavedChanges(dirty);
  const certificate = useMemo(() => (draft.certificatePem.trim() ? readCertificate(draft.certificatePem) : null), [draft.certificatePem]);
  const [error, setError] = useState<unknown>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  /** Show here is a reveal like the item page's, and is recorded the same way, once per editor. */
  const reported = useRef(false);
  const revealed = () => {
    if (!existing || reported.current) return;
    reported.current = true;
    client.api.post("/api/audit", { event: "secret.revealed", itemId: existing.id }).catch(() => undefined);
  };
  // A certificate's private key is edited in plain view, so opening the editor shows it.
  const showsPrivateKey = original?.type === "certificate" && Boolean(original.privateKeyPem);
  useEffect(() => {
    // Once, when the editor opens.
    if (showsPrivateKey) revealed();
  }, []);

  if (id && !original) {
    return <p className="empty">That item isn't here.</p>;
  }
  if (!id && !isCreatableType(type)) {
    return <p className="empty">Choose what kind of item to add.</p>;
  }

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft((current) => ({ ...current, [key]: value }));
  const text = (key: keyof Draft) => ({
    value: draft[key] as string,
    onChange: (event: { target: { value: string } }) => set(key, event.target.value as never)
  });

  return (
    <main className="editor">
      <form
        className="card stack"
        onSubmit={async (event) => {
          event.preventDefault();
          const payload = toPayload(draft, original);
          if (typeof payload === "string") {
            setProblem(payload);
            return;
          }
          setProblem(null);
          setBusy(true);
          setError(null);
          try {
            const saved = existing ? await client.updateItem(existing.id, payload, baseVersion) : await client.createItem(payload);
            clearUnsaved();
            navigate(`/items/${saved.id}`, { replace: true });
          } catch (cause) {
            setError(cause);
            setBusy(false);
          }
        }}
      >
        <h1>{existing ? `Edit ${TYPE_LABELS[draft.type].toLowerCase()}` : `New ${TYPE_LABELS[draft.type].toLowerCase()}`}</h1>
        {changedElsewhere ? (
          <div className="notice soon stack">
            <p>This item changed on another device. Load the latest version before saving. Your edits here will be replaced.</p>
            <button type="button" className="ghost small align-start" onClick={loadLatest}>
              Load the latest version
            </button>
          </div>
        ) : null}
        <Field label="Title">
          <input autoFocus {...text("title")} />
        </Field>

        {draft.type === "login" ? (
          <>
            <Field label="Username">
              <input autoComplete="off" spellCheck={false} {...text("username")} />
            </Field>
            <Field label="Password">
              <div className="row tight">
                {/* "off", not "new-password": that would have the browser offer to save the item's password for this site. */}
                <input
                  className="mono grow"
                  type={showPassword ? "text" : "password"}
                  autoComplete="off"
                  spellCheck={false}
                  {...text("password")}
                />
                <button
                  type="button"
                  className="ghost small"
                  onClick={() => {
                    if (!showPassword && original?.type === "login" && original.password) revealed();
                    setShowPassword(!showPassword);
                  }}
                >
                  {showPassword ? "Hide" : "Show"}
                </button>
                <button
                  type="button"
                  className="ghost small"
                  onClick={() => {
                    set("password", generatePassword());
                    setShowPassword(true);
                  }}
                >
                  Generate
                </button>
              </div>
            </Field>
            <fieldset className="stack">
              <legend>Websites</legend>
              {draft.hosts.map((entry, index) => (
                <Fragment key={index}>
                  <div className="row tight">
                    <input
                      className="grow"
                      placeholder="example.com"
                      aria-label={`Website ${index + 1}`}
                      value={entry.text}
                      onChange={(event) =>
                        set(
                          "hosts",
                          draft.hosts.map((current, position) => (position === index ? { ...current, text: event.target.value } : current))
                        )
                      }
                    />
                    <select
                      aria-label={`How website ${index + 1} matches`}
                      value={entry.match}
                      onChange={(event) =>
                        set(
                          "hosts",
                          draft.hosts.map((current, position) =>
                            position === index ? { ...current, match: event.target.value as HostRule["match"] } : current
                          )
                        )
                      }
                    >
                      <option value="domain">and subdomains</option>
                      <option value="exact">exactly this host</option>
                    </select>
                    <button
                      type="button"
                      className="ghost small"
                      aria-label={`Remove website ${index + 1}`}
                      onClick={() => set("hosts", draft.hosts.filter((_, position) => position !== index))}
                    >
                      Remove
                    </button>
                  </div>
                  {hostRuleProblem(entry) ? <small className="error">{hostRuleProblem(entry)}</small> : null}
                </Fragment>
              ))}
              <button
                type="button"
                className="ghost small align-start"
                onClick={() => set("hosts", [...draft.hosts, { text: "", match: "domain" }])}
              >
                Add a website
              </button>
            </fieldset>
            <Field label="Authenticator key (optional)" hint="The site's setup key or otpauth:// link.">
              <input className="mono" autoComplete="off" spellCheck={false} {...text("totpSeed")} />
            </Field>
          </>
        ) : null}

        {draft.type === "api_key" ? (
          <>
            <Field label="Service">
              <input {...text("service")} />
            </Field>
            <Field label="Secret">
              <input className="mono" type="password" autoComplete="off" spellCheck={false} {...text("secretValue")} />
            </Field>
            <Field label="Key ID (optional)">
              <input className="mono" {...text("keyId")} />
            </Field>
            <Field label="Endpoint (optional)">
              <input {...text("endpoint")} />
            </Field>
            <Field label="Scopes (optional)" hint="Separate with commas or spaces.">
              <input {...text("scopes")} />
            </Field>
            <Field label="Expires (optional)" hint="Relocker flags it from 30 days before.">
              <input type="date" {...text("expiresAt")} />
            </Field>
          </>
        ) : null}

        {draft.type === "certificate" ? (
          <>
            <Field label="Common name (optional)" hint={certificate?.commonName ? "Leave empty to use the certificate's." : undefined}>
              <input placeholder={certificate?.commonName ?? ""} {...text("commonName")} />
            </Field>
            <Field label="Certificate (PEM)">
              <textarea className="mono" rows={6} spellCheck={false} {...text("certificatePem")} />
            </Field>
            {draft.certificatePem.trim() ? (
              certificate ? (
                <p className="hint" aria-live="polite">
                  {[certificate.commonName, ...certificate.dnsNames.filter((name) => name !== certificate.commonName)].filter(Boolean).join(", ")}
                  {" · expires "}
                  {certificate.notAfter.toLocaleDateString(undefined, { dateStyle: "medium" })}
                </p>
              ) : (
                <p className="hint" aria-live="polite">
                  Relocker couldn't read this certificate, so it has no expiry date. It's saved as pasted.
                </p>
              )
            ) : null}
            <Field label="Chain (PEM, optional)">
              <textarea className="mono" rows={4} spellCheck={false} {...text("chainPem")} />
            </Field>
            <Field label="Private key (PEM, optional)">
              <textarea className="mono" rows={6} spellCheck={false} {...text("privateKeyPem")} />
            </Field>
            <Field label="Key passphrase (optional)">
              <input type="password" autoComplete="off" {...text("passphrase")} />
            </Field>
          </>
        ) : null}

        <Field label="Notes">
          <textarea rows={draft.type === "note" ? 10 : 3} spellCheck={false} {...text("notes")} />
        </Field>
        <label className="check">
          <input type="checkbox" checked={draft.favorite} onChange={(event) => set("favorite", event.target.checked)} />
          <span>Favorite</span>
        </label>

        {problem ? <p className="error">{problem}</p> : null}
        <ErrorText error={error} />
        <div className="row between">
          <Link
            className="button ghost"
            to={existing ? `/items/${existing.id}` : "/"}
            onClick={(event) => {
              if (!confirmLeave()) event.preventDefault();
            }}
          >
            Cancel
          </Link>
          <button type="submit" className="primary" disabled={busy}>
            Save
          </button>
        </div>
      </form>
    </main>
  );
}
