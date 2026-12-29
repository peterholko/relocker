import type { ItemPayload } from "@relocker/crypto";
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { ErrorText, TotpCode, ValueRow, WithHelp } from "../components/common.js";
import { formatDateTime } from "../lib/browser.js";
import { readCertificate } from "../lib/certificates.js";
import {
  CREATABLE_TYPES,
  FILTERS,
  SORT_ORDERS,
  TYPE_LABELS,
  expiryStatus,
  filterItems,
  passkeyKeyType,
  subtitle,
  totpSeedBytes,
  type Filter,
  type SortOrder
} from "../lib/items.js";
import { useSnapshot, useVault } from "../lib/vault-context.js";
import type { VaultItem } from "../lib/vault-client.js";

/** Fire-and-forget: the server records that something was used, never what. */
function useReport() {
  const { client } = useVault();
  return (event: string, itemId: string) => {
    client.api.post("/api/audit", { event, itemId }).catch(() => undefined);
  };
}

const SORT_STORAGE = "relocker.sort";

/** The sort order is a per-browser convenience; storage can be missing, so it's guarded. */
function savedSort(): SortOrder {
  try {
    const value = localStorage.getItem(SORT_STORAGE);
    return SORT_ORDERS.some((order) => order.id === value) ? (value as SortOrder) : "name";
  } catch {
    return "name";
  }
}

export function VaultPage() {
  const snapshot = useSnapshot();
  const { id } = useParams();
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [order, setOrder] = useState<SortOrder>(savedSort);
  const items = snapshot.status === "unlocked" ? snapshot.items : [];
  const shown = useMemo(() => filterItems(items, filter, query, order), [items, filter, query, order]);
  const selected = id ? items.find((item) => item.id === id) : undefined;

  return (
    <div className={`vault ${id ? "has-selection" : ""}`}>
      <nav className="filters" aria-label="Item types">
        {FILTERS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            className={filter === entry.id ? "filter active" : "filter"}
            onClick={() => setFilter(entry.id)}
          >
            {entry.label}
          </button>
        ))}
        <NewItemMenu />
      </nav>
      <section className="list" aria-label="Items">
        <div className="list-tools">
          <input
            type="search"
            className="search"
            placeholder="Search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            aria-label="Search items"
          />
          <select
            aria-label="Sort"
            value={order}
            onChange={(event) => {
              const next = event.target.value as SortOrder;
              setOrder(next);
              try {
                localStorage.setItem(SORT_STORAGE, next);
              } catch {
                // Not remembered; the default returns next time.
              }
            }}
          >
            {SORT_ORDERS.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.label}
              </option>
            ))}
          </select>
        </div>
        {shown.length === 0 ? (
          <p className="empty">{items.length === 0 ? "Your vault is empty. Add your first item." : "Nothing matches."}</p>
        ) : (
          <ul>
            {shown.map((item) => (
              <li key={item.id}>
                <Link to={`/items/${item.id}`} className={item.id === id ? "list-item selected" : "list-item"}>
                  <span className="list-title">
                    {item.payload ? item.payload.title || "Untitled" : "Can't decrypt this item"}
                    {item.payload?.favorite ? <span className="star" aria-label="Favorite"> ★</span> : null}
                  </span>
                  <span className="list-subtitle">
                    {item.payload ? `${TYPE_LABELS[item.payload.type]} · ${subtitle(item.payload)}` : "It may have been tampered with"}
                  </span>
                  <ExpiryBadge payload={item.payload} />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="detail" aria-label="Item">
        {/* Keyed by item: a secret shown on one item must not stay shown on the next one chosen. */}
        {selected ? <ItemDetail key={selected.id} item={selected} /> : id ? <p className="empty">That item isn't here.</p> : <p className="empty">Choose an item.</p>}
      </section>
    </div>
  );
}

/** "Expired" or "Expires in N days", shown only when it needs attention. */
function ExpiryBadge({ payload }: { payload: ItemPayload | null }) {
  const status = payload ? expiryStatus(payload) : null;
  if (!status || status.level === "later") return null;
  return <span className={`badge ${status.level}`}>{status.label}</span>;
}

function NewItemMenu() {
  const navigate = useNavigate();
  return (
    <label className="new-item">
      <span className="visually-hidden">New item</span>
      <select
        value=""
        onChange={(event) => {
          if (event.target.value) {
            navigate(`/new/${event.target.value}`);
          }
        }}
      >
        <option value="">+ New item</option>
        {CREATABLE_TYPES.map((type) => (
          <option key={type} value={type}>
            {TYPE_LABELS[type]}
          </option>
        ))}
      </select>
    </label>
  );
}

function ItemDetail({ item }: { item: VaultItem }) {
  const { client, withFresh } = useVault();
  const navigate = useNavigate();
  const report = useReport();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const payload = item.payload;

  if (!payload) {
    return (
      <div className="stack">
        <WithHelp help="Relocker checks each item when it decrypts it. This one failed the check, so nothing in it can be trusted.">
          <h2>Can't decrypt this item</h2>
        </WithHelp>
        <p>
          It was damaged or changed outside Relocker.
        </p>
        <p className="hint mono">{item.id}</p>
      </div>
    );
  }

  const save = async (next: ItemPayload) => {
    setBusy(true);
    setError(null);
    try {
      await client.updateItem(item.id, next);
    } catch (cause) {
      setError(cause);
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!window.confirm(`Delete "${payload.title}" for good? This can't be undone.`)) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await withFresh(() => client.deleteItem(item.id), `Delete "${payload.title || "Untitled"}"`);
      navigate("/", { replace: true });
    } catch (cause) {
      setError(cause);
      setBusy(false);
    }
  };

  const copied = (event: string) => () => report(event, item.id);
  const expiry = expiryStatus(payload);
  const expiresText = expiry ? expiry.date.toLocaleDateString(undefined, { dateStyle: "medium" }) : undefined;
  const domains = payload.type === "certificate" ? readCertificate(payload.certificatePem)?.dnsNames.join(", ") : undefined;
  const revealed = () => report("secret.revealed", item.id);

  return (
    <article className="stack">
      <header className="detail-header">
        <div>
          <p className="eyebrow">{TYPE_LABELS[payload.type]}</p>
          <h2>{payload.title || "Untitled"}</h2>
        </div>
        <div className="row">
          <button
            type="button"
            className="ghost small"
            disabled={busy}
            onClick={() => save({ ...payload, favorite: !payload.favorite })}
            aria-pressed={payload.favorite}
          >
            {payload.favorite ? "★ Favorite" : "☆ Favorite"}
          </button>
          <Link className="button ghost small" to={`/items/${item.id}/edit`}>
            Edit
          </Link>
        </div>
      </header>

      {payload.archived ? <p className="notice">Archived. Your devices won't fill it.</p> : null}
      {expiry && expiry.level !== "later" ? (
        <p className={`notice ${expiry.level}`}>
          {expiry.level === "expired" ? "This expired on" : `${expiry.label}, on`} {expiry.date.toLocaleDateString(undefined, { dateStyle: "long" })}.
        </p>
      ) : null}

      <div className="values">
        {payload.type === "login" ? (
          <>
            <ValueRow label="Username" value={payload.username} onCopied={copied("login.copied")} />
            <ValueRow label="Password" value={payload.password} secret onCopied={copied("login.copied")} onRevealed={revealed} />
            {payload.totpSeed && totpSeedBytes(payload.totpSeed) ? (
              <TotpCode seed={totpSeedBytes(payload.totpSeed)!} onCopied={copied("totp.copied")} />
            ) : null}
            {payload.hosts.length > 0 ? (
              <div className="value-row">
                <span className="value-label">Websites</span>
                <ul className="value hosts">
                  {payload.hosts.map((rule) => (
                    <li key={`${rule.host}-${rule.match}`}>
                      {rule.host} <span className="hint">{rule.match === "domain" ? "and its subdomains" : "exactly"}</span>
                    </li>
                  ))}
                </ul>
                <span />
              </div>
            ) : null}
          </>
        ) : null}
        {payload.type === "api_key" ? (
          <>
            <ValueRow label="Service" value={payload.service} />
            <ValueRow label="Key ID" value={payload.keyId} />
            <ValueRow label="Secret" value={payload.secretValue} secret onCopied={copied("secret.copied")} onRevealed={revealed} />
            <ValueRow label="Endpoint" value={payload.endpoint} />
            <ValueRow label="Scopes" value={payload.scopes?.join(", ")} />
            <ValueRow label="Expires" value={expiresText} />
          </>
        ) : null}
        {payload.type === "certificate" ? (
          <>
            <ValueRow label="Common name" value={payload.commonName} />
            <ValueRow label="Domains" value={domains || undefined} />
            <ValueRow label="Expires" value={expiresText} />
            <ValueRow label="Certificate" value={payload.certificatePem} multiline />
            <ValueRow label="Chain" value={payload.chainPem} multiline />
            <ValueRow label="Private key" value={payload.privateKeyPem} secret multiline onCopied={copied("secret.copied")} onRevealed={revealed} />
            <ValueRow label="Passphrase" value={payload.passphrase} secret onCopied={copied("secret.copied")} onRevealed={revealed} />
          </>
        ) : null}
        {payload.type === "passkey" ? (
          <>
            <ValueRow label="Website" value={payload.rpId} />
            <ValueRow label="Account" value={payload.userName} />
            <ValueRow label="Display name" value={payload.userDisplayName} />
            <ValueRow label="Key type" value={passkeyKeyType(payload.algorithm)} />
            <div className="value-note stack">
              <WithHelp help="A passkey keeps the key type it was made with. To change it, create a new passkey at the website.">
                <p className="hint">Passkeys are made and used on your iPhone and Mac. The private key isn't shown here.</p>
              </WithHelp>
            </div>
          </>
        ) : null}
        <ValueRow label="Notes" value={payload.notes} multiline />
      </div>

      <ErrorText error={error} />
      <footer className="detail-footer">
        <span className="hint">
          Updated {formatDateTime(item.updatedAt)} · version {item.rowVersion}
        </span>
        <div className="row">
          <button type="button" className="ghost small" disabled={busy} onClick={() => save({ ...payload, archived: !payload.archived })}>
            {payload.archived ? "Restore" : "Archive"}
          </button>
          <button type="button" className="danger small" disabled={busy} onClick={remove}>
            Delete
          </button>
        </div>
      </footer>
    </article>
  );
}
