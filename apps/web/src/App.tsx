import { useEffect, useRef, type MouseEvent, type ReactNode } from "react";
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate, useParams } from "react-router-dom";

import { Spinner } from "./components/common.js";
import { safeNext } from "./lib/browser.js";
import { confirmLeave } from "./lib/unsaved.js";
import { VaultProvider, useSnapshot, useVault } from "./lib/vault-context.js";
import { AuditPage, DevicesPage, SettingsPage } from "./pages/AccountPages.js";
import { LoginPage, ReauthPage, RecoverPage, UnlockPage } from "./pages/AuthPages.js";
import { BackupPage } from "./pages/BackupPage.js";
import { GeneratorPage } from "./pages/GeneratorPage.js";
import { ItemEditor } from "./pages/ItemEditor.js";
import { SetupPage } from "./pages/SetupPage.js";
import { VaultPage } from "./pages/VaultPage.js";

export function App() {
  return (
    <VaultProvider>
      <Shell />
    </VaultProvider>
  );
}

const ENTRY_ROUTES = new Set(["/setup", "/login", "/unlock", "/recover"]);

/** Sends each visit to the one screen its state allows: setup, sign-in, unlock or the vault. */
function Shell() {
  const { session } = useVault();
  const snapshot = useSnapshot();
  const location = useLocation();
  const path = location.pathname;
  const next = encodeURIComponent(`${path}${location.search}`);
  // What follows the # never reaches the server, and must not on the way through here either: it
  // is carried along beside `next`, never in it (the site a new login is for, see ItemEditor).
  const hash = location.hash;

  if (!session) {
    return (
      <main className="narrow center">
        <Spinner label="Opening your vault" />
      </main>
    );
  }
  if (!session.configured) {
    return path === "/setup" ? <SetupPage /> : <Navigate to="/setup" replace />;
  }
  if (path === "/recover" && !(session.authenticated && snapshot.status === "unlocked")) {
    return <RecoverPage />;
  }
  if (!session.authenticated) {
    return path === "/login" ? <LoginPage /> : <Navigate to={ENTRY_ROUTES.has(path) ? "/login" : `/login?next=${next}${hash}`} replace />;
  }
  if (path === "/reauth") {
    return <ReauthPage />;
  }
  if (snapshot.status === "locked") {
    return path === "/unlock" ? <UnlockPage /> : <Navigate to={ENTRY_ROUTES.has(path) ? "/unlock" : `/unlock?next=${next}${hash}`} replace />;
  }
  if (ENTRY_ROUTES.has(path)) {
    // Unlocked on an entry page: on to where `?next=` asked. The page's own navigation does the
    // same, but this one runs first, and would otherwise always land on the vault. A server page
    // (the device approval) is a full page load the entry page has already started.
    const next = safeNext(new URLSearchParams(location.search).get("next"));
    return <Navigate to={next.serverRoute ? "/" : `${next.path}${hash}`} replace />;
  }
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<VaultPage />} />
        <Route path="/items/:id" element={<VaultPage />} />
        <Route path="/items/:id/edit" element={<KeyedEditor />} />
        <Route path="/new/:type" element={<KeyedEditor />} />
        <Route path="/generator" element={<GeneratorPage />} />
        <Route path="/devices" element={<DevicesPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/activity" element={<AuditPage />} />
        <Route path="/backup" element={<BackupPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}

/** A fresh editor per item, so switching items never carries a half-edited draft across. */
function KeyedEditor() {
  const { id, type } = useParams();
  return <ItemEditor key={id ?? `new-${type}`} />;
}

const RESYNC_AFTER_MS = 30_000;

/** The top bar's links leave the page: ask first if an editor has unsaved changes. */
function guardLinks(event: MouseEvent): void {
  if ((event.target as HTMLElement).closest("a") && !confirmLeave()) {
    event.preventDefault();
    event.stopPropagation();
  }
}

function Layout({ children }: { children: ReactNode }) {
  const { client, lock, signOut } = useVault();
  const snapshot = useSnapshot();
  const navigate = useNavigate();
  const lastSync = useRef(Date.now());

  // Pick up changes from other devices when the owner comes back to the tab.
  useEffect(() => {
    const onFocus = () => {
      if (client.getSnapshot().status === "unlocked" && Date.now() - lastSync.current > RESYNC_AFTER_MS) {
        lastSync.current = Date.now();
        client.sync().catch(() => undefined);
      }
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [client]);

  const warnings = snapshot.status === "unlocked" ? [...new Set(snapshot.warnings)] : [];

  return (
    <div className="app">
      <header className="topbar no-print" onClickCapture={guardLinks}>
        <NavLink to="/" className="brand" end>
          <img src="/favicon.svg" alt="" width={26} height={26} />
          Relocker
        </NavLink>
        <nav className="nav">
          <NavLink to="/" end>
            Vault
          </NavLink>
          <NavLink to="/generator">Generator</NavLink>
          <NavLink to="/devices">Devices</NavLink>
          <NavLink to="/activity">Activity</NavLink>
          <NavLink to="/settings">Settings</NavLink>
        </nav>
        <div className="row">
          <button type="button" className="ghost small" onClick={() => confirmLeave() && lock()}>
            Lock
          </button>
          <button
            type="button"
            className="ghost small"
            onClick={async () => {
              if (!confirmLeave()) return;
              // On failure the vault is locked here all the same, and the unlock page says the session is still signed in.
              if (await signOut()) navigate("/login", { replace: true });
            }}
          >
            Sign out
          </button>
        </div>
      </header>
      {warnings.length > 0 ? (
        <div className="warnings no-print" role="alert">
          {warnings.map((warning) => (
            <p key={warning}>{warning}</p>
          ))}
        </div>
      ) : null}
      {children}
    </div>
  );
}
