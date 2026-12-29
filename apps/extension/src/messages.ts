import type { LoginSummary, VaultStatus } from "./core/vault.js";

/** What the popup asks the service worker. Only extension pages may send these. */
export type Request =
  | { type: "status" }
  | { type: "dismiss-notice" }
  | { type: "link" }
  | { type: "forget" }
  | { type: "unlock"; masterPassword: string; secretKey?: string }
  | { type: "lock" }
  | { type: "sync" }
  | { type: "page"; tabId: number }
  | { type: "logins" }
  /** `allowDestinations` are the other websites the owner agreed the page's form may send to. */
  | { type: "fill"; itemId: string; tabId: number; documentId: string; token: string; allowInsecure: boolean; allowOffline?: boolean; allowDestinations?: string[] }
  | { type: "secret"; itemId: string; field: "username" | "password" | "totp"; allowOffline?: boolean }
  /** `copy` is the one `secret` gave with a password or code. A username has none. */
  | { type: "copied"; itemId: string; field: "username" | "password" | "totp"; copy?: string }
  /** Asked before a generated password is written to the clipboard: it arms the clearing. */
  | { type: "copy-generated" }
  | { type: "copied-generated"; copy: string }
  /** The browser refused the write, so there's nothing to clear. */
  | { type: "copy-refused"; copy: string }
  | { type: "fill-code"; itemId: string; tabId: number; documentId: string; token: string; allowInsecure: boolean; allowOffline?: boolean; allowDestinations?: string[] }
  | { type: "fill-generated"; value: string; tabId: number; documentId: string; token: string; allowInsecure: boolean; allowDestinations?: string[] }
  | { type: "generated"; value: string }
  | { type: "generated-history" }
  | { type: "open"; path: "/" | "/new/login"; host?: string };

/** The page the popup was opened on, as the worker checked it. */
export interface PageContext {
  tabId: number;
  documentId: string;
  /** The mark the probe left in that document: a fill goes only where it finds it again. */
  token: string;
  origin: string;
  host: string;
  secure: boolean;
  /** False on a non-default port: quick fill then leaves the choice to the popup. */
  defaultPort: boolean;
  matches: LoginSummary[];
}

export interface Responses {
  status: VaultStatus & { origin: string };
  "dismiss-notice": null;
  link: null;
  forget: null;
  unlock: null;
  lock: null;
  sync: null;
  page: PageContext | null;
  logins: LoginSummary[];
  fill: { usernameFilled: boolean; passwordFilled: boolean };
  /** `copy` names the copy whose clearing is already armed: set for a password or code. */
  secret: { value: string; secondsLeft?: number; copy?: string };
  copied: null;
  "fill-code": { filled: number };
  "fill-generated": { filled: number };
  generated: null;
  "generated-history": { value: string; at: string }[];
  "copy-generated": { copy: string };
  "copied-generated": null;
  "copy-refused": null;
  open: null;
}

export type Reply<T> = { ok: true; value: T } | { ok: false; error: string; code?: string; destinations?: string[] };

/** Sent by the worker to the offscreen document only. */
export interface OffscreenMessage {
  target: "offscreen";
  type: "clear-clipboard";
}
