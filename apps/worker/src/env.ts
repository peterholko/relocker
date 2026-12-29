import type { Database } from "./store.js";

export interface Env {
  /** The D1 binding, as the calls store.ts lists. */
  DB: Database;
  /** The built web app (apps/web/dist), through the assets binding. Absent in API-only tests. */
  ASSETS?: Fetcher;
  /**
   * When set, the only networks the server answers: comma-separated addresses or CIDR ranges,
   * IPv4 or IPv6. Everything else gets 403 before any other code runs. Unset means everywhere.
   */
  ALLOWED_NETWORKS?: string;
  APP_ENV: string;
  /** The exact origin the web app is served from, e.g. https://vault.example.com. */
  APP_ORIGIN: string;
  /** Comma-separated 32-letter extension IDs allowed to link. */
  CHROME_EXTENSION_IDS?: string;
  /** Comma-separated `TEAMID.bundle.id` of the iPhone and Mac apps, for the app-site-association file. */
  APPLE_APP_IDS?: string;
  /**
   * Linking an iPhone by scanning a QR code from the Devices page: `on` (the default), `no-secret-key`
   * (the code never carries the Secret Key), or `off`. Anything else counts as `off`.
   */
  SCAN_LINKING?: string;
  /**
   * The Mac service (SSH keys and agent leases) is an optional part of Relocker. `on` lets it
   * link to this server and sync its `agent` collection. Anything else, and unset, means it
   * can't: no such device links, and one linked earlier is refused until this is `on` again.
   */
  MAC_SERVICE?: string;
  /** 32 random bytes, standard base64. Encrypts TOTP seeds and keys throttle buckets. */
  SERVER_KEY_B64: string;
  /** Present only while the account is being set up. */
  SETUP_TOKEN?: string;
  /** Present only during a break-glass TOTP recovery. */
  RECOVERY_TOKEN?: string;
}

export type ClientType = "web" | "chrome" | "ios" | "macos" | "agent";
export type DeviceClientType = Exclude<ClientType, "web">;

export interface AuthContext {
  accountId: string;
  actorType: "web_session" | "device";
  actorId: string;
  clientType: ClientType;
  /** Web sessions only: when a TOTP code was last verified on this session. */
  totpVerifiedAt: string | null;
}

export interface AppVariables {
  auth: AuthContext | null;
  /** Why an Authorization header didn't resolve to a live device, or false when it did (or wasn't sent). */
  invalidBearer: false | "malformed" | "unknown" | "expired" | "revoked" | "service-off";
  /** Exact origins the device-approval form may redirect to, set per request. */
  formActionOrigins?: string[];
}

export type AppType = { Bindings: Env; Variables: AppVariables };

export function isProduction(env: Env): boolean {
  return env.APP_ENV === "production";
}

export function appOrigin(env: Env): string {
  return new URL(env.APP_ORIGIN).origin;
}
