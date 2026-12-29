import type { DeviceClientType, Env } from "./env.js";

const CHROME_EXTENSION_ID = /^[a-p]{32}$/u;
const BASE64URL_43 = /^[A-Za-z0-9_-]{43}$/u;
const STATE = /^[A-Za-z0-9_-]{43,128}$/u;
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/u;
const DEVICE_TOKEN = /^rlkd_[A-Za-z0-9_-]{43}$/u;

export const APPROVAL_TTL_MINUTES = 5;
export const CODE_TTL_MINUTES = 5;

/** The clients that can link by scanning a code the web app shows: the ones with a camera. */
export const SCAN_LINK_CLIENTS = ["ios"] as const satisfies readonly Exclude<DeviceClientType, "agent">[];

export const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/u;

export type ScanLinking = "on" | "no-secret-key" | "off";

/** The deployment's choice about linking by scanning. Unset means on; a value it doesn't know means off. */
export function scanLinking(env: Pick<Env, "SCAN_LINKING">): ScanLinking {
  const value = (env.SCAN_LINKING ?? "on").trim().toLowerCase();
  return value === "on" || value === "no-secret-key" ? value : "off";
}

export interface AuthorizationRequest {
  client: DeviceClientType;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  label: string;
}

export interface TokenExchange {
  client: DeviceClientType;
  code: string;
  redirectUri: string;
  codeVerifier: string;
  /**
   * The agent's previous device token when re-linking, so that device is
   * revoked. A token, not an ID: only the Mac that held it can name it.
   */
  previousDeviceToken: string | null;
}

type Parsed<T> = { ok: true; value: T } | { ok: false; error: string };

/** Whether this server works with the optional Mac service. Off unless the deployment says `on`. */
export function macServiceEnabled(env: Pick<Env, "MAC_SERVICE">): boolean {
  return (env.MAC_SERVICE ?? "").trim().toLowerCase() === "on";
}

function deviceClient(value: unknown): DeviceClientType | null {
  return value === "chrome" || value === "ios" || value === "macos" || value === "agent" ? value : null;
}

/**
 * The Mac service links through a loopback redirect (RFC 8252 §7.3): any port
 * on 127.0.0.1, path /callback. Only the `agent` client may use it.
 */
const AGENT_LOOPBACK = /^http:\/\/127\.0\.0\.1:(\d{4,5})\/callback$/u;

function isAgentLoopback(redirectUri: string): boolean {
  const match = AGENT_LOOPBACK.exec(redirectUri);
  const port = match ? Number(match[1]) : 0;
  return port >= 1024 && port <= 65535;
}

/** Whether `redirectUri` is allowed for `client`: exact registered URIs, or the agent's loopback. */
export function isRegisteredRedirect(env: Env, client: DeviceClientType, redirectUri: string): boolean {
  if (client === "agent") {
    // With the Mac service off, nothing is registered for it, as for an extension with no ID set.
    return macServiceEnabled(env) && isAgentLoopback(redirectUri);
  }
  return registeredRedirectUris(env, client).includes(redirectUri);
}

export function chromeExtensionIds(env: Pick<Env, "CHROME_EXTENSION_IDS">): string[] {
  return [
    ...new Set(
      (env.CHROME_EXTENSION_IDS ?? "")
        .split(",")
        .map((value) => value.trim().toLowerCase())
        .filter((value) => CHROME_EXTENSION_ID.test(value))
    )
  ];
}

/** Exact redirect URIs each client may use. Anything else is refused. */
export function registeredRedirectUris(env: Env, client: Exclude<DeviceClientType, "agent">): string[] {
  if (client === "chrome") {
    return chromeExtensionIds(env).map((id) => `https://${id}.chromiumapp.org/`);
  }
  const callback = new URL(`/auth/${client}/callback`, env.APP_ORIGIN);
  return callback.protocol === "https:" ? [callback.toString()] : [];
}

export function sanitizeLabel(value: string | null, client: DeviceClientType): string {
  const fallback = { chrome: "Chrome", ios: "iPhone", macos: "Mac", agent: "Mac service" }[client];
  const cleaned = (value ?? "")
    .replace(/[\p{Cc}\p{Cf}]/gu, " ")
    .replace(/\s+/gu, " ")
    .trim();
  return [...(cleaned || fallback)].slice(0, 60).join("");
}

function single(params: URLSearchParams, name: string): string | null {
  const values = params.getAll(name);
  return values.length === 1 && values[0] ? values[0] : null;
}

export function parseAuthorizationRequest(url: URL, env: Env): Parsed<AuthorizationRequest> {
  const params = url.searchParams;
  const client = deviceClient(single(params, "client"));
  const redirectUri = single(params, "redirect_uri");
  const state = single(params, "state");
  const codeChallenge = single(params, "code_challenge");
  const labels = params.getAll("label");
  if (!client) {
    return { ok: false, error: "client must be chrome, ios, macos or agent." };
  }
  if (client === "agent" && !macServiceEnabled(env)) {
    return { ok: false, error: "The Mac service is turned off on this server. Set MAC_SERVICE to on to use it." };
  }
  if (!redirectUri || !isRegisteredRedirect(env, client, redirectUri)) {
    return { ok: false, error: "redirect_uri is not registered for this client." };
  }
  if (single(params, "response_type") !== "code") {
    return { ok: false, error: "response_type must be code." };
  }
  if (!state || !STATE.test(state)) {
    return { ok: false, error: "state must be 43 to 128 base64url characters." };
  }
  if (single(params, "code_challenge_method") !== "S256" || !codeChallenge || !BASE64URL_43.test(codeChallenge)) {
    return { ok: false, error: "A PKCE S256 code_challenge is required." };
  }
  if (labels.length > 1) {
    return { ok: false, error: "label may appear once." };
  }
  return {
    ok: true,
    value: { client, redirectUri, state, codeChallenge, label: sanitizeLabel(labels[0] ?? null, client) }
  };
}

export function parseTokenExchange(body: Record<string, unknown>, env: Env): Parsed<TokenExchange> {
  const client = deviceClient(body.client);
  const { code, redirect_uri: redirectUri, code_verifier: codeVerifier, previous_device_token: previous } = body;
  if (
    !client ||
    typeof code !== "string" ||
    !BASE64URL_43.test(code) ||
    typeof redirectUri !== "string" ||
    !isRegisteredRedirect(env, client, redirectUri) ||
    typeof codeVerifier !== "string" ||
    !PKCE_VERIFIER.test(codeVerifier) ||
    (previous !== undefined && (client !== "agent" || typeof previous !== "string" || !DEVICE_TOKEN.test(previous)))
  ) {
    return { ok: false, error: "The token request is malformed." };
  }
  return {
    ok: true,
    value: { client, code, redirectUri, codeVerifier, previousDeviceToken: typeof previous === "string" ? previous : null }
  };
}

export function redirectWith(redirectUri: string, params: Record<string, string>): string {
  const url = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, value);
  }
  return url.toString();
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

const CLIENT_NAMES: Record<DeviceClientType, string> = {
  chrome: "the Chrome extension",
  ios: "the iPhone app",
  macos: "the Mac app",
  agent: "the Relocker Mac service"
};

/** What each kind of device will receive, said plainly on the approval page. */
const CLIENT_RECEIVES: Record<DeviceClientType, string> = {
  chrome: "It gets only your logins.",
  ios: "It gets only your logins and passkeys.",
  macos: "It gets only your logins and passkeys.",
  agent: "It gets only the agent collection (SSH keys and GitHub App credentials), not your logins or passkeys."
};

export function renderApprovalPage(request: AuthorizationRequest, requestToken: string): string {
  const destination = new URL(request.redirectUri).host;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Link a device</title>
<link rel="stylesheet" href="/approve.css">
</head>
<body>
<main>
<h1>Link ${escapeHtml(CLIENT_NAMES[request.client])}?</h1>
<p><strong>${escapeHtml(request.label)}</strong> is asking to sync your vault. ${escapeHtml(CLIENT_RECEIVES[request.client])}</p>
<details><summary>Help</summary><p>What it gets is encrypted, and is unlocked only on the device.</p></details>
<p>After you approve, you return to <code>${escapeHtml(destination)}</code>. If you didn't start this, deny it.</p>
<form method="post" action="/api/auth/authorize" class="actions">
<input type="hidden" name="request_token" value="${escapeHtml(requestToken)}">
<button type="submit" name="decision" value="approve" class="primary">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>
</main>
</body>
</html>`;
}

export function renderMessagePage(title: string, message: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/approve.css">
</head>
<body>
<main>
<h1>${escapeHtml(title)}</h1>
<p>${escapeHtml(message)}</p>
</main>
</body>
</html>`;
}
