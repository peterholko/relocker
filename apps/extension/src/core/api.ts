export type Fetcher = (url: string, init: RequestInit) => Promise<Response>;

export class DeviceApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = "DeviceApiError";
  }
}

/** The server couldn't be reached at all: offline, DNS, TLS. */
export class OfflineError extends Error {
  constructor() {
    super("Relocker's server can't be reached.");
    this.name = "OfflineError";
  }
}

/**
 * An answer that says it's JSON and isn't: cut short, or garbled. The server was
 * reached, so this is never "offline", which would let a cached copy be used.
 */
export class GarbledAnswerError extends Error {
  constructor() {
    super("Relocker's server sent an answer that can't be read.");
    this.name = "GarbledAnswerError";
  }
}

/** A server that accepts the connection and never answers counts as offline after this long. */
export const REQUEST_TIMEOUT_MS = 15_000;

/**
 * One JSON call to the Relocker Worker. Never sends cookies
 * (`credentials: "omit"`), never follows redirects, never caches, and gives
 * up after REQUEST_TIMEOUT_MS.
 */
export async function apiCall<T>(
  fetcher: Fetcher,
  origin: string,
  method: string,
  path: string,
  options: { token?: string; body?: unknown; timeoutMs?: number } = {}
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.token) {
    headers.authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers["content-type"] = "application/json";
  }
  const init = {
    method,
    headers,
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(options.timeoutMs ?? REQUEST_TIMEOUT_MS),
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) })
  } as RequestInit;
  let response: Response;
  let text: string;
  try {
    response = await fetcher(`${origin}${path}`, init);
    // The connection can also drop, or time out, partway through the answer.
    text = await response.text();
  } catch {
    throw new OfflineError();
  }
  const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
  const mediaType = contentType.split(";")[0]?.trim() ?? "";
  let data: unknown = null;
  let parsedJson = false;
  if (text) {
    try {
      data = JSON.parse(text);
      parsedJson = true;
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    const error = (data as { error?: { code?: string; message?: string } } | null)?.error;
    // A vault kept to its own network refuses everyone outside it: the server itself says
    // NETWORK_NOT_ALLOWED, and a firewall in front of it (a Cloudflare rule, say) answers 403 with
    // a page of its own, which has none of the server's error codes. From here either is the same
    // as not reaching the vault: the cached copy carries on.
    if (response.status === 403 && (!error?.code || error.code === "NETWORK_NOT_ALLOWED")) {
      throw new OfflineError();
    }
    throw new DeviceApiError(response.status, error?.code ?? "HTTP_ERROR", error?.message ?? `The server answered ${response.status}.`);
  }
  // A 2xx response that isn't JSON (such as a captive portal HTML page or proxy interstitial)
  // means the vault server wasn't reached, not that the server sent malformed sync data.
  if (response.status !== 204) {
    const isJson = mediaType === "application/json" || mediaType.endsWith("+json");
    if (!isJson) throw new OfflineError();
    if (!parsedJson) throw new GarbledAnswerError();
  }
  return data as T;
}
