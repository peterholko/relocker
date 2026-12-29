export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly retryAfterSeconds: number | null = null
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export type Fetcher = (url: string, init: RequestInit) => Promise<Response>;

const browserFetch: Fetcher = (url, init) => fetch(url, init);

/** Same-origin JSON calls to the Worker. The session cookie travels on its own. */
export class Api {
  /** Called when the server says the session is gone, so the app can lock and sign in again. */
  onAuthRequired: (() => void) | null = null;

  constructor(
    private readonly fetcher: Fetcher = browserFetch,
    private readonly base = ""
  ) {}

  /** `keepalive` lets a request outlive the page, for one sent as the page goes away. */
  async request<T>(method: string, path: string, body?: unknown, options: { keepalive?: boolean } = {}): Promise<T> {
    // Credentials stay at fetch's default, "same-origin": the cookie goes only to this origin.
    // The cast is for the Worker typings the tests compile against, which lack `cache`.
    const init = {
      method,
      cache: "no-store",
      redirect: "error",
      headers: body === undefined ? {} : { "content-type": "application/json" },
      ...(options.keepalive ? { keepalive: true } : {})
    } as RequestInit;
    if (body !== undefined) {
      init.body = JSON.stringify(body);
    }
    const response = await this.fetcher(`${this.base}${path}`, init);
    const text = await response.text();
    let data: unknown = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    if (!response.ok) {
      const error = (data as { error?: { code?: string; message?: string } } | null)?.error;
      const retryAfter = Number(response.headers.get("retry-after"));
      if (response.status === 401 && error?.code === "AUTH_REQUIRED") {
        this.onAuthRequired?.();
      }
      throw new ApiError(
        response.status,
        error?.code ?? "HTTP_ERROR",
        error?.message ?? `The vault answered ${response.status}.`,
        Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : null
      );
    }
    return data as T;
  }

  get<T>(path: string): Promise<T> {
    return this.request<T>("GET", path);
  }

  post<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("POST", path, body ?? {});
  }

  put<T>(path: string, body: unknown): Promise<T> {
    return this.request<T>("PUT", path, body);
  }

  delete<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("DELETE", path, body);
  }
}

export function isApiError(error: unknown, code?: string): error is ApiError {
  return error instanceof ApiError && (code === undefined || error.code === code);
}
