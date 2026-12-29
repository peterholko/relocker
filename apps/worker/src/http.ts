import { fromUtf8 } from "@relocker/crypto/encoding";
import type { Context } from "hono";

import type { AppType } from "./env.js";

export type AppContext = Context<AppType>;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly headers: Record<string, string> = {}
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export function errorResponse(error: ApiError): Response {
  return new Response(JSON.stringify({ error: { code: error.code, message: error.message } }), {
    status: error.status,
    headers: { "content-type": "application/json; charset=utf-8", ...error.headers }
  });
}

export const BODY_LIMITS = {
  auth: 4 * 1024,
  keyset: 16 * 1024,
  // A 256 KiB item, sealed and base64url-encoded, plus its envelope.
  item: 400 * 1024,
  // The longest sealed lease request is 47,184 characters (routes/lease-relay.ts), plus its envelope.
  leaseRelay: 48 * 1024,
  form: 4 * 1024
} as const;

/** Reads at most `limit` bytes of body, without trusting Content-Length. */
async function readBody(request: Request, limit: number): Promise<Uint8Array> {
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > limit) {
    throw new ApiError(413, "BODY_TOO_LARGE", "The request body is too large.");
  }
  if (!request.body) {
    return new Uint8Array(0);
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      throw new ApiError(413, "BODY_TOO_LARGE", "The request body is too large.");
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

export async function readJson(c: AppContext, limit: number): Promise<Record<string, unknown>> {
  if (!c.req.header("content-type")?.toLowerCase().startsWith("application/json")) {
    throw new ApiError(415, "JSON_REQUIRED", "Send the request body as application/json.");
  }
  const body = await readBody(c.req.raw, limit);
  let parsed: unknown;
  try {
    parsed = JSON.parse(fromUtf8(body));
  } catch {
    throw new ApiError(400, "INVALID_JSON", "The request body is not valid JSON.");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ApiError(400, "INVALID_JSON", "The request body must be a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

export async function readForm(c: AppContext, limit: number): Promise<URLSearchParams> {
  if (!c.req.header("content-type")?.toLowerCase().startsWith("application/x-www-form-urlencoded")) {
    throw new ApiError(415, "FORM_REQUIRED", "Expected a form submission.");
  }
  const body = await readBody(c.req.raw, limit);
  try {
    return new URLSearchParams(fromUtf8(body));
  } catch {
    throw new ApiError(400, "INVALID_FORM", "The form is not valid UTF-8.");
  }
}

/**
 * `require-trusted-types-for` refuses plain strings at the DOM's HTML and script sinks, but any
 * script could register a policy (a `default` one turns strings back on everywhere), so
 * `trusted-types 'none'` allows none: neither the web app nor the approval page makes one.
 * Images come from the server only; nothing it serves uses a `data:` image (QR codes are SVG
 * elements).
 */
const BASE_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "manifest-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'"
];

/**
 * `form-action` also governs the redirect that follows a form submission, so
 * the device-approval form must be allowed to land on registered callbacks.
 *
 * A page with a form gets `Referrer-Policy: same-origin` instead of
 * `no-referrer`: under `no-referrer` a browser sends `Origin: null` with a
 * form POST (Fetch spec, "append a request Origin header"), and the origin
 * check would refuse the approval. `same-origin` still sends nothing to
 * other sites.
 */
export function securityHeaders(
  headers: Headers,
  options: { production: boolean; formActionSources: string[]; hasForm?: boolean }
): void {
  headers.set(
    "Content-Security-Policy",
    [...BASE_CSP, `form-action ${["'self'", ...options.formActionSources].join(" ")}`].join("; ")
  );
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", options.hasForm ? "same-origin" : "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=(self)"
  );
  if (options.production) {
    headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  }
}
