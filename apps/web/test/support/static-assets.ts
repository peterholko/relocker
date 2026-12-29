import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import { readFile, realpath, stat } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";

/** What the server asks of its assets binding. */
export interface StaticAssets {
  fetch(request: Request): Promise<Response>;
}

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".webmanifest": "application/manifest+json",
  ".woff2": "font/woff2"
};

/** The file a request path names inside the folder, or null if it names anything outside it. */
function fileFor(root: string, pathname: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0") || decoded.includes("\\")) {
    return null;
  }
  const file = resolve(root, `.${decoded.startsWith("/") ? decoded : `/${decoded}`}`);
  return file === root || file.startsWith(root + sep) ? file : null;
}

async function isFileInside(root: string, path: string): Promise<boolean> {
  try {
    if (!(await stat(path)).isFile()) {
      return false;
    }
    const actual = await realpath(path);
    return actual.startsWith(root + sep);
  } catch {
    return false;
  }
}

/**
 * For tests only: serves the built web app from a folder, the way the Worker's assets binding does: a file when
 * the path names one, and otherwise `index.html`, because the web app routes pages itself. A
 * path that looks like a file (it has an extension) and isn't there is a plain 404, so a stale
 * script URL never gets a page of HTML.
 *
 * The server adds the security headers and the cache rule for pages; this adds only what a file
 * server owes: its type, a validator, and long caching for Vite's content-hashed assets.
 */
export function staticAssets(folder: string): StaticAssets {
  const root = realpathSync(resolve(folder));
  return {
    async fetch(request: Request): Promise<Response> {
      const { pathname } = new URL(request.url);
      const named = fileFor(root, pathname);
      let file: string | null = null;
      if (named && (await isFileInside(root, named))) {
        file = named;
      } else if (named && extname(pathname) === "" && (await isFileInside(root, resolve(root, "index.html")))) {
        file = resolve(root, "index.html");
      }
      if (!file) {
        return new Response("Not found.", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
      }

      const body = await readFile(file);
      const etag = `"${createHash("sha256").update(body).digest("base64url").slice(0, 27)}"`;
      const headers = new Headers({
        "content-type": TYPES[extname(file).toLowerCase()] ?? "application/octet-stream",
        etag,
        "cache-control": pathname.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache"
      });
      if (request.headers.get("if-none-match") === etag) {
        return new Response(null, { status: 304, headers });
      }
      headers.set("content-length", String(body.byteLength));
      return new Response(request.method === "HEAD" ? null : new Uint8Array(body), { status: 200, headers });
    }
  };
}
