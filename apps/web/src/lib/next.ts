// Where a page goes on to after signing in (`?next=`). Kept apart from the browser helpers, with
// the origin passed in, so it can be checked without a browser.

/**
 * Pages that are never a place to go on to. Each is a step on the way in, and /reauth is shown
 * whatever the lock state: a crafted `/unlock?next=/reauth` would leave an unlocked vault behind
 * a code prompt. One that carries its own `next` is passed over to that, once: signing in on the
 * way to /reauth already took a fresh code.
 */
const NOT_A_DESTINATION = new Set(["/login", "/unlock", "/recover", "/setup", "/reauth"]);

/**
 * Only this origin's app routes, plus the one server page that sends people to sign in: the
 * device approval page, which the caller opens as a full page load.
 */
export function nextFor(origin: string, next: string | null, depth = 0): { path: string; serverRoute: boolean } {
  const fallback = { path: "/", serverRoute: false };
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.includes("\\")) {
    return fallback;
  }
  let url: URL;
  try {
    url = new URL(next, origin);
  } catch {
    return fallback;
  }
  // `/.//evil.example` and the like normalize to a `//` path, which a router could read as another host.
  if (url.origin !== origin || url.pathname.startsWith("//")) {
    return fallback;
  }
  if (url.pathname.startsWith("/api/")) {
    return url.pathname === "/api/auth/authorize"
      ? { path: `${url.pathname}${url.search}`, serverRoute: true }
      : fallback;
  }
  if (NOT_A_DESTINATION.has(url.pathname.toLowerCase().replace(/\/+$/u, ""))) {
    const inner = url.searchParams.get("next");
    return inner && depth === 0 ? nextFor(origin, inner, 1) : fallback;
  }
  return { path: `${url.pathname}${url.search}`, serverRoute: false };
}
