import type { HostRule } from "@relocker/crypto";
import { canonicalHost, isSafeDomainRule } from "@relocker/crypto/hosts";

export interface PageAddress {
  origin: string;
  host: string;
  /** False for plain HTTP, where filling needs a confirmation. */
  secure: boolean;
  /** Host rules name no port, so a page on another port is a different service the owner should choose for. */
  defaultPort: boolean;
}

/** The page a tab shows, if it is an ordinary web page Relocker may fill. */
export function pageAddress(url: string | undefined): PageAddress | null {
  if (!url) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return null;
  }
  const host = canonicalHost(parsed.hostname) ?? (parsed.hostname.startsWith("[") ? parsed.hostname.toLowerCase() : null);
  if (!host || parsed.username || parsed.password) {
    return null;
  }
  return { origin: parsed.origin, host, secure: parsed.protocol === "https:", defaultPort: parsed.port === "" };
}

/**
 * How a login's hosts match a page host: `exact` (the same hostname),
 * `domain` (the host or one of its subdomains), or null. `www` is a distinct
 * hostname: it may be delegated to someone who does not control the parent.
 * Exact wins. A `domain`
 * rule on a public suffix or a parent of delegated tenant sites matches nothing.
 */
export function matchHosts(pageHost: string, rules: readonly HostRule[]): "exact" | "domain" | null {
  let best: "exact" | "domain" | null = null;
  const normalizedPage = canonicalHost(pageHost) ?? (pageHost.startsWith("[") ? pageHost.toLowerCase() : null);
  if (!normalizedPage) return null;
  for (const rule of rules) {
    const host = canonicalHost(rule.host) ?? (rule.match === "exact" && rule.host.startsWith("[") ? rule.host.toLowerCase() : null);
    if (!host || (rule.match === "domain" && !isSafeDomainRule(host))) {
      continue;
    }
    if (normalizedPage === host) {
      return "exact";
    }
    if (rule.match === "domain" && normalizedPage.endsWith(`.${host}`)) {
      best = "domain";
    }
  }
  return best;
}

/**
 * The website a host belongs to: its registrable domain (`example.co.uk` for
 * `login.example.co.uk`), or the host itself when no parent is one owner's
 * alone (an IP address, localhost, a tenant of a shared domain).
 */
export function siteOf(host: string): string {
  const labels = host.split(".");
  for (let index = labels.length - 1; index > 0; index -= 1) {
    const parent = labels.slice(index).join(".");
    if (isSafeDomainRule(parent)) return parent;
  }
  return host;
}

/**
 * Where a form on this page may send what Relocker fills without asking: the
 * page's own website, and the ones the login is saved for. As the page functions
 * read them: a hostname, or `.example.com` for the subdomains of one.
 */
export function ownDestinations(pageHost: string, rules: readonly HostRule[] = []): string[] {
  const site = siteOf(pageHost);
  const allowed = [pageHost, ...(isSafeDomainRule(site) ? [site, `.${site}`] : [])];
  for (const rule of rules) {
    const host = canonicalHost(rule.host);
    if (!host || (rule.match === "domain" && !isSafeDomainRule(host))) continue;
    allowed.push(host, ...(rule.match === "domain" ? [`.${host}`] : []));
  }
  return [...new Set(allowed)];
}

/**
 * Whether the owner can be asked about these other websites: a few, each by its whole name. More
 * names than that would hide one among them, and a name that starts with a dot would stand for
 * every host under it (`ownDestinations`), not the one shown.
 */
export function canAskAbout(destinations: readonly string[]): boolean {
  return destinations.length > 0 && destinations.length <= 3 && destinations.every((host) => host !== "" && !host.startsWith("."));
}

/**
 * The login right-click "Fill with Relocker" may fill without asking, or null to open the popup.
 * Only when nothing is left to choose: HTTPS on the default port, and exactly one login, saved for
 * this very host. A `domain` match may be a subdomain someone else runs, so the owner sees the host first.
 */
export function quickFillLogin(page: {
  secure: boolean;
  defaultPort: boolean;
  matches: readonly { id: string; match?: "exact" | "domain" | undefined }[];
}): string | null {
  const [only, ...others] = page.matches;
  return page.secure && page.defaultPort && only && others.length === 0 && only.match === "exact" ? only.id : null;
}
