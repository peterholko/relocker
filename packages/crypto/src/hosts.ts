import { KNOWN_SHARED_SUFFIXES, PUBLIC_SUFFIX_RULES } from "./public-suffix-data.js";

const exact = new Set<string>();
const wildcard = new Set<string>();
const exception = new Set<string>();
const delegatedAncestors = new Set<string>();
const knownShared = new Set(KNOWN_SHARED_SUFFIXES);
for (const rule of PUBLIC_SUFFIX_RULES.split("\n")) {
  if (rule.startsWith("!.")) throw new Error("Invalid Public Suffix List exception.");
  const domain = rule.startsWith("!") ? rule.slice(1) : rule.startsWith("*.") ? rule.slice(2) : rule;
  if (rule.startsWith("!")) exception.add(domain);
  else if (rule.startsWith("*.")) wildcard.add(domain);
  else exact.add(domain);
  const labels = domain.split(".");
  for (let index = 1; index < labels.length; index += 1) {
    delegatedAncestors.add(labels.slice(index).join("."));
  }
}

/** A canonical DNS hostname, suitable for comparing a saved rule with a page. */
export function canonicalHost(input: string): string | null {
  const text = input.trim().replace(/\.$/u, "");
  if (!text || /[\s/@:#?\\%]/u.test(text)) return null;
  let host: string;
  try {
    const url = new URL(`https://${text}/`);
    host = url.hostname;
  } catch {
    return null;
  }
  if (host.length > 253 || host !== host.toLowerCase() || host.includes("..")) return null;
  const labels = host.split(".");
  if (!labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label))) return null;
  return host;
}

/**
 * True when a hostname is itself a public suffix. ICANN and PRIVATE rules,
 * wildcard rules, exception rules, and the prevailing one-label rule all apply.
 * Invalid hosts fail closed.
 */
export function isPublicSuffix(input: string): boolean {
  const host = canonicalHost(input);
  if (!host) return true;
  const labels = host.split(".");
  let matched = 1; // The prevailing "*" rule.
  let exceptionLength = 0;
  for (let index = 0; index < labels.length; index += 1) {
    const suffix = labels.slice(index).join(".");
    const length = labels.length - index;
    if (exact.has(suffix)) matched = Math.max(matched, length);
    if (exception.has(suffix)) exceptionLength = Math.max(exceptionLength, length);
    if (index > 0 && wildcard.has(suffix)) matched = Math.max(matched, length + 1);
  }
  const suffixLength = exceptionLength ? exceptionLength - 1 : matched;
  return labels.length === suffixLength;
}

/** Whether a domain rule can safely extend to subdomains of this host. */
export function isSafeDomainRule(input: string): boolean {
  const host = canonicalHost(input);
  if (!host || host.split(".").length < 2 || isPublicSuffix(host)) return false;
  // A wildcard's base may not itself match as a public suffix, yet its direct
  // children are different registrations and must never share one login rule.
  if (wildcard.has(host) || delegatedAncestors.has(host) || knownShared.has(host)) return false;
  // IP addresses do not have registrable subdomains.
  if (/^\d+(?:\.\d+){3}$/u.test(host)) return false;
  return true;
}
