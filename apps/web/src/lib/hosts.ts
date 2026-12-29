import { isSafeDomainRule } from "@relocker/crypto/hosts";

/** A broad rule on a public suffix would offer a login to unrelated sites. */
export function isSharedSuffix(host: string): boolean {
  return !isSafeDomainRule(host);
}
