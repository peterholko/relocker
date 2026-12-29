/**
 * The QR payload the iPhone app scans to link without signing in (Devices, Show a link code): the
 * server's origin, a one-time code with its PKCE verifier, and optionally the Secret Key. The Swift
 * side reads it with LinkCode.parse (apps/apple/RelockerKit/Sources/RelockerCore/API.swift); both
 * are checked against the same example.
 */
export const LINK_CODE_PREFIX = "relocker-link:1?";

export function linkPayload(origin: string, code: string, verifier: string, secretKey: string | null): string {
  const params = new URLSearchParams({ o: origin, c: code, v: verifier });
  if (secretKey) params.set("k", secretKey);
  return `${LINK_CODE_PREFIX}${params}`;
}
