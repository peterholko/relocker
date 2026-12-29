import { isRelockerCryptoError } from "@relocker/crypto";

import { isApiError } from "./api.js";

/**
 * Said with "That is not a valid Secret Key". The key's own characters are
 * ASCII, and a key is refused if it holds anything else: a copy from a document or web page can
 * carry a non-breaking space or a typographic hyphen that looks like the real thing.
 */
export const PRINTED_KEY_HINT =
  "If you pasted it, type it instead: copied text can carry look-alike characters.";

/** Parses a Secret Key the owner typed or pasted, adding the hint when it's refused. */
export async function parseKeyText<T>(parse: (text: string) => Promise<T>, text: string): Promise<T> {
  try {
    return await parse(text);
  } catch (error) {
    if (isRelockerCryptoError(error, "invalid_format")) {
      throw new Error(`${error.message} ${PRINTED_KEY_HINT}`);
    }
    throw error;
  }
}

/** Plain-language text for any error the app can hit. */
export function describeError(error: unknown): string {
  if (isApiError(error)) {
    switch (error.code) {
      case "INVALID_CREDENTIALS":
        return "The master password, Secret Key or code is wrong.";
      case "TOTP_LOCKED":
      case "TOO_MANY_ATTEMPTS": {
        const minutes = error.retryAfterSeconds ? Math.ceil(error.retryAfterSeconds / 60) : null;
        return `Too many wrong attempts. Try again${minutes ? ` in ${minutes} minute${minutes === 1 ? "" : "s"}` : " later"}.`;
      }
      case "INVALID_TOTP_CODE":
        return "That code didn't work. Wait for the next one and try again.";
      case "VERSION_CONFLICT":
        return "This item changed on another device, so your change wasn't saved. Look at the latest version and make it again.";
      case "FRESH_TOTP_REQUIRED":
        return "This needs a current authenticator code.";
      case "BACKUP_TOO_LARGE":
        return "This vault is too large for one encrypted backup, so none was made. Delete items you don't need.";
      default:
        return error.message;
    }
  }
  // The app's own errors are written for the owner, and some of them are the only sign of a
  // server that misbehaves ("The server's copy is missing changes this browser has seen"), so
  // they're shown as they are: a plain Error, or one of the vault's named ones. Anything else
  // (a TypeError from a failed fetch, a DOMException from the browser) gets the general line.
  if (
    error instanceof Error &&
    ["Error", "RelockerCryptoError", "WrongCredentialsError", "AgentKeyError", "VaultLockedError"].includes(error.name)
  ) {
    return error.message;
  }
  return "Something went wrong. Try again.";
}
