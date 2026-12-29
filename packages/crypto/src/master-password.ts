import { utf8 } from "./encoding.js";
import { RelockerCryptoError } from "./errors.js";
import { isAssignedInBaseline } from "./unicode-baseline.js";

export const MIN_MASTER_PASSWORD_LENGTH = 20;

export type MasterPasswordProblem =
  | "empty"
  | "surrounding_whitespace"
  | "control_character"
  | "unpaired_surrogate"
  | "unassigned_character"
  | "too_new_character"
  | "unstable_character"
  | "too_short";

/**
 * Setup-time policy. Unlock never applies it: an existing password is used
 * exactly as typed, so a later policy change can't lock anyone out.
 */
export function checkNewMasterPassword(password: string): MasterPasswordProblem | null {
  if (password.length === 0) {
    return "empty";
  }
  // Checked before anything that iterates code points: a lone surrogate
  // would otherwise be silently replaced by U+FFFD when encoded.
  if (/\p{Cs}/u.test(password)) {
    return "unpaired_surrogate";
  }
  if (/^\s|\s$/u.test(password)) {
    return "surrounding_whitespace";
  }
  if (/\p{Cc}/u.test(password)) {
    return "control_character";
  }
  // Unassigned here may be assigned, and normalize differently, on a platform
  // with a newer Unicode version. Refusing them keeps every client in step.
  if (/\p{Cn}/u.test(password)) {
    return "unassigned_character";
  }
  const characters = [...password];
  // The reverse: a browser newer than the oldest supported iPhone or Mac knows
  // characters they don't, and may decompose them where they can't.
  if (characters.some(isNewerThanBaseline)) {
    return "too_new_character";
  }
  if (characters.some(normalizesUnstably)) {
    return "unstable_character";
  }
  if (characters.length < MIN_MASTER_PASSWORD_LENGTH) {
    return "too_short";
  }
  return null;
}

/** Assigned after Unicode 15.1. Emoji never decompose, so a new one is as safe as an old one. */
function isNewerThanBaseline(character: string): boolean {
  return !isAssignedInBaseline(character.codePointAt(0)!) && !/\p{Extended_Pictographic}/u.test(character);
}

/**
 * Whether a code point that doesn't decompose has a nonzero canonical
 * combining class, which canonical ordering sorts by. JavaScript has no API
 * for the class, but ordering moves such a mark past U+0334 (class 1) after
 * it, or U+0315 (class 232) before it, and never moves a class-0 character.
 */
function combines(character: string): boolean {
  return (
    `${character}\u0334`.normalize("NFD") !== `${character}\u0334` ||
    `\u0315${character}`.normalize("NFD") !== `\u0315${character}`
  );
}

/**
 * A character whose compatibility decomposition yields a mark canonical
 * ordering can move (U+00B4 ´ is a space and U+0301, U+FF9E ﾞ is U+3099), or
 * whose decomposition starts with such a mark (U+0F73 is U+0F71 U+0F72).
 * Unicode implementations differ in how they order those marks against the
 * marks around them: Foundation's NFKD did for U+0385, U+FF9E and U+0F73
 * (security review, December 2026). Ordinary accented letters (é is e and
 * U+0301) and Thai and Lao sara am (whose mark doesn't combine) aren't
 * affected, and the generated passphrase is ASCII.
 */
function normalizesUnstably(character: string): boolean {
  const compatibility = character.normalize("NFKD");
  if (compatibility === character || ![...compatibility].some(combines)) {
    return false;
  }
  const canonical = character.normalize("NFD");
  return compatibility !== canonical || combines(String.fromCodePoint(canonical.codePointAt(0)!));
}

/** The exact bytes PBKDF2 receives: NFKD, then UTF-8. */
export function masterPasswordBytes(password: string): Uint8Array {
  if (password.length === 0) {
    throw new RelockerCryptoError("invalid_parameters", "The master password is empty.");
  }
  if (/\p{Cs}/u.test(password)) {
    throw new RelockerCryptoError(
      "invalid_parameters",
      "The master password contains an unpaired surrogate."
    );
  }
  return utf8(password.normalize("NFKD"));
}
