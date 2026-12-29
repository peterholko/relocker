import { EFF_LARGE_WORDLIST } from "./eff-large-wordlist.js";
import { RelockerCryptoError } from "./errors.js";

/** A uniform integer in [0, bound), by rejection sampling so no value is favored. */
export function randomInt(bound: number): number {
  if (!Number.isSafeInteger(bound) || bound < 1 || bound > 2 ** 32) {
    throw new RelockerCryptoError("invalid_parameters", "randomInt needs a bound from 1 to 2^32.");
  }
  const limit = 2 ** 32 - (2 ** 32 % bound);
  const sample = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(sample);
    if (sample[0]! < limit) {
      return sample[0]! % bound;
    }
  }
}

export interface PasswordOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  /** Leave out characters that are easy to misread: Il1O0. */
  avoidAmbiguous: boolean;
}

export const DEFAULT_PASSWORD_OPTIONS: PasswordOptions = {
  length: 24,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: true
};

const CLASSES = {
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  // Only the ones password rules nearly always accept: many refuse brackets, commas, colons, slashes and |.
  symbols: "!@#$%^&*-_+=?.~"
} as const;
const AMBIGUOUS = new Set("Il1O0");

function alphabetFor(options: PasswordOptions): string[] {
  return (Object.keys(CLASSES) as (keyof typeof CLASSES)[])
    .filter((name) => options[name])
    .map((name) => [...CLASSES[name]].filter((character) => !options.avoidAmbiguous || !AMBIGUOUS.has(character)).join(""));
}

/**
 * A random password with at least one character from every chosen class.
 * Each character is uniform over the combined alphabet, then the required
 * ones are placed at uniformly random positions.
 */
export function generatePassword(options: PasswordOptions = DEFAULT_PASSWORD_OPTIONS): string {
  const classes = alphabetFor(options);
  if (classes.length === 0) {
    throw new RelockerCryptoError("invalid_parameters", "Choose at least one kind of character.");
  }
  if (!Number.isSafeInteger(options.length) || options.length < Math.max(8, classes.length) || options.length > 128) {
    throw new RelockerCryptoError("invalid_parameters", "Passwords are 8 to 128 characters long.");
  }
  const alphabet = classes.join("");
  const characters = Array.from({ length: options.length }, () => alphabet[randomInt(alphabet.length)]!);
  // Guarantee each class appears: overwrite distinct random positions.
  const positions = Array.from({ length: options.length }, (_, index) => index);
  for (let index = positions.length - 1; index > 0; index -= 1) {
    const other = randomInt(index + 1);
    [positions[index], positions[other]] = [positions[other]!, positions[index]!];
  }
  classes.forEach((characterClass, index) => {
    characters[positions[index]!] = characterClass[randomInt(characterClass.length)]!;
  });
  return characters.join("");
}

/** Bits of entropy if every character were uniform over the alphabet (a slight overestimate). */
export function passwordEntropyBits(options: PasswordOptions): number {
  const size = alphabetFor(options).join("").length;
  return size > 0 ? options.length * Math.log2(size) : 0;
}

export const DEFAULT_PASSPHRASE_WORDS = 6;

/** Words drawn uniformly from the EFF large wordlist: about 12.9 bits each. */
export function generatePassphrase(words = DEFAULT_PASSPHRASE_WORDS, separator = " "): string {
  if (!Number.isSafeInteger(words) || words < 4 || words > 20) {
    throw new RelockerCryptoError("invalid_parameters", "Passphrases are 4 to 20 words.");
  }
  return Array.from({ length: words }, () => EFF_LARGE_WORDLIST[randomInt(EFF_LARGE_WORDLIST.length)]!).join(separator);
}

export function passphraseEntropyBits(words: number): number {
  return words * Math.log2(EFF_LARGE_WORDLIST.length);
}
