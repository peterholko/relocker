// Strings as Relocker stores them. JavaScript keeps half of a surrogate pair (text cut in the
// middle of an emoji), but a Swift String can't hold one, so the Apple apps can't read an item
// that does, and the crypto package refuses to seal one. Text from an old backup is made
// well-formed first: each lone half becomes U+FFFD.

/** Nothing deeper is walked: the crypto package refuses an item nested this deep anyway. */
const MAX_DEPTH = 64;

function wellFormed(value: string): string {
  return (value as string & { toWellFormed(): string }).toWellFormed();
}

/** A copy of parsed JSON with every string, keys included, made well-formed. */
export function wellFormedJson(value: unknown, depth = 0): unknown {
  if (typeof value === "string") {
    return wellFormed(value);
  }
  if (depth >= MAX_DEPTH || typeof value !== "object" || value === null) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((element) => wellFormedJson(element, depth + 1));
  }
  return Object.fromEntries(Object.entries(value).map(([key, element]) => [wellFormed(key), wellFormedJson(element, depth + 1)]));
}
