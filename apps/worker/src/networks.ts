import type { Env } from "./env.js";

/**
 * Which addresses the server answers. With ALLOWED_NETWORKS set, a request from anywhere else is
 * refused before any other code runs: a way to keep a vault to one home or office network.
 *
 * It narrows who can reach the server; it replaces nothing. Sign-in, device tokens and the
 * throttle all still apply to requests from inside.
 */
export interface Network {
  version: 4 | 6;
  /** The network's address as a number, already cut to its prefix. */
  base: bigint;
  /** How many leading bits an address must share with it. */
  bits: number;
}

interface Address {
  version: 4 | 6;
  value: bigint;
}

function parseV4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) {
    return null;
  }
  let value = 0n;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/u.test(part) || Number(part) > 255) {
      return null;
    }
    value = (value << 8n) | BigInt(part);
  }
  return value;
}

function parseV6(text: string): bigint | null {
  // An IPv4 tail (::ffff:203.0.113.7) is its last 32 bits.
  let head = text;
  let tail: bigint | null = null;
  const lastColon = text.lastIndexOf(":");
  if (text.includes(".")) {
    tail = parseV4(text.slice(lastColon + 1));
    if (tail === null) {
      return null;
    }
    head = `${text.slice(0, lastColon)}:0:0`;
  }
  const halves = head.split("::");
  if (halves.length > 2) {
    return null;
  }
  const groups = (part: string) => (part === "" ? [] : part.split(":"));
  const left = groups(halves[0]!);
  const right = halves.length === 2 ? groups(halves[1]!) : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) {
    return null;
  }
  const all = [...left, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...right];
  let value = 0n;
  for (const group of all) {
    if (!/^[0-9a-f]{1,4}$/iu.test(group)) {
      return null;
    }
    value = (value << 16n) | BigInt(`0x${group}`);
  }
  return tail === null ? value : (value & ~0xffffffffn) | tail;
}

/**
 * The address alone, from the ways hosts and proxies write it: `[2001:db8::1]`,
 * `[2001:db8::1]:443` and `203.0.113.7:4711`. An IPv6 address without brackets has no port.
 */
export function withoutPort(text: string): string {
  const bracketed = /^\[([^\]]*)\](?::\d{1,5})?$/u.exec(text);
  if (bracketed) {
    return bracketed[1]!;
  }
  const v4WithPort = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/u.exec(text);
  return v4WithPort ? v4WithPort[1]! : text;
}

/** An address as clients and proxies write it. An IPv4 address inside IPv6 counts as IPv4. */
export function parseAddress(text: string): Address | null {
  const trimmed = text.trim().replace(/^\[(.*)\]$/u, "$1");
  if (trimmed.includes(":")) {
    const value = parseV6(trimmed);
    if (value === null) {
      return null;
    }
    return value >> 32n === 0xffffn ? { version: 4, value: value & 0xffffffffn } : { version: 6, value };
  }
  const value = parseV4(trimmed);
  return value === null ? null : { version: 4, value };
}

/** One entry of the setting: an address, or a range in CIDR form (203.0.113.0/24, 2001:db8::/64). */
export function parseNetwork(text: string): Network | null {
  const [addressText, bitsText, ...rest] = text.trim().split("/");
  const address = parseAddress(addressText ?? "");
  if (!address || rest.length > 0) {
    return null;
  }
  const size = address.version === 4 ? 32 : 128;
  if (bitsText !== undefined && !/^(0|[1-9]\d{0,2})$/u.test(bitsText)) {
    return null;
  }
  const bits = bitsText === undefined ? size : Number(bitsText);
  if (bits > size) {
    return null;
  }
  const shift = BigInt(size - bits);
  return { version: address.version, base: (address.value >> shift) << shift, bits };
}

/** The setting, comma-separated. Entries that don't parse are dropped, which can only refuse more. */
export function parseNetworks(setting: string): Network[] {
  return setting
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map(parseNetwork)
    .filter((network): network is Network => network !== null);
}

export function inNetworks(networks: readonly Network[], addressText: string | undefined): boolean {
  const address = addressText === undefined ? null : parseAddress(withoutPort(addressText.trim()));
  if (!address) {
    return false;
  }
  return networks.some((network) => {
    if (network.version !== address.version) {
      return false;
    }
    const shift = BigInt((network.version === 4 ? 32 : 128) - network.bits);
    return (address.value >> shift) << shift === network.base;
  });
}

/**
 * The client's address, from the header Cloudflare sets itself. There is deliberately no setting
 * for another header: one that clients can send would let them choose their own address, and with
 * it get past the sign-in throttle and `ALLOWED_NETWORKS`.
 */
export function clientAddress(headers: Headers): string | undefined {
  return headers.get("cf-connecting-ip") ?? undefined;
}

/**
 * Whether this request may be answered at all. Unset or empty means every network. A setting
 * with nothing valid in it refuses everyone: a typing mistake must not open the vault up.
 */
export function networkAllowed(headers: Headers, env: Pick<Env, "ALLOWED_NETWORKS">): boolean {
  const setting = env.ALLOWED_NETWORKS?.trim();
  if (!setting) {
    return true;
  }
  return inNetworks(parseNetworks(setting), clientAddress(headers));
}
