// Reads what the editor shows about an X.509 certificate: its common name,
// DNS names and expiry. A small DER walker over the parts needed (RFC 5280
// §4.1); it never verifies anything, and returns null for what it can't read.

export interface CertificateInfo {
  commonName: string | null;
  dnsNames: string[];
  notAfter: Date;
}

interface Node {
  tag: number;
  start: number;
  end: number;
}

class Der {
  constructor(private readonly bytes: Uint8Array) {}

  /** The TLV at `offset`, refusing anything that runs past `limit`. */
  node(offset: number, limit = this.bytes.length): Node {
    const tag = this.bytes[offset];
    let lengthByte = this.bytes[offset + 1];
    if (tag === undefined || lengthByte === undefined) throw new Error("truncated");
    let start = offset + 2;
    let length = lengthByte;
    if (lengthByte & 0x80) {
      const count = lengthByte & 0x7f;
      if (count === 0 || count > 4) throw new Error("bad length");
      length = 0;
      for (let index = 0; index < count; index += 1) {
        lengthByte = this.bytes[start + index];
        if (lengthByte === undefined) throw new Error("truncated");
        length = length * 256 + lengthByte;
      }
      start += count;
    }
    const end = start + length;
    if (end > limit) throw new Error("overrun");
    return { tag, start, end };
  }

  children(parent: Node): Node[] {
    const out: Node[] = [];
    for (let offset = parent.start; offset < parent.end; ) {
      const child = this.node(offset, parent.end);
      out.push(child);
      offset = child.end;
    }
    return out;
  }

  text(node: Node): string {
    return new TextDecoder().decode(this.bytes.subarray(node.start, node.end));
  }

  oid(node: Node): string {
    const bytes = this.bytes.subarray(node.start, node.end);
    const parts: number[] = [];
    let value = 0;
    bytes.forEach((byte) => {
      value = value * 128 + (byte & 0x7f);
      if (!(byte & 0x80)) {
        if (parts.length === 0) {
          parts.push(value < 80 ? Math.floor(value / 40) : 2, value < 80 ? value % 40 : value - 80);
        } else {
          parts.push(value);
        }
        value = 0;
      }
    });
    return parts.join(".");
  }
}

const TAG = { sequence: 0x30, set: 0x31, oid: 0x06, utcTime: 0x17, generalizedTime: 0x18, octetString: 0x04, extensions: 0xa3, version: 0xa0, dnsName: 0x82 };
const COMMON_NAME = "2.5.4.3";
const SUBJECT_ALT_NAME = "2.5.29.17";

function time(der: Der, node: Node): Date {
  const text = der.text(node);
  // UTCTime YYMMDDHHMMSSZ (years 1950–2049), GeneralizedTime YYYYMMDDHHMMSSZ.
  const match =
    node.tag === TAG.utcTime ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/u.exec(text) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/u.exec(text);
  if (!match) throw new Error("bad time");
  const [, year, month, day, hour, minute, second] = match.map(Number) as [number, number, number, number, number, number, number];
  const fullYear = node.tag === TAG.utcTime ? (year < 50 ? 2000 + year : 1900 + year) : year;
  return new Date(Date.UTC(fullYear, month - 1, day, hour, minute, second));
}

/** The first certificate in a PEM block, as DER. */
export function pemToDer(pem: string): Uint8Array | null {
  const match = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/u.exec(pem);
  if (!match) return null;
  try {
    return Uint8Array.from(atob(match[1]!.replace(/\s+/gu, "")), (character) => character.charCodeAt(0));
  } catch {
    return null;
  }
}

export function readCertificate(pem: string): CertificateInfo | null {
  const bytes = pemToDer(pem);
  if (!bytes) return null;
  try {
    const der = new Der(bytes);
    const certificate = der.node(0);
    if (certificate.tag !== TAG.sequence) return null;
    const tbs = der.children(certificate)[0];
    if (!tbs || tbs.tag !== TAG.sequence) return null;
    const fields = der.children(tbs);
    // version [0] is optional; then serial, signature, issuer, validity, subject.
    const offset = fields[0]?.tag === TAG.version ? 1 : 0;
    const validity = fields[offset + 3];
    const subject = fields[offset + 4];
    if (!validity || !subject || validity.tag !== TAG.sequence || subject.tag !== TAG.sequence) return null;
    const notAfterNode = der.children(validity)[1];
    if (!notAfterNode) return null;
    const notAfter = time(der, notAfterNode);

    let commonName: string | null = null;
    for (const rdn of der.children(subject)) {
      for (const attribute of der.children(rdn)) {
        const [type, value] = der.children(attribute);
        if (type && value && type.tag === TAG.oid && der.oid(type) === COMMON_NAME) {
          commonName = der.text(value);
        }
      }
    }

    const dnsNames: string[] = [];
    const extensions = fields.find((field) => field.tag === TAG.extensions);
    if (extensions) {
      const list = der.children(extensions)[0];
      for (const extension of list ? der.children(list) : []) {
        const parts = der.children(extension);
        if (parts[0]?.tag === TAG.oid && der.oid(parts[0]) === SUBJECT_ALT_NAME) {
          const value = parts[parts.length - 1]!;
          const names = der.node(value.start, value.end);
          for (const name of der.children(names)) {
            if (name.tag === TAG.dnsName) dnsNames.push(der.text(name));
          }
        }
      }
    }
    return { commonName, dnsNames, notAfter };
  } catch {
    return null;
  }
}
