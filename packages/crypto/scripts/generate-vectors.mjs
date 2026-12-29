#!/usr/bin/env node
// Reference implementation of the Relocker v1 formats, used only to produce
// test-vectors/relocker-v1.json. It deliberately shares no code with src/: it
// uses node:crypto (OpenSSL) and its own Base32 and padding, so the WebCrypto
// package and, later, the Swift package each have to agree with an
// independent implementation. Regenerate with `npm run vectors`.
import {
  createCipheriv,
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  pbkdf2Sync,
  sign,
  verify
} from "node:crypto";
import { writeFileSync } from "node:fs";

const OUTPUT = new URL("../test-vectors/relocker-v1.json", import.meta.url);

const utf8 = (text) => Buffer.from(text, "utf8");
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const sha256 = (bytes) => createHash("sha256").update(bytes).digest();
const hkdf = (ikm, salt, info) => Buffer.from(hkdfSync("sha256", ikm, salt, info, 32));

/** Fixed, random-looking bytes so the vectors are reproducible. */
function fixed(label, length) {
  const out = [];
  for (let counter = 0; out.length < length; counter += 1) {
    out.push(...sha256(utf8(`relocker test vector/${label}/${counter}`)));
  }
  return Buffer.from(out.slice(0, length));
}

function seal(key, nonce, plaintext, aad) {
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([nonce, body, cipher.getAuthTag()]);
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32(bytes) {
  const bits = [...bytes].map((byte) => byte.toString(2).padStart(8, "0")).join("");
  let out = "";
  for (let index = 0; index < bits.length; index += 5) {
    out += BASE32[Number.parseInt(bits.slice(index, index + 5).padEnd(5, "0"), 2)];
  }
  return out;
}

function printableKey(prefix, checksumLabel, key) {
  const checksum = sha256(Buffer.concat([utf8(checksumLabel), key])).subarray(0, 4);
  const body = base32(Buffer.concat([key, checksum]));
  return `${prefix}-${body.match(/.{1,5}/gu).join("-")}`;
}

function bucket(length) {
  for (const size of [512, 1024, 2048, 4096]) {
    if (length <= size) return size;
  }
  if (length > 262144) throw new Error("too large");
  return Math.ceil(length / 4096) * 4096;
}

function paddedJson(payload) {
  const json = utf8(JSON.stringify(payload));
  return Buffer.concat([json, Buffer.alloc(bucket(json.length) - json.length, 0x20)]);
}

const EMPTY = Buffer.alloc(0);

// --- NFKD -------------------------------------------------------------------

const nfkd = [
  { note: "precomposed e-acute", input: "café" },
  { note: "decomposed e-acute gives the same bytes", input: "café" },
  { note: "ligature fi expands", input: "ﬁnal" },
  { note: "fullwidth letters fold to ASCII", input: "Ｐａｓｓ" },
  { note: "no-break space becomes a plain space", input: "two words" },
  { note: "Hangul syllables decompose into jamo", input: "한국어" },
  { note: "emoji are unchanged", input: "fox 🦊" },
  { note: "superscript two becomes 2", input: "x²" },
  // Sequences where Foundation's own compatibility decomposition differs from standard NFKD:
  // every client must produce ICU's bytes (the Apple apps use ICU's Any-NFKD for this).
  { note: "Greek dialytika tonos before a combining mark: the marks are reordered", input: "\u0385\u0316" },
  { note: "Greek spacing accent before a combining mark", input: "\u1FC1\u0316" },
  { note: "Greek psili and oxia before a combining mark", input: "\u1FCE\u0316" },
  { note: "halfwidth voiced sound mark after another mark", input: "\u0300\uFF9E" },
  { note: "halfwidth katakana, a mark, then a halfwidth voiced mark", input: "\uFF76\u0323\uFF9E" },
  { note: "Tibetan vowel sign that decomposes into marks", input: "\u0F77\u0334" },
  { note: "Arabic ligature with vowel marks before a combining mark", input: "\uFC5E\u0334" },
  { note: "Tibetan vowel sign doubled: marks reordered across both", input: "\u0F73\u0F73" },
  { note: "Greek dialytika tonos before a Tibetan vowel sign", input: "\u0344\u0F73" },
  { note: "Todhri letter (Unicode 16) with a compatibility decomposition", input: "\u{105C9}\u0300" }
].map((entry) => ({ ...entry, nfkdUtf8Hex: hex(utf8(entry.input.normalize("NFKD"))) }));

// --- Secret Key -------------------------------------------------------------

const secretKeyBytes = fixed("secret-key", 32);
const secretKeyText = printableKey("RLSK", "relocker/secret-key/v1", secretKeyBytes);
const secretKeyBody = secretKeyText.slice("RLSK-".length);
const lastGroupStart = secretKeyText.lastIndexOf("-") + 1;
const flipped = secretKeyText[lastGroupStart] === "A" ? "B" : "A";
const backupKeyBytes = fixed("authenticator-backup-key", 32);

const secretKey = {
  bytes: b64u(secretKeyBytes),
  text: secretKeyText,
  acceptedSpellings: [
    secretKeyText.toLowerCase(),
    secretKeyText.replaceAll("-", " "),
    `  ${secretKeyText.replaceAll("-", "")}  `
  ],
  rejected: [
    { note: "Relocker OTP backup-key prefix", text: `RLAB-${secretKeyBody}` },
    {
      note: "one character changed in the checksum group",
      text: secretKeyText.slice(0, lastGroupStart) + flipped + secretKeyText.slice(lastGroupStart + 1)
    },
    { note: "last group missing", text: secretKeyText.slice(0, secretKeyText.lastIndexOf("-")) },
    { note: "a digit outside the Base32 alphabet", text: secretKeyText.replace(/[A-Z2-7](?=[^-]*$)/u, "0") },
    {
      note: "a Relocker OTP backup key is not a Secret Key",
      text: printableKey("RLSK", "relocker/authenticator-backup-key/v1", backupKeyBytes)
    }
  ]
};

// --- Account keys -----------------------------------------------------------

function accountVector(note, masterPassword, keysetId, iterations, saltLabel) {
  const salt = fixed(saltLabel, 16);
  const stretched = pbkdf2Sync(utf8(masterPassword.normalize("NFKD")), salt, iterations, 32, "sha256");
  const rootKey = hkdf(Buffer.concat([stretched, secretKeyBytes]), utf8(keysetId), utf8("relocker/v1/root"));
  const muk = hkdf(rootKey, EMPTY, utf8("relocker/v1/muk"));
  const authKey = hkdf(rootKey, EMPTY, utf8("relocker/v1/auth"));
  return {
    note,
    masterPassword,
    secretKey: secretKeyText,
    keysetId,
    kdf: { algorithm: "pbkdf2-sha256", iterations, salt: b64u(salt) },
    stretched: b64u(stretched),
    rootKey: b64u(rootKey),
    muk: b64u(muk),
    authKey: b64u(authKey),
    authVerifier: b64u(sha256(authKey))
  };
}

const KEYSET_ID = "3f6c2a9e-8b1d-4c7a-9e2f-5d4b3a2c1f0e";
const OTHER_KEYSET_ID = "0b7e5d1c-2a3f-4e6d-8c9b-1a2b3c4d5e6f";

const accounts = [
  accountVector(
    "minimum iterations; ligature and precomposed accent",
    "correct horse battery staple ﬁnal café",
    KEYSET_ID,
    600_000,
    "kdf-salt-1"
  ),
  accountVector(
    "default iterations; fullwidth, no-break space, Hangul and emoji",
    "Ｐａｓｓ phrase 한국어 🦊 lantern",
    OTHER_KEYSET_ID,
    1_000_000,
    "kdf-salt-2"
  )
];

// --- Collections ------------------------------------------------------------

const muk = Buffer.from(accounts[0].muk, "base64url");
const collectionKeys = {};
const collections = ["logins", "passkeys", "vault", "agent"].map((collection) => {
  const key = fixed(`collection-key/${collection}`, 32);
  collectionKeys[collection] = key;
  const nonce = fixed(`collection-key-nonce/${collection}`, 12);
  const aad = utf8(`relocker/v1/collection-key/${KEYSET_ID}/${collection}`);
  const proof = hkdf(key, EMPTY, utf8("relocker/v1/write-proof"));
  return {
    collection,
    keysetId: KEYSET_ID,
    muk: accounts[0].muk,
    collectionKey: b64u(key),
    nonce: b64u(nonce),
    wrappedKey: b64u(seal(muk, nonce, key, aad)),
    writeProof: b64u(proof),
    writeVerifier: b64u(sha256(proof))
  };
});

// --- Items ------------------------------------------------------------------

function itemVector(note, collection, itemId, rowVersion, payload) {
  const collectionKey = collectionKeys[collection];
  const itemKey = hkdf(
    collectionKey,
    EMPTY,
    utf8(`relocker/v1/item-key/${KEYSET_ID}/${collection}/${itemId}`)
  );
  const nonce = fixed(`item-nonce/${itemId}/${rowVersion}`, 12);
  const plaintext = paddedJson(payload);
  const aad = utf8(`relocker/v1/item/${KEYSET_ID}/${collection}/${itemId}/${rowVersion}`);
  return {
    note,
    keysetId: KEYSET_ID,
    collection,
    itemId,
    rowVersion,
    collectionKey: b64u(collectionKey),
    itemKey: b64u(itemKey),
    nonce: b64u(nonce),
    payload,
    paddedLength: plaintext.length,
    plaintext: b64u(plaintext),
    ciphertext: b64u(seal(itemKey, nonce, plaintext, aad))
  };
}

const LOGIN_ID = "7d9a3b2c-1e4f-4a6b-8c5d-9e0f1a2b3c4d";
const API_KEY_ID = "c2b1a0f9-e8d7-4c6b-a5f4-e3d2c1b0a9f8";
// --- OpenSSH public keys (independent encoder) ------------------------------

function sshStr(bytes) {
  const body = Buffer.from(bytes);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(body.length);
  return Buffer.concat([length, body]);
}

function sshMpint(bytes) {
  let body = Buffer.from(bytes);
  let start = 0;
  while (start < body.length && body[start] === 0) start += 1;
  body = body.subarray(start);
  if (body.length > 0 && body[0] & 0x80) body = Buffer.concat([Buffer.from([0]), body]);
  return sshStr(body);
}

function sshVector(note, algorithm, type, blob, comment, material) {
  return {
    note,
    algorithm,
    ...material,
    comment,
    line: `${type} ${blob.toString("base64")} ${comment}`,
    fingerprint: `SHA256:${sha256(blob).toString("base64").replace(/=+$/u, "")}`
  };
}

// Ed25519 from a fixed seed: PKCS#8 prefix for Ed25519, then the 32-byte seed.
const ed25519Private = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), fixed("ssh-ed25519-seed", 32)]),
  format: "der",
  type: "pkcs8"
});
const ed25519Public = Buffer.from(createPublicKey(ed25519Private).export({ format: "jwk" }).x, "base64url");

// P-256 from a fixed scalar, as an uncompressed point.
const p256 = createECDH("prime256v1");
p256.setPrivateKey(fixed("ssh-p256-private", 32));
const p256Public = p256.getPublicKey();

// P-384 the same way.
const p384 = createECDH("secp384r1");
p384.setPrivateKey(fixed("ssh-p384-private", 48));
const p384Public = p384.getPublicKey();

// RSA: any odd 3072-bit modulus exercises the encoding, including the mpint's leading zero byte.
const rsaModulus = fixed("ssh-rsa-modulus", 384);
rsaModulus[0] |= 0x80;
rsaModulus[383] |= 0x01;
const rsaExponent = Buffer.from([1, 0, 1]);

const sshPublicKeys = [
  sshVector("Ed25519", "ed25519", "ssh-ed25519", Buffer.concat([sshStr("ssh-ed25519"), sshStr(ed25519Public)]), "ed25519 vector", {
    publicKey: b64u(ed25519Public)
  }),
  sshVector(
    "ECDSA P-256, the Secure Enclave's only key type",
    "ecdsa-p256",
    "ecdsa-sha2-nistp256",
    Buffer.concat([sshStr("ecdsa-sha2-nistp256"), sshStr("nistp256"), sshStr(p256Public)]),
    "relocker agent",
    { publicKey: b64u(p256Public) }
  ),
  sshVector(
    "ECDSA P-384",
    "ecdsa-p384",
    "ecdsa-sha2-nistp384",
    Buffer.concat([sshStr("ecdsa-sha2-nistp384"), sshStr("nistp384"), sshStr(p384Public)]),
    "p384 vector",
    { publicKey: b64u(p384Public) }
  ),
  sshVector(
    "RSA 3072, the smallest RSA key accepted, with a high-bit modulus",
    "rsa",
    "ssh-rsa",
    Buffer.concat([sshStr("ssh-rsa"), sshMpint(rsaExponent), sshMpint(rsaModulus)]),
    "rsa vector",
    { modulus: b64u(rsaModulus), exponent: b64u(rsaExponent) }
  )
];

// --- Passkeys (design.md: Items) ------------------------------------------------

// The CBOR a COSE_Key needs (RFC 8949): small maps of integers and byte strings.
function cborHead(major, length) {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 0x100) return Buffer.from([(major << 5) | 24, length]);
  return Buffer.from([(major << 5) | 25, length >> 8, length & 0xff]);
}
const cborInt = (value) => (value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value));
const cborBytes = (bytes) => Buffer.concat([cborHead(2, bytes.length), bytes]);
const cborMap = (entries) => Buffer.concat([cborHead(5, entries.length), ...entries.flat()]);

function ecPasskeyKey(nodeCurve, jwkCurve, scalar) {
  const ecdh = createECDH(nodeCurve);
  ecdh.setPrivateKey(scalar);
  const point = ecdh.getPublicKey();
  const size = (point.length - 1) / 2;
  const x = point.subarray(1, 1 + size);
  const y = point.subarray(1 + size);
  return {
    privateKey: createPrivateKey({ key: { kty: "EC", crv: jwkCurve, d: b64u(scalar), x: b64u(x), y: b64u(y) }, format: "jwk" }),
    // kty EC2, alg, crv, x, y (RFC 9053 §7.1.1), in CTAP2's canonical order.
    cose: (alg, crv) =>
      cborMap([
        [cborInt(1), cborInt(2)],
        [cborInt(3), cborInt(alg)],
        [cborInt(-1), cborInt(crv)],
        [cborInt(-2), cborBytes(x)],
        [cborInt(-3), cborBytes(y)]
      ])
  };
}

// A fixed 3072-bit RSA key, made once for these vectors and used nowhere else: node:crypto can't
// derive an RSA key from a seed. PKCS#8, base64url.
const PASSKEY_RSA_PKCS8 = [
  "MIIG_AIBADANBgkqhkiG9w0BAQEFAASCBuYwggbiAgEAAoIBgQDZn49RzgWBPOzpoQi2Csiq-vlp_1ku5gzGF-_RQS4SZCAursGr",
  "4LGhJFMNHjtPbcWNnRIBCJGrxsXunL9qWwS5OhzpQ5UMvs81YJEyyNqPoe79BmSlA9ew_W55UBHnfrSqzQKtL2WFQyOJmDc4Iut-",
  "4_-",
  "Ai2ywUc4m1NRbQugZdnPYeMBCJ8xHjRT9CCbE7K3Ki1cO1x8X5eYvUGHuwnLKznh3G9WhLho8gf11Cq3oEWMIGdufIT8f0G2n_Th",
  "1w8D6yp-3-myTpT6WpxHcelqnzvHbdkkpQ-lH5V7HqJ0i2woNmBRVpvkx9voy_IL_loKGJw0OF8x488DE0lJ75pWNDw_kt0q6JJn",
  "ukBdDseZuIBSx8-HDfegINiEiW5moo3dcq7HRFjluDQS0yixfTjo_sIXR9n4qLbb-VYqrf1LBHG8IpZow7vLQE5eFsECR-mlLQgZ",
  "vciEA1DC0SyZ53xHsxAojkpOxW5KbgV5tk11uXxGCq4sXyClBqzzjqmCiPu0CAwEAAQKCAYAsU3pw9mZ7JDJ6RMVeNPSaFOwb6bm",
  "b2ppD-AiuJdlRQCko8Qn8LRRpJtmuvJdmjoyUU2ehI8JuC1ryBuXbLyZXZw2P-qa_lZblf6GbhzszUc-",
  "4pGZ4EQAMKhaoKYW4EgARIRhYN6T1P49bvZATxFMUwbJfV6bABC2aDbQiUY6ubwjaEQBSCUKr2UHq5w_kgPPGI1sMaAdKihZ4USZ",
  "daChTBDqXwijhf18zL2P1hMMW14HFGuU3tKEjpQPM2YA4RnJmNaFbaCtGnYfQA6cr06lwi4rSilPcuVwNu8ch_UyEfhmYY7Ai_cb",
  "XDnrguGlMax0qp-Zk-oNKtYmz3-aXV3jZEdskp5kD5bZPhY2Jm7lx-",
  "cqCib5SANWVt8mUGTIjlgcxptuM7kq9IYcuM6WcLRO9xNu1jjcPrSbE4pYX-Z00AKVQWdXNcAP0fIgFCkV2_8P-Wtkh2Pj-kdzQA",
  "zGFrW9dDFEJuUJFuwv_fX48uLTndlmajBtnlCdNqsXvyhLK41kCgcEA9jXGVAKQFIUq35_S56wft2TkNIqOd7JL2hbD4w0Tm79yx",
  "RYNQKSffj4ujx9vtzm4g3aW4zR79uIEoEJrJJnraPpglg4Wh1uj_Q58vsqiSTlcLLfhCL2ilOGglaoJ2KGEFX15Qf81ftZ8NWyYQ",
  "qwD3JDQQdgtRlQZ_iRj54cs7hHEKB5IaYRbxNqTCFCJtfgfJdFDELh4HPxS8FIIy8o7zjMd51SOLaLVcLZ3U7sBPnngGo-",
  "HgBUMGgUo8jEEnLCFAoHBAOJGy029mHemUEcVTLnxRI7AZPoHo8GGehZTaf-xWNlOdVzXL7FFkmjGCMLCIBUT7RYcQR--G-",
  "6_nMUC7GAWJKmXyP2wA3jwG7bkUMXEcWoTcF84FW1e0Awy8KffdtGDwT1Z1kbSQAFyLgp4bSQfsJOuIj7PiTjhZU7BuU_KdncD1Y",
  "iNYG9odCjKV5mrg7nkV_YpHDoKdEKs7yXXnJKTkAx6W8ImidKTIbJVALCM5dK3BqHr9wSYVFtddYYMnWUVSQKBwGAgIJ2eHoiUcW",
  "e7q4kd74gXkO1ehz7-UpUEPFiCO3ycY3_FG0l4vHh6aI0idehwVbSl8UUlsZxzI-",
  "E57UDuAzYKQvly6KLSSZU8OcH3tSKnjXA8HlTeTQKZkKu-Jnf4n2wQf-4faNBrhzUIf-3P4PYVZ-m9L_f8T-",
  "WkaYj0grs0HoSXRihEL9wMhklBwHJWPDr0l52ImAShEvSW4q5F99GKrYsqvRPeNjz6UF5Vbafpx3A3R2zfSslB6HmeX7GZTQKBwC",
  "Pq_uyZMvGTOdz-",
  "uY4uiSZrzduOiOT4VrrihMnsueDMvn59PfnSxFnTTaK0s-kEn7bJx2ClicONMPJo82KRQUKWcHYskXCKFKwkc9ngw-wFp-nFeklB",
  "Kp81GtRa-X5qfqshbo0RZM2V9U7-LLz2Ns5Kbu8vfGXGCZHF2Iec6M8dkbC6WFt25jFvZRZkjmVcpMXTYsKn1CqdTtzf69-",
  "sgsooRhZ8jZYaetfW_GQKCZU4LlpXnX9iOsnB_RzJNdbM2QKBwCq4GjRMx-gSJx7ljAtJn3l5mp7fHYTMD-",
  "5OGAaG5rgdinamq7yoSfq1EluUWq5Vx6WqcY7TOzTogTprAT6zrPx8qhsZHm9XHyBuPnjjRJxDbLdW0h_2fhHwTptnt13LoR_PCZ",
  "QV54UXmKdv1C2ezwzHBDfjHGRmbif_cPy5iHLXLgkhWL0aljABhmg0jVECvN4FxEzjOga96anI-",
  "2RUKu3cxslHhJbnHVFr60TKyrElo4x3dQ8Ntop_ctrxe2j3XQ"
].join("");

const es256Key = ecPasskeyKey("prime256v1", "P-256", fixed("passkey-p256-private", 32));
const es384Key = ecPasskeyKey("secp384r1", "P-384", fixed("passkey-p384-private", 48));
const rs256Private = createPrivateKey({ key: Buffer.from(PASSKEY_RSA_PKCS8, "base64url"), format: "der", type: "pkcs8" });
const rs256Jwk = createPublicKey(rs256Private).export({ format: "jwk" });

// ECDSA signatures differ each time they are made, so these two were made once (node:crypto,
// DER) and are checked against their keys below. RSA PKCS#1 v1.5 signatures are always the
// same, so that one is made here and every client must reproduce it exactly.
const PINNED_ECDSA_SIGNATURES = {
  ES256:
    "MEYCIQCtGXIOtiLFaWJ1QO5Q13aBfe1GPX1rODaERSVS4fjT3gIhAKnmrSriq_6HVr07k8A6_0AHNu6_hCMhmqOLT9c-IY-t",
  ES384:
    "MGQCMD1vWh2E6caf_FLhQQSPOU_W97v6cbi5G6RQ6avlldlVr_J1iFMLp_vvh3fqAUJzxwIwL6tpj-OZNNavL0QV6plENqes9krYbfnaPKbvZdsYakCEQQHmY6kOtj6WoI7jKwOg"
};

const PASSKEY_RP_ID = "example.com";
// An assertion's authenticator data: SHA-256(rpId), flags (UP, UV, BE, BS), sign count 0.
const passkeyAuthenticatorData = Buffer.concat([sha256(utf8(PASSKEY_RP_ID)), Buffer.from([0x1d, 0, 0, 0, 0])]);

function passkeyVector(note, algorithm, coseAlgorithm, hash, privateKey, cose) {
  const clientDataHash = fixed(`passkey-client-data-hash/${algorithm}`, 32);
  const message = Buffer.concat([passkeyAuthenticatorData, clientDataHash]);
  let signature;
  if (algorithm === "RS256") {
    signature = sign(hash, message, privateKey);
  } else {
    signature = Buffer.from(PINNED_ECDSA_SIGNATURES[algorithm], "base64url");
    if (!verify(hash, message, createPublicKey(privateKey), signature)) {
      throw new Error(
        `The pinned ${algorithm} signature doesn't match its key and message. Replace it with: ${b64u(sign(hash, message, privateKey))}`
      );
    }
  }
  return {
    note,
    algorithm,
    coseAlgorithm,
    rpId: PASSKEY_RP_ID,
    privateKeyPkcs8: b64u(privateKey.export({ format: "der", type: "pkcs8" })),
    publicKeyCose: b64u(cose),
    clientDataHash: b64u(clientDataHash),
    authenticatorData: b64u(passkeyAuthenticatorData),
    signature: b64u(signature)
  };
}

const passkeys = [
  passkeyVector("ES256: ECDSA on P-256 with SHA-256", "ES256", -7, "sha256", es256Key.privateKey, es256Key.cose(-7, 1)),
  passkeyVector("ES384: ECDSA on P-384 with SHA-384", "ES384", -35, "sha384", es384Key.privateKey, es384Key.cose(-35, 2)),
  passkeyVector(
    "RS256: RSA PKCS#1 v1.5 with SHA-256, on a 3072-bit key",
    "RS256",
    -257,
    "sha256",
    rs256Private,
    // kty RSA, alg, n, e (RFC 8230 §4).
    cborMap([
      [cborInt(1), cborInt(3)],
      [cborInt(3), cborInt(-257)],
      [cborInt(-1), cborBytes(Buffer.from(rs256Jwk.n, "base64url"))],
      [cborInt(-2), cborBytes(Buffer.from(rs256Jwk.e, "base64url"))]
    ])
  )
];

const PASSKEY_IDS = {
  ES256: "4e3d2c1b-0a9f-4e8d-b7c6-5a4f3e2d1c0b",
  ES384: "8f7e6d5c-4b3a-4291-a807-f6e5d4c3b2a1",
  RS256: "1a2b3c4d-5e6f-4789-9abc-def012345678"
};

const NOTE_ID = "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d";
const SSH_KEY_ID = "9b8a7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d";
const GITHUB_APP_ID = "2c3d4e5f-6a7b-4c8d-9e0f-1a2b3c4d5e6f";

const items = [
  itemVector("login with TOTP seed and two host rules", "logins", LOGIN_ID, 3, {
    v: 1,
    type: "login",
    title: "Example Bank",
    favorite: true,
    archived: false,
    notes: "Security questions are in the note.",
    hosts: [
      { host: "bank.example", match: "domain" },
      { host: "login.bank.example", match: "exact" }
    ],
    username: "owner@example.com",
    password: "correct-horse-battery-staple-9",
    totpSeed: "JBSWY3DPEHPK3PXP"
  }),
  itemVector("API key with non-ASCII title", "vault", API_KEY_ID, 1, {
    v: 1,
    type: "api_key",
    title: "Déploiement — Cloudflare",
    favorite: false,
    archived: false,
    service: "cloudflare",
    secretValue: "cf_test_0123456789abcdefghijklmnopqrstuvwxyz",
    keyId: "key-42",
    scopes: ["workers:write", "d1:read"]
  }),
  itemVector("note large enough for a 4 KiB-step bucket", "vault", NOTE_ID, 1, {
    v: 1,
    type: "note",
    title: "Long note",
    favorite: false,
    archived: true,
    notes: "lorem ipsum dolor sit amet ".repeat(200).trim()
  }),
  itemVector("Secure Enclave agent key in the agent collection", "agent", SSH_KEY_ID, 1, {
    v: 1,
    type: "ssh_key",
    title: "Mac mini \u2013 agents",
    favorite: false,
    archived: false,
    algorithm: "ecdsa-p384",
    publicKey: sshPublicKeys[2].line,
    fingerprint: sshPublicKeys[2].fingerprint,
    comment: "relocker agent",
    role: "agent",
    storage: "secure_enclave",
    deviceId: "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0",
    keychainTag: "dev.relocker.agent-key.1",
    purposes: ["git_signing"]
  }),
  itemVector("GitHub App credentials in the agent collection", "agent", GITHUB_APP_ID, 2, {
    v: 1,
    type: "github_app",
    title: "Relocker agents",
    favorite: false,
    archived: false,
    appId: "123456",
    installationId: "7890123",
    privateKeyPem: "-----BEGIN TEST KEY-----\nnot a real key\n-----END TEST KEY-----",
    repositories: ["owner/relocker"],
    permissions: { contents: "write", metadata: "read", pull_requests: "write" }
  }),
  // One passkey of each key type. Added at the end, so the rejections below keep their indexes.
  ...passkeys.map((passkey) =>
    itemVector(`${passkey.algorithm} passkey in the passkeys collection`, "passkeys", PASSKEY_IDS[passkey.algorithm], 1, {
      v: 1,
      type: "passkey",
      title: `owner@example.com on ${PASSKEY_RP_ID}`,
      favorite: false,
      archived: false,
      rpId: PASSKEY_RP_ID,
      credentialId: b64u(fixed(`passkey-credential-id/${passkey.algorithm}`, 32)),
      userHandle: b64u(fixed("passkey-user-handle", 16)),
      userName: "owner@example.com",
      userDisplayName: "Owner",
      publicKeyCose: passkey.publicKeyCose,
      privateKeyPkcs8: passkey.privateKeyPkcs8,
      algorithm: passkey.algorithm
    })
  )
];

// Each case changes one input; decryption must then fail.
const itemRejections = [
  { note: "older row version", item: 0, change: { rowVersion: 2 } },
  { note: "newer row version", item: 0, change: { rowVersion: 4 } },
  { note: "another item's ID", item: 0, change: { itemId: API_KEY_ID } },
  { note: "another keyset", item: 0, change: { keysetId: OTHER_KEYSET_ID } },
  {
    note: "another collection's key",
    item: 0,
    change: { collection: "vault", collectionKey: b64u(collectionKeys.vault) }
  },
  {
    note: "right key, wrong collection label",
    item: 0,
    change: { collection: "passkeys" }
  },
  {
    note: "one ciphertext byte flipped",
    item: 1,
    change: {
      ciphertext: (() => {
        const bytes = Buffer.from(items[1].ciphertext, "base64url");
        bytes[20] ^= 0x01;
        return b64u(bytes);
      })()
    }
  },
  {
    note: "login ciphertext moved into the vault collection",
    item: 0,
    change: { collection: "vault", collectionKey: b64u(collectionKeys.vault), itemId: API_KEY_ID }
  }
];

// --- Encrypted backup (design.md: Backups) -------------------------------------

const BACKUP_ID = "6c2f8e1a-3b5d-4a7c-9e0f-1d2c3b4a5f6e";
const backupAccount = accounts[0];
const backupContents = {
  createdAt: "2026-11-26T12:00:00.000Z",
  keysetVersion: 2,
  collections: Object.fromEntries(
    collections.map((entry) => [entry.collection, { wrappedKey: entry.wrappedKey, writeVerifier: entry.writeVerifier }])
  ),
  items: items.map((entry) => ({
    id: entry.itemId,
    collection: entry.collection,
    rowVersion: entry.rowVersion,
    ciphertext: entry.ciphertext,
    createdAt: "2026-01-02T03:04:05.000Z",
    updatedAt: "2026-02-03T04:05:06.000Z"
  }))
};
const backupNonce = fixed("backup-nonce", 12);
const backupKey = hkdf(Buffer.from(backupAccount.muk, "base64url"), EMPTY, utf8(`relocker/v1/backup/${backupAccount.keysetId}`));
const backupJson = utf8(JSON.stringify(backupContents));
const backupPlaintext = Buffer.concat([backupJson, Buffer.alloc(Math.ceil(backupJson.length / 4096) * 4096 - backupJson.length, 0x20)]);
const backup = {
  note: "a backup of the item vectors, under the first account's muk",
  account: 0,
  backupKey: b64u(backupKey),
  nonce: b64u(backupNonce),
  contents: backupContents,
  paddedLength: backupPlaintext.length,
  file: {
    format: "relocker-backup",
    version: 1,
    keysetId: backupAccount.keysetId,
    kdf: backupAccount.kdf,
    backupId: BACKUP_ID,
    ciphertext: b64u(seal(backupKey, backupNonce, backupPlaintext, utf8(`relocker/v1/backup/${backupAccount.keysetId}/${BACKUP_ID}`)))
  }
};

const vectors = {
  description:
    "Relocker v1 test vectors. Generated by packages/crypto/scripts/generate-vectors.mjs (node:crypto). Binary values are unpadded base64url unless the key ends in Hex.",
  nfkd,
  secretKey,
  accounts,
  collections,
  items,
  itemRejections,
  sshPublicKeys,
  passkeys,
  backup
};

writeFileSync(OUTPUT, `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`Wrote ${OUTPUT.pathname}`);
