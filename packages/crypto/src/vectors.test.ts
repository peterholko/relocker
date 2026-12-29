import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  authVerifier,
  deriveAccountKeysFromRoot,
  deriveRootKey,
  stretchMasterPassword,
  type KdfParams
} from "./account-keys.js";
import {
  unwrapCollectionKey,
  wrapCollectionKeyWithNonce,
  writeProof,
  writeVerifier,
  type Collection
} from "./collections.js";
import { base64UrlToBytes, bytesToBase64Url } from "./encoding.js";
import { isRelockerCryptoError } from "./errors.js";
import {
  decryptItem,
  deriveItemKey,
  encodeItemPlaintext,
  encryptItemWithNonce,
  type ItemPayload,
  type PasskeyAlgorithm
} from "./items.js";
import { masterPasswordBytes } from "./master-password.js";
import { formatSecretKey, parseSecretKey } from "./secret-key.js";
import { encodeSshPublicKey, parseSshPublicKey, type SshPublicKeyMaterial } from "./ssh.js";
import { openBackup, openBackupWithMuk, parseBackupFile, sealBackupWithNonce, type BackupContents, type BackupFile } from "./backup.js";
interface ItemVector {
  note: string;
  keysetId: string;
  collection: Collection;
  itemId: string;
  rowVersion: number;
  collectionKey: string;
  itemKey: string;
  nonce: string;
  payload: ItemPayload;
  paddedLength: number;
  plaintext: string;
  ciphertext: string;
}

interface Vectors {
  nfkd: { note: string; input: string; nfkdUtf8Hex: string }[];
  secretKey: {
    bytes: string;
    text: string;
    acceptedSpellings: string[];
    rejected: { note: string; text: string }[];
  };
  accounts: {
    note: string;
    masterPassword: string;
    secretKey: string;
    keysetId: string;
    kdf: { algorithm: "pbkdf2-sha256"; iterations: number; salt: string };
    stretched: string;
    rootKey: string;
    muk: string;
    authKey: string;
    authVerifier: string;
  }[];
  collections: {
    collection: Collection;
    keysetId: string;
    muk: string;
    collectionKey: string;
    nonce: string;
    wrappedKey: string;
    writeProof: string;
    writeVerifier: string;
  }[];
  items: ItemVector[];
  itemRejections: { note: string; item: number; change: Partial<ItemVector> }[];
  sshPublicKeys: {
    note: string;
    algorithm: "ed25519" | "ecdsa-p256" | "ecdsa-p384" | "rsa";
    publicKey?: string;
    modulus?: string;
    exponent?: string;
    comment: string;
    line: string;
    fingerprint: string;
  }[];
  passkeys: {
    note: string;
    algorithm: PasskeyAlgorithm;
    coseAlgorithm: number;
    rpId: string;
    privateKeyPkcs8: string;
    publicKeyCose: string;
    clientDataHash: string;
    authenticatorData: string;
    signature: string;
  }[];
  backup: {
    account: number;
    backupKey: string;
    nonce: string;
    contents: BackupContents;
    paddedLength: number;
    file: BackupFile;
  };
}

const vectors = JSON.parse(
  readFileSync(new URL("../test-vectors/relocker-v1.json", import.meta.url), "utf8")
) as Vectors;

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const b64u = bytesToBase64Url;
const bytes = base64UrlToBytes;

describe("NFKD vectors", () => {
  it.each(vectors.nfkd)("$note", ({ input, nfkdUtf8Hex }) => {
    expect(hex(masterPasswordBytes(input))).toBe(nfkdUtf8Hex);
  });
});

describe("Secret Key vectors", () => {
  it("formats the reference bytes", async () => {
    await expect(formatSecretKey(bytes(vectors.secretKey.bytes))).resolves.toBe(vectors.secretKey.text);
  });

  it("parses the reference text and its accepted spellings", async () => {
    for (const text of [vectors.secretKey.text, ...vectors.secretKey.acceptedSpellings]) {
      expect(b64u(await parseSecretKey(text))).toBe(vectors.secretKey.bytes);
    }
  });

  it.each(vectors.secretKey.rejected)("rejects: $note", async ({ text }) => {
    await expect(parseSecretKey(text)).rejects.toSatisfy((error) =>
      isRelockerCryptoError(error, "invalid_format")
    );
  });
});

describe("account key vectors", () => {
  it.each(vectors.accounts)("$note", async (vector) => {
    const kdf: KdfParams = { ...vector.kdf, salt: bytes(vector.kdf.salt) };
    const stretched = await stretchMasterPassword(vector.masterPassword, kdf);
    expect(b64u(stretched)).toBe(vector.stretched);

    const rootKey = await deriveRootKey(stretched, await parseSecretKey(vector.secretKey), vector.keysetId);
    expect(b64u(rootKey)).toBe(vector.rootKey);

    const keys = await deriveAccountKeysFromRoot(rootKey);
    expect(b64u(keys.muk)).toBe(vector.muk);
    expect(b64u(keys.authKey)).toBe(vector.authKey);
    await expect(authVerifier(keys.authKey)).resolves.toBe(vector.authVerifier);
  });
});

describe("collection key vectors", () => {
  it.each(vectors.collections)("$collection", async (vector) => {
    const input = {
      muk: bytes(vector.muk),
      keysetId: vector.keysetId,
      collection: vector.collection,
      collectionKey: bytes(vector.collectionKey)
    };
    await expect(wrapCollectionKeyWithNonce(input, bytes(vector.nonce))).resolves.toBe(vector.wrappedKey);
    const unwrapped = await unwrapCollectionKey({ ...input, wrappedKey: vector.wrappedKey });
    expect(b64u(unwrapped)).toBe(vector.collectionKey);
    expect(b64u(await writeProof(unwrapped))).toBe(vector.writeProof);
    await expect(writeVerifier(unwrapped)).resolves.toBe(vector.writeVerifier);
  });

  it("refuses a wrapped key under another collection's label", async () => {
    const [logins] = vectors.collections;
    await expect(
      unwrapCollectionKey({
        muk: bytes(logins!.muk),
        keysetId: logins!.keysetId,
        collection: "vault",
        wrappedKey: logins!.wrappedKey
      })
    ).rejects.toSatisfy((error) => isRelockerCryptoError(error, "decrypt_failed"));
  });
});

function itemInput(vector: ItemVector) {
  return {
    keysetId: vector.keysetId,
    collection: vector.collection,
    itemId: vector.itemId,
    rowVersion: vector.rowVersion,
    collectionKey: bytes(vector.collectionKey)
  };
}

describe("item vectors", () => {
  it.each(vectors.items)("$note", async (vector) => {
    const input = itemInput(vector);
    expect(b64u(await deriveItemKey(input.collectionKey, input))).toBe(vector.itemKey);

    const plaintext = encodeItemPlaintext(vector.payload);
    expect(plaintext.length).toBe(vector.paddedLength);
    expect(b64u(plaintext)).toBe(vector.plaintext);

    await expect(
      encryptItemWithNonce({ ...input, payload: vector.payload }, bytes(vector.nonce))
    ).resolves.toBe(vector.ciphertext);
    await expect(decryptItem({ ...input, ciphertext: vector.ciphertext })).resolves.toEqual(vector.payload);
  });

  it.each(vectors.itemRejections)("rejects: $note", async ({ item, change }) => {
    const vector = { ...vectors.items[item]!, ...change };
    await expect(
      decryptItem({ ...itemInput(vector), ciphertext: vector.ciphertext })
    ).rejects.toSatisfy((error) => isRelockerCryptoError(error, "decrypt_failed"));
  });
});

describe("OpenSSH public key vectors", () => {
  it.each(vectors.sshPublicKeys)("$note", async (vector) => {
    const material: SshPublicKeyMaterial =
      vector.algorithm === "rsa"
        ? { algorithm: "rsa", modulus: bytes(vector.modulus!), exponent: bytes(vector.exponent!) }
        : { algorithm: vector.algorithm, publicKey: bytes(vector.publicKey!) };
    const encoded = await encodeSshPublicKey(material, vector.comment);
    expect(encoded.line).toBe(vector.line);
    expect(encoded.fingerprint).toBe(vector.fingerprint);
    const parsed = await parseSshPublicKey(vector.line);
    expect(parsed.fingerprint).toBe(vector.fingerprint);
    expect(parsed.comment).toBe(vector.comment);
  });
});

/** A COSE_Key's entries: a CBOR map from small integers to integers or byte strings (RFC 8949). */
function decodeCoseKey(cose: Uint8Array): Map<number, number | Uint8Array> {
  let offset = 0;
  const head = (): [number, number] => {
    const first = cose[offset++]!;
    const info = first & 0x1f;
    if (info < 24) return [first >> 5, info];
    const size = info - 23; // 24 is one more byte, 25 is two
    let value = 0;
    for (let index = 0; index < size; index += 1) value = value * 256 + cose[offset++]!;
    return [first >> 5, value];
  };
  const [major, count] = head();
  expect(major).toBe(5);
  const entries = new Map<number, number | Uint8Array>();
  for (let index = 0; index < count; index += 1) {
    const [keyMajor, keyValue] = head();
    const key = keyMajor === 0 ? keyValue : -1 - keyValue;
    const [valueMajor, value] = head();
    if (valueMajor === 2) {
      entries.set(key, cose.slice(offset, offset + value));
      offset += value;
    } else {
      entries.set(key, valueMajor === 0 ? value : -1 - value);
    }
  }
  expect(offset).toBe(cose.length);
  return entries;
}

describe("passkey vectors", () => {
  const HASH = { ES256: "sha256", ES384: "sha384", RS256: "sha256" } as const;

  it("has one vector and one item for each key type", () => {
    const algorithms = vectors.passkeys.map((vector) => vector.algorithm).sort();
    expect(algorithms).toEqual(["ES256", "ES384", "RS256"]);
    const inItems = vectors.items.flatMap((item) => (item.payload.type === "passkey" ? [item.payload.algorithm] : []));
    expect(inItems.sort()).toEqual(algorithms);
  });

  it.each(vectors.passkeys)("$note", (vector) => {
    const privateKey = createPrivateKey({ key: Buffer.from(bytes(vector.privateKeyPkcs8)), format: "der", type: "pkcs8" });
    const publicKey = createPublicKey(privateKey);
    const jwk = publicKey.export({ format: "jwk" });

    // The COSE key carries this key's public numbers, under the algorithm the vector names.
    const cose = decodeCoseKey(bytes(vector.publicKeyCose));
    expect(cose.get(3)).toBe(vector.coseAlgorithm);
    const number = (label: number) => bytesToBase64Url(cose.get(label) as Uint8Array);
    if (vector.algorithm === "RS256") {
      expect(cose.get(1)).toBe(3);
      expect([number(-1), number(-2)]).toEqual([jwk.n, jwk.e]);
      expect((cose.get(-1) as Uint8Array).length * 8).toBe(3072);
    } else {
      expect([cose.get(1), cose.get(-1)]).toEqual([2, vector.algorithm === "ES256" ? 1 : 2]);
      expect([number(-2), number(-3)]).toEqual([jwk.x, jwk.y]);
      expect(jwk.crv).toBe(vector.algorithm === "ES256" ? "P-256" : "P-384");
    }

    // The signature is over authenticatorData || clientDataHash, as a site checks an assertion.
    const message = Buffer.concat([bytes(vector.authenticatorData), bytes(vector.clientDataHash)]);
    const signature = Buffer.from(bytes(vector.signature));
    expect(verify(HASH[vector.algorithm], message, publicKey, signature)).toBe(true);
    expect(verify(HASH[vector.algorithm], Buffer.concat([message, Buffer.from([0])]), publicKey, signature)).toBe(false);
    if (vector.algorithm === "RS256") {
      // PKCS#1 v1.5 has no randomness, so every client must produce these exact bytes.
      expect(sign("sha256", message, privateKey).equals(signature)).toBe(true);
    }
  });
});

describe("backup vectors", () => {
  const vector = vectors.backup;
  const account = vectors.accounts[vector.account]!;
  const muk = base64UrlToBytes(account.muk);

  it("reproduces the reference backup byte for byte", async () => {
    const file = await sealBackupWithNonce(
      {
        muk,
        keysetId: account.keysetId,
        kdf: { algorithm: "pbkdf2-sha256", iterations: account.kdf.iterations, salt: base64UrlToBytes(account.kdf.salt) },
        contents: vector.contents,
        backupId: vector.file.backupId
      },
      base64UrlToBytes(vector.nonce)
    );
    expect(file).toEqual(vector.file);
  });

  it("opens with the account's master password and Secret Key, and only with them", async () => {
    const file = parseBackupFile(JSON.stringify(vector.file));
    const secretKey = await parseSecretKey(account.secretKey);
    const { contents, keys } = await openBackup(file, { masterPassword: account.masterPassword, secretKey });
    expect(contents).toEqual(vector.contents);
    expect(bytesToBase64Url(keys.authKey)).toBe(account.authKey);
    await expect(openBackup(file, { masterPassword: "not the password at all", secretKey })).rejects.toSatisfy((error) =>
      isRelockerCryptoError(error, "decrypt_failed")
    );
    await expect(openBackupWithMuk({ ...file, backupId: crypto.randomUUID() }, muk)).rejects.toSatisfy((error) =>
      isRelockerCryptoError(error, "decrypt_failed")
    );
    expect(() => parseBackupFile(JSON.stringify({ ...vector.file, version: 2 }))).toThrow(/newer version/u);
    expect(() => parseBackupFile("{}")).toThrow();
  });
});
