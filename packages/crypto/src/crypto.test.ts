import { describe, expect, it } from "vitest";

import {
  COLLECTIONS,
  DEFAULT_KDF_ITERATIONS,
  MAX_ITEM_PLAINTEXT_BYTES,
  MIN_KDF_ITERATIONS,
  assertItemPayload,
  assertKdfParams,
  authVerifier,
  base64UrlToBytes,
  bytesToBase64Url,
  checkNewMasterPassword,
  collectionForType,
  decryptItem,
  deriveAccountKeys,
  encryptItem,
  formatSecretKey,
  generateCollectionKey,
  generateSecretKey,
  isRelockerCryptoError,
  newKdfParams,
  paddedLength,
  parseSecretKey,
  timingSafeEqual,
  unwrapCollectionKey,
  wrapCollectionKey,
  writeVerifier,
  type ItemPayload,
  type KdfParams
} from "./index.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { base32Decode, base32Encode } from "./encoding.js";
import { deriveItemKey, encodeItemPlaintext, itemAad } from "./items.js";
import { masterPasswordBytes } from "./master-password.js";
import { aesGcmSeal } from "./primitives.js";
import { isAssignedInBaseline } from "./unicode-baseline.js";

const KEYSET_ID = "3f6c2a9e-8b1d-4c7a-9e2f-5d4b3a2c1f0e";
const ITEM_ID = "7d9a3b2c-1e4f-4a6b-8c5d-9e0f1a2b3c4d";

const errorCode = (code: Parameters<typeof isRelockerCryptoError>[1]) => (error: unknown) =>
  isRelockerCryptoError(error, code);

describe("base64url", () => {
  it("round-trips every length", () => {
    for (let length = 0; length < 40; length += 1) {
      const bytes = crypto.getRandomValues(new Uint8Array(length));
      expect(base64UrlToBytes(bytesToBase64Url(bytes))).toEqual(bytes);
    }
  });

  it.each([
    ["padding", "AQ=="],
    ["standard alphabet", "+/8"],
    ["impossible length", "A"],
    ["non-zero trailing bits", "AR"],
    ["whitespace", "AQ "]
  ])("rejects %s", (_, text) => {
    expect(() => base64UrlToBytes(text)).toThrow();
  });
});

describe("base32", () => {
  it("round-trips every length", () => {
    for (let length = 0; length < 40; length += 1) {
      const bytes = crypto.getRandomValues(new Uint8Array(length));
      expect(base32Decode(base32Encode(bytes))).toEqual(bytes);
    }
  });

  it("matches RFC 4648 test vectors without padding", () => {
    const cases: [string, string][] = [
      ["f", "MY"],
      ["fo", "MZXQ"],
      ["foo", "MZXW6"],
      ["foob", "MZXW6YQ"],
      ["fooba", "MZXW6YTB"],
      ["foobar", "MZXW6YTBOI"]
    ];
    for (const [plain, encoded] of cases) {
      expect(base32Encode(new TextEncoder().encode(plain))).toBe(encoded);
    }
  });

  it("rejects non-zero trailing bits", () => {
    expect(() => base32Decode("MZ")).toThrow();
  });
});

describe("timingSafeEqual", () => {
  it("compares content and length", () => {
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0]))).toBe(false);
  });
});

describe("master password policy", () => {
  it("accepts a long passphrase", () => {
    expect(checkNewMasterPassword("lantern orbit velvet canyon quiet maple")).toBeNull();
  });

  it.each([
    ["empty", ""],
    ["surrounding_whitespace", " lantern orbit velvet canyon"],
    ["surrounding_whitespace", "lantern orbit velvet canyon "],
    ["control_character", "lantern orbit\nvelvet canyon quiet"],
    ["unpaired_surrogate", "lantern orbit velvet canyon \ud800"],
    ["unassigned_character", "lantern orbit velvet canyon ͸"],
    ["too_short", "short passphrase"]
  ])("reports %s", (problem, password) => {
    expect(checkNewMasterPassword(password)).toBe(problem);
  });

  it("counts code points, not UTF-16 units", () => {
    expect(checkNewMasterPassword("🦊".repeat(19))).toBe("too_short");
    expect(checkNewMasterPassword("🦊".repeat(20))).toBeNull();
  });

  // Each of these normalized differently in the Swift core than here (security
  // review, December 2026): a vault set up with one couldn't be unlocked there.
  const unstable = [
    0x0344, 0x0385, 0x0f73, 0x0f75, 0x0f77, 0x0f79, 0x0f81, 0x1fc1, 0x1fcd, 0x1fce, 0x1fcf, 0x1fdd, 0x1fde,
    0x1fdf, 0x1fed, 0x1fee, 0x1ffd, 0xfc5e, 0xfc5f, 0xfc60, 0xfc61, 0xfc62, 0xfc63, 0xfcf2, 0xfcf3, 0xfcf4,
    0xff9e, 0xff9f
  ];

  it.each(unstable.map((codePoint) => [codePoint.toString(16).toUpperCase().padStart(4, "0"), codePoint]))(
    "refuses U+%s, whose decomposition implementations order differently",
    (_, codePoint) => {
      const password = `lantern orbit ${String.fromCodePoint(codePoint)}\u0323 velvet canyon`;
      expect(checkNewMasterPassword(password)).toBe("unstable_character");
    }
  );

  it.each([
    ["a spacing acute accent", "don\u00b4t forget the lantern"],
    ["a spacing diaeresis", "lantern \u00a8 orbit velvet canyon"],
    ["a spacing voiced sound mark", "lantern orbit \u309b velvet canyon"],
    ["a Greek spacing accent", "Κωδικός \u0385 για το χρηματοκιβώτιο"],
    ["a halfwidth voiced mark after a mark", "パスワード ｶ\u0323\uff9e halfwidth voiced mark"],
    ["a doubled Tibetan vowel sign", "\u0f40\u0f73\u0f73 tibetan vowel signs doubled"]
  ])("refuses %s", (_, password) => {
    expect(checkNewMasterPassword(password)).toBe("unstable_character");
  });

  it.each([
    ["Todhri (Unicode 16)", "todhri letter \u{105c9} in a long passphrase"],
    ["Todhri (Unicode 16)", "todhri letter \u{105e4} in a long passphrase"],
    ["Garay (Unicode 16)", "garay \u{10d50}\u{10d51} in a long passphrase"],
    ["a Latin letter from Unicode 16", "rams horn \ua7cb in a long passphrase"]
  ])("refuses a character newer than Unicode 15.1: %s", (_, password) => {
    expect(checkNewMasterPassword(password)).toBe("too_new_character");
  });

  it.each([
    ["French", "Où est la bibliothèque, s'il vous plaît"],
    ["French, typed decomposed", "Où est la bibliothèque, s'il vous plaît".normalize("NFD")],
    ["German", "Größere Äpfel über die Straße tragen"],
    ["Spanish", "¿Dónde está la estación, señor?"],
    ["Vietnamese", "Tiếng Việt có dấu rất đẹp và dài"],
    ["Greek", "Καλημέρα κόσμε, τι κάνεις σήμερα"],
    ["Russian", "съешь же ещё этих мягких французских булок"],
    ["Japanese", "がぎぐげご パスワード ひらがな カタカナ ばびぶべぼ"],
    ["Korean", "비밀번호는 아주 길어야 합니다 정말로"],
    ["Chinese", "我的主密码应该足够长而且很难猜到所以多写几个字"],
    ["Thai, with sara am", "น้\u0e33ใจไมตรี ท\u0e33ดีได้ดี ขอบคุณมาก"],
    ["Lao, with am", "ຂອບໃຈຫຼາຍໆ ນ້\u0eb3ໃຈ ສະບາຍດີ ເພື່ອນ"],
    ["Hindi, with a precomposed nukta letter", "\u0958िला ज़मीन फ़ोन बहुत अच्छा है"],
    ["Bengali and Tamil vowel signs", "ক\u09cbথায় যাচ্ছো க\u0bcaடுங்கள் நன்றி"],
    ["Hebrew with points", "שָׁלוֹם עֲלֵיכֶם חברים יקרים"],
    ["Arabic with vowel marks", "مَرْحَبًا بِكُمْ فِي الْبَيْتِ"],
    ["Tibetan", "བཀྲ་ཤིས་བདེ་ལེགས། ཐུགས་རྗེ་ཆེ།"],
    ["emoji with joiners, skin tones and flags", "👩🏽‍💻 and 👨‍👩‍👧‍👦 and flags 🇯🇵 🇨🇶 🏳️‍🌈"],
    ["an emoji from Unicode 16", "face with bags under eyes \u{1fae9} passphrase"],
    ["CJK Extension I (Unicode 15.1)", "rare ideographs \u{2ebf0}\u{2ebf1} in a passphrase"],
    ["fullwidth letters, ligatures and superscripts", "ＡＢＣ\u3000ｆｕｌｌｗｉｄｔｈ ﬁne x² ½ ™ № ①"],
    ["ASCII punctuation", "c0rrect-h0rse_b@ttery~st^ple`'\""]
  ])("accepts ordinary text: %s", (_, password) => {
    expect(checkNewMasterPassword(password)).toBeNull();
  });

  it("applies only when choosing: unlocking still takes any password", () => {
    for (const password of ["don\u00b4t forget the lantern", "todhri letter \u{105c9} in a long passphrase"]) {
      expect(checkNewMasterPassword(password)).not.toBeNull();
      expect(masterPasswordBytes(password)).toEqual(new TextEncoder().encode(password.normalize("NFKD")));
    }
  });
});

describe("the Unicode 15.1 baseline", () => {
  const isCharacter = (text: string) => !/[\p{Co}\p{Cs}\p{Cn}]/u.test(text);

  it("holds exactly Unicode 15.1's characters, all of which this engine knows", () => {
    let characters = 0;
    let unknown = 0;
    let newer = 0;
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      const text = String.fromCodePoint(codePoint);
      if (isAssignedInBaseline(codePoint)) {
        if (/\p{Cn}/u.test(text)) unknown += 1;
        if (isCharacter(text)) characters += 1;
      } else if (isCharacter(text)) {
        newer += 1;
      }
    }
    expect(unknown).toBe(0);
    // Unicode 15.1 has 149,813 characters, plus the 65 controls Unicode doesn't count.
    expect(characters).toBe(149_813 + 65);
    // What this engine knows beyond 15.1: 16.0 added 5,185 characters, 17.0 another 4,803.
    const added: Record<string, number> = { "15.1": 0, "16.0": 5_185, "17.0": 5_185 + 4_803 };
    const version = process.versions.unicode;
    if (version !== undefined && version in added) {
      expect(newer).toBe(added[version]);
    }
  });

  it("includes private use and leaves out noncharacters", () => {
    expect(isAssignedInBaseline(0xe000)).toBe(true);
    expect(isAssignedInBaseline(0x10fffd)).toBe(true);
    expect(isAssignedInBaseline(0xfdd0)).toBe(false);
    expect(isAssignedInBaseline(0xffff)).toBe(false);
    expect(isAssignedInBaseline(0x110000)).toBe(false);
  });
});

describe("printable keys", () => {
  it.each<[string, (key: Uint8Array) => Promise<string>, (text: string) => Promise<Uint8Array>]>([
    ["Secret Key", formatSecretKey, parseSecretKey]
  ])("accept the %s in any case, with or without spaces and hyphens", async (_, format, parse) => {
    const key = generateSecretKey();
    const text = await format(key);
    for (const spelling of [
      text,
      text.toLowerCase(),
      text.replaceAll("-", ""),
      text.replaceAll("-", " "),
      text.replaceAll("-", "\t"),
      ` ${text.replaceAll("-", "\n")}\r\n`,
      text.replaceAll("-", "--"),
      `${text.slice(0, 4)} - ${text.slice(5)}`
    ]) {
      expect(await parse(spelling)).toEqual(key);
    }
  });

  it.each<[string, (key: Uint8Array) => Promise<string>, (text: string) => Promise<Uint8Array>]>([
    ["Secret Key", formatSecretKey, parseSecretKey]
  ])("refuse the %s with any character outside ASCII, as the Swift parser does", async (_, format, parse) => {
    const text = await format(generateSecretKey());
    for (const spelling of [
      `\ufeff${text}`,
      `${text}\u0085`,
      text.replaceAll("-", "\u00a0"),
      text.replace("-", "\u3000"),
      text.replace("-", "\u2028"),
      text.replace("-", "\u2011")
    ]) {
      await expect(parse(spelling)).rejects.toSatisfy(errorCode("invalid_format"));
    }
  });

  it("refuse letters that only case mapping or canonical equivalence turn into the prefix", async () => {
    const text = await formatSecretKey(generateSecretKey());
    // ſ uppercases to S here; Swift compared the Kelvin sign equal to K.
    for (const spelling of [`rl\u017fk${text.slice(4)}`, `RLS\u212a${text.slice(4)}`]) {
      await expect(parseSecretKey(spelling)).rejects.toSatisfy(errorCode("invalid_format"));
    }
  });
});

describe("package entry points", () => {
  it("never export the nonce-taking sealers, which only test vectors may use", async () => {
    const manifest = JSON.parse(
      readFileSync(fileURLToPath(new URL("../package.json", import.meta.url)), "utf8")
    ) as { exports: Record<string, string> };
    const entries: Record<string, Record<string, unknown>> = {
      ".": await import("@relocker/crypto"),
      "./encoding": await import("@relocker/crypto/encoding"),
      "./hosts": await import("@relocker/crypto/hosts"),
      "./primitives": await import("@relocker/crypto/primitives"),
      "./totp": await import("@relocker/crypto/totp")
    };
    expect(Object.keys(entries).sort()).toEqual(Object.keys(manifest.exports).sort());
    for (const exported of Object.values(entries)) {
      expect(Object.keys(exported).filter((name) => /WithNonce$/u.test(name))).toEqual([]);
    }
    expect(entries["./primitives"]).toHaveProperty("aesGcmSeal");
    expect(entries["./primitives"]).toHaveProperty("sha256");
  });
});

describe("KDF parameters", () => {
  const salt = new Uint8Array(16);

  it("defaults to a fresh salt and the default cost", () => {
    const params = newKdfParams();
    expect(params.iterations).toBe(DEFAULT_KDF_ITERATIONS);
    expect(params.salt).toHaveLength(16);
    expect(newKdfParams().salt).not.toEqual(params.salt);
  });

  it.each<[string, KdfParams]>([
    ["too few iterations", { algorithm: "pbkdf2-sha256", iterations: MIN_KDF_ITERATIONS - 1, salt }],
    ["too many iterations", { algorithm: "pbkdf2-sha256", iterations: 10_000_001, salt }],
    ["fractional iterations", { algorithm: "pbkdf2-sha256", iterations: 600_000.5, salt }],
    ["short salt", { algorithm: "pbkdf2-sha256", iterations: MIN_KDF_ITERATIONS, salt: new Uint8Array(8) }],
    ["unknown algorithm", { algorithm: "argon2id" as "pbkdf2-sha256", iterations: MIN_KDF_ITERATIONS, salt }]
  ])("rejects %s, whatever a server sends", (_, params) => {
    expect(() => assertKdfParams(params)).toThrow();
  });
});

describe("collections", () => {
  it("maps every type to exactly one collection", () => {
    expect(collectionForType("login")).toBe("logins");
    expect(collectionForType("passkey")).toBe("passkeys");
    expect(collectionForType("api_key")).toBe("vault");
    expect(collectionForType("certificate")).toBe("vault");
    expect(collectionForType("note")).toBe("vault");
  });
});

describe("padding", () => {
  it.each([
    [0, 512],
    [512, 512],
    [513, 1024],
    [4096, 4096],
    [4097, 8192],
    [MAX_ITEM_PLAINTEXT_BYTES, MAX_ITEM_PLAINTEXT_BYTES]
  ])("pads %i bytes to %i", (length, expected) => {
    expect(paddedLength(length)).toBe(expected);
  });

  it("refuses items over the cap", () => {
    expect(() => paddedLength(MAX_ITEM_PLAINTEXT_BYTES + 1)).toThrow(
      expect.objectContaining({ code: "item_too_large" })
    );
  });
});

describe("end to end with fresh keys", () => {
  const login: ItemPayload = {
    v: 1,
    type: "login",
    title: "Example",
    favorite: false,
    archived: false,
    hosts: [{ host: "example.com", match: "domain" }],
    username: "owner",
    password: "hunter2-but-longer"
  };

  it("sets up an account, wraps every collection key and round-trips an item", async () => {
    const secretKey = generateSecretKey();
    const kdf = newKdfParams(MIN_KDF_ITERATIONS);
    const masterPassword = "lantern orbit velvet canyon quiet maple";
    const keys = await deriveAccountKeys({ masterPassword, secretKey, keysetId: KEYSET_ID, kdf });

    // Signing in again derives the same keys; a wrong password does not.
    const again = await deriveAccountKeys({ masterPassword, secretKey, keysetId: KEYSET_ID, kdf });
    expect(await authVerifier(again.authKey)).toBe(await authVerifier(keys.authKey));
    const wrong = await deriveAccountKeys({
      masterPassword: `${masterPassword}!`,
      secretKey,
      keysetId: KEYSET_ID,
      kdf
    });
    expect(await authVerifier(wrong.authKey)).not.toBe(await authVerifier(keys.authKey));

    for (const collection of COLLECTIONS) {
      const collectionKey = generateCollectionKey();
      const wrappedKey = await wrapCollectionKey({ muk: keys.muk, keysetId: KEYSET_ID, collection, collectionKey });
      const unwrapped = await unwrapCollectionKey({ muk: keys.muk, keysetId: KEYSET_ID, collection, wrappedKey });
      expect(await writeVerifier(unwrapped)).toBe(await writeVerifier(collectionKey));
      await expect(
        unwrapCollectionKey({ muk: wrong.muk, keysetId: KEYSET_ID, collection, wrappedKey })
      ).rejects.toSatisfy(errorCode("decrypt_failed"));
    }

    const collectionKey = generateCollectionKey();
    const locator = { keysetId: KEYSET_ID, collection: "logins" as const, itemId: ITEM_ID, rowVersion: 1 };
    const ciphertext = await encryptItem({ ...locator, collectionKey, payload: login });
    await expect(decryptItem({ ...locator, collectionKey, ciphertext })).resolves.toEqual(login);
    // Two encryptions of the same item never share a nonce or ciphertext.
    expect(await encryptItem({ ...locator, collectionKey, payload: login })).not.toBe(ciphertext);
  });

  it("refuses to encrypt a type into the wrong collection", async () => {
    await expect(
      encryptItem({
        keysetId: KEYSET_ID,
        collection: "vault",
        itemId: ITEM_ID,
        rowVersion: 1,
        collectionKey: generateCollectionKey(),
        payload: login
      })
    ).rejects.toSatisfy(errorCode("invalid_payload"));
  });

  it("refuses malformed locators", async () => {
    const base = {
      keysetId: KEYSET_ID,
      collection: "logins" as const,
      itemId: ITEM_ID,
      rowVersion: 1,
      collectionKey: generateCollectionKey(),
      payload: login
    };
    for (const change of [
      { itemId: ITEM_ID.toUpperCase() },
      { keysetId: "not-a-uuid" },
      { rowVersion: 0 },
      { rowVersion: 1.5 }
    ]) {
      await expect(encryptItem({ ...base, ...change })).rejects.toSatisfy(errorCode("invalid_parameters"));
    }
  });
});

describe("passkey payloads", () => {
  const passkey = {
    v: 1,
    type: "passkey",
    title: "owner@example.com on example.com",
    favorite: false,
    archived: false,
    rpId: "example.com",
    credentialId: "AQID",
    userHandle: "BAUG",
    userName: "owner@example.com",
    userDisplayName: "Owner",
    publicKeyCose: "pQE",
    privateKeyPkcs8: "MIGH"
  };

  it.each(["ES256", "ES384", "RS256"])("accepts %s", (algorithm) => {
    expect(() => assertItemPayload({ ...passkey, algorithm }, "passkeys")).not.toThrow();
  });

  it.each([["EdDSA"], ["ES512"], ["PS256"], ["es384"], [-35], [undefined]])("refuses the key type %s", (algorithm) => {
    expect(() => assertItemPayload({ ...passkey, algorithm }, "passkeys")).toThrow("Unsupported passkey algorithm.");
  });
});

describe("agent collection payloads", () => {
  const agentKey: ItemPayload = {
    v: 1,
    type: "ssh_key",
    title: "Mac mini agents",
    favorite: false,
    archived: false,
    algorithm: "ecdsa-p384",
    publicKey: "ecdsa-sha2-nistp384 AAAA relocker agent",
    fingerprint: `SHA256:${"A".repeat(43)}`,
    role: "agent",
    storage: "secure_enclave",
    deviceId: "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0",
    keychainTag: "dev.relocker.agent-key.1",
    purposes: ["git_signing"]
  };

  it("round-trips an SSH key and a GitHub App in the agent collection, and nowhere else", async () => {
    const collectionKey = generateCollectionKey();
    const locator = { keysetId: KEYSET_ID, collection: "agent" as const, itemId: ITEM_ID, rowVersion: 1 };
    const ciphertext = await encryptItem({ ...locator, collectionKey, payload: agentKey });
    await expect(decryptItem({ ...locator, collectionKey, ciphertext })).resolves.toEqual(agentKey);
    await expect(
      encryptItem({ ...locator, collection: "vault", collectionKey, payload: agentKey })
    ).rejects.toSatisfy(errorCode("invalid_payload"));
    expect(collectionForType("ssh_key")).toBe("agent");
    expect(collectionForType("github_app")).toBe("agent");
  });

  it.each(["ecdsa-p256", "ecdsa-p384", "ed25519", "rsa"] as const)("accepts a vault-held %s key", (algorithm) => {
    const { deviceId: _deviceId, keychainTag: _keychainTag, ...rest } = agentKey as unknown as Record<string, unknown>;
    expect(() =>
      assertItemPayload(
        { ...rest, algorithm, role: "personal", storage: "vault", privateKeyOpenSsh: "-----", purposes: ["login"] },
        "agent"
      )
    ).not.toThrow();
  });

  it.each<[string, Record<string, unknown>]>([
    ["an agent key that can sign in", { purposes: ["git_signing", "login"] }],
    ["a Secure Enclave key that isn't P-384", { algorithm: "ed25519" }],
    ["a Secure Enclave key on P-256, a 256-bit curve", { algorithm: "ecdsa-p256" }],
    ["an SSH key type Relocker doesn't take", { algorithm: "ecdsa-p521" }],
    ["both a keychain tag and a handle", { seKeyHandle: "AAAA" }],
    ["a Secure Enclave key carrying a private key", { privateKeyOpenSsh: "-----" }],
    ["a vault key without its private key", { storage: "vault", deviceId: undefined, keychainTag: undefined }],
    ["no purposes", { purposes: [] }],
    ["a bad fingerprint", { fingerprint: "MD5:00" }],
    ["a pinned host that isn't a fingerprint", { hosts: ["github.com"] }]
  ])("refuses %s", async (_, change) => {
    const payload = { ...agentKey, ...change } as Record<string, unknown>;
    for (const [key, value] of Object.entries(change)) {
      if (value === undefined) delete payload[key];
    }
    await expect(
      encryptItem({
        keysetId: KEYSET_ID,
        collection: "agent",
        itemId: ITEM_ID,
        rowVersion: 1,
        collectionKey: generateCollectionKey(),
        payload: payload as unknown as ItemPayload
      })
    ).rejects.toSatisfy(errorCode("invalid_payload"));
  });

  it.each<[string, Record<string, unknown>]>([
    ["a non-numeric app ID", { appId: "abc" }],
    ["a repository without an owner", { repositories: ["relocker"] }],
    ["no repositories", { repositories: [] }],
    ["an unknown permission level", { permissions: { contents: "admin" } }]
  ])("refuses a GitHub App with %s", async (_, change) => {
    const app = {
      v: 1,
      type: "github_app",
      title: "Agents",
      favorite: false,
      archived: false,
      appId: "123",
      installationId: "456",
      privateKeyPem: "-----BEGIN TEST KEY-----",
      repositories: ["owner/repo"],
      permissions: { contents: "write" },
      ...change
    };
    await expect(
      encryptItem({
        keysetId: KEYSET_ID,
        collection: "agent",
        itemId: ITEM_ID,
        rowVersion: 1,
        collectionKey: generateCollectionKey(),
        payload: app as unknown as ItemPayload
      })
    ).rejects.toSatisfy(errorCode("invalid_payload"));
  });
});

describe("expiry dates", () => {
  it("accept an expiresAt text on API keys and certificates, and refuse anything else there", async () => {
    const collectionKey = generateCollectionKey();
    const locator = { keysetId: KEYSET_ID, collection: "vault" as const, itemId: ITEM_ID, rowVersion: 1 };
    const key: ItemPayload = { v: 1, type: "api_key", title: "k", favorite: false, archived: false, service: "s", secretValue: "v", expiresAt: "2027-01-31" };
    const ciphertext = await encryptItem({ ...locator, collectionKey, payload: key });
    expect(await decryptItem({ ...locator, collectionKey, ciphertext })).toEqual(key);
    const certificate: ItemPayload = { v: 1, type: "certificate", title: "c", favorite: false, archived: false, certificatePem: "PEM", expiresAt: "2027-12-28T23:11:52.000Z" };
    await expect(encryptItem({ ...locator, collectionKey, payload: certificate })).resolves.toBeTypeOf("string");
    await expect(
      encryptItem({ ...locator, collectionKey, payload: { ...key, expiresAt: 20270131 } as unknown as ItemPayload })
    ).rejects.toSatisfy((error) => isRelockerCryptoError(error, "invalid_payload"));
  });
});

describe("items every client can read", () => {
  const note = (change: Record<string, unknown>) =>
    ({ v: 1, type: "note", title: "Note", favorite: false, archived: false, ...change }) as unknown as ItemPayload;
  const locator = { keysetId: KEYSET_ID, collection: "vault" as const, itemId: ITEM_ID, rowVersion: 1 };
  const nested = (depth: number) => {
    let value: unknown = "x";
    for (let level = 0; level < depth; level += 1) value = [value];
    return value;
  };

  // The Swift core refuses JSON holding half of a surrogate pair, which a
  // Swift String can't hold, or nested 64 deep: the Apple apps would list
  // such an item as damaged.
  it.each<[string, Record<string, unknown>]>([
    ["notes ending in half an emoji", { notes: "see you soon \ud83e" }],
    ["a title with a lone low surrogate", { title: "pw\udc00pw" }],
    ["half an emoji in an unknown field", { extra: { deeper: ["\ud83e"] } }],
    ["half an emoji in a field name", { extra: { "\udd8a": "fox" } }],
    ["a value 64 levels deep", { extra: nested(63) }]
  ])("refuses to seal %s", async (_, change) => {
    await expect(encryptItem({ ...locator, collectionKey: generateCollectionKey(), payload: note(change) })).rejects.toSatisfy(
      errorCode("invalid_payload")
    );
    expect(() => assertItemPayload(note(change), "vault")).toThrow(expect.objectContaining({ code: "invalid_payload" }));
  });

  it("refuses half an emoji in a login's hosts", async () => {
    const login: ItemPayload = {
      v: 1,
      type: "login",
      title: "Example",
      favorite: false,
      archived: false,
      hosts: [{ host: "example.com\ud83e", match: "exact" }],
      username: "owner",
      password: "pw"
    };
    await expect(
      encryptItem({ ...locator, collection: "logins", collectionKey: generateCollectionKey(), payload: login })
    ).rejects.toSatisfy(errorCode("invalid_payload"));
  });

  it("seals whole emoji, every script and a value 63 levels deep", async () => {
    const collectionKey = generateCollectionKey();
    const payload = note({ notes: "🦊 👩🏽‍💻 𝔘𝔫𝔦𝔠𝔬𝔡𝔢 \u{10ffff}", extra: nested(62) });
    const ciphertext = await encryptItem({ ...locator, collectionKey, payload });
    await expect(decryptItem({ ...locator, collectionKey, ciphertext })).resolves.toEqual(payload);
  });

  it("still opens an item sealed before the check, so it can be seen and fixed", async () => {
    const collectionKey = generateCollectionKey();
    const payload = note({ notes: "see you soon \ud83e", extra: nested(70) });
    const sealed = await aesGcmSeal(
      await deriveItemKey(collectionKey, locator),
      encodeItemPlaintext(payload),
      itemAad(locator)
    );
    await expect(decryptItem({ ...locator, collectionKey, ciphertext: bytesToBase64Url(sealed) })).resolves.toEqual(payload);
  });

  it("enforces 32-byte key lengths and validates backup contents before sealing", async () => {
    const { deriveAccountKeysFromRoot } = await import("./account-keys.js");
    const { openBackupWithMuk, sealBackup } = await import("./index.js");
    for (const shortKey of [new Uint8Array(0), new Uint8Array(16), new Uint8Array(31), new Uint8Array(33)]) {
      await expect(deriveAccountKeysFromRoot(shortKey)).rejects.toSatisfy(errorCode("invalid_parameters"));
      await expect(authVerifier(shortKey)).rejects.toSatisfy(errorCode("invalid_parameters"));
      await expect(
        sealBackup({
          muk: shortKey,
          keysetId: KEYSET_ID,
          kdf: newKdfParams(MIN_KDF_ITERATIONS),
          contents: {
            createdAt: "2026-12-09T00:00:00.000Z",
            keysetVersion: 1,
            collections: {
              logins: { wrappedKey: "a", writeVerifier: "b" },
              passkeys: { wrappedKey: "a", writeVerifier: "b" },
              vault: { wrappedKey: "a", writeVerifier: "b" }
            },
            items: []
          }
        })
      ).rejects.toSatisfy(errorCode("invalid_parameters"));
    }

    const muk = generateCollectionKey();
    const kdf = newKdfParams(MIN_KDF_ITERATIONS);
    // sealBackup refuses malformed contents (e.g. missing core collection or bad item ID) so it cannot emit an unrestorable file.
    await expect(
      sealBackup({
        muk,
        keysetId: KEYSET_ID,
        kdf,
        contents: {
          createdAt: "2026-12-09T00:00:00.000Z",
          keysetVersion: 1,
          collections: { logins: { wrappedKey: "a", writeVerifier: "b" } },
          items: []
        }
      })
    ).rejects.toSatisfy(errorCode("invalid_payload"));

    const validFile = await sealBackup({
      muk,
      keysetId: KEYSET_ID,
      kdf,
      contents: {
        createdAt: "2026-12-09T00:00:00.000Z",
        keysetVersion: 1,
        collections: {
          logins: { wrappedKey: "a", writeVerifier: "b" },
          passkeys: { wrappedKey: "a", writeVerifier: "b" },
          vault: { wrappedKey: "a", writeVerifier: "b" }
        },
        items: []
      }
    });
    await expect(openBackupWithMuk(validFile, new Uint8Array(16))).rejects.toSatisfy(errorCode("invalid_parameters"));
    await expect(
      openBackupWithMuk({ ...validFile, kdf: { ...validFile.kdf, iterations: 100 } }, muk)
    ).rejects.toSatisfy(errorCode("invalid_parameters"));
  });
});
