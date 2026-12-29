import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { base64UrlToBytes } from "./encoding.js";
import { isRelockerCryptoError } from "./errors.js";
import { encodeSshPublicKey, parseSshPublicKey, type SshPublicKeyMaterial } from "./ssh.js";

const hasSshKeygen = !spawnSync("ssh-keygen", ["-?"]).error;
const workDir = mkdtempSync(join(tmpdir(), "relocker-ssh-test-"));

afterAll(() => {
  rmSync(workDir, { recursive: true, force: true });
});

/** What the real ssh-keygen says about a public key line: [fingerprint, type]. */
function sshKeygenFingerprint(line: string): [string, string] {
  const file = join(workDir, `key-${Math.random().toString(36).slice(2)}.pub`);
  writeFileSync(file, `${line}\n`);
  const output = execFileSync("ssh-keygen", ["-l", "-E", "sha256", "-f", file], { encoding: "utf8" }).trim();
  const match = /^\d+ (SHA256:\S+) .*\((\S+)\)$/u.exec(output);
  if (!match) {
    throw new Error(`Unexpected ssh-keygen output: ${output}`);
  }
  return [match[1]!, match[2]!];
}

async function webCryptoMaterial(
  algorithm: "ed25519" | "ecdsa-p256" | "ecdsa-p384" | "rsa",
  rsaBits = 3072
): Promise<SshPublicKeyMaterial> {
  if (algorithm === "ed25519") {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    return { algorithm, publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)) };
  }
  if (algorithm === "ecdsa-p256" || algorithm === "ecdsa-p384") {
    const namedCurve = algorithm === "ecdsa-p256" ? "P-256" : "P-384";
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve }, true, ["sign", "verify"]);
    return { algorithm, publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)) };
  }
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: rsaBits, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"]
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { algorithm, modulus: base64UrlToBytes(jwk.n!), exponent: base64UrlToBytes(jwk.e!) };
}

const SSH_KEYGEN_TYPES = { ed25519: "ED25519", "ecdsa-p256": "ECDSA", "ecdsa-p384": "ECDSA", rsa: "RSA" } as const;

describe.skipIf(!hasSshKeygen)("OpenSSH public keys, checked against ssh-keygen", () => {
  it.each(["ed25519", "ecdsa-p256", "ecdsa-p384", "rsa"] as const)("encodes %s keys ssh-keygen accepts, with its fingerprint", async (algorithm) => {
    const key = await encodeSshPublicKey(await webCryptoMaterial(algorithm), "relocker test key");
    const [fingerprint, type] = sshKeygenFingerprint(key.line);
    expect(key.fingerprint).toBe(fingerprint);
    expect(type).toBe(SSH_KEYGEN_TYPES[algorithm]);
    expect(key.line.endsWith(" relocker test key")).toBe(true);
    // Parsing our own output gives the same key back.
    expect((await parseSshPublicKey(key.line)).fingerprint).toBe(fingerprint);
  });

  it.each([
    ["ed25519", ["-t", "ed25519"]],
    ["ecdsa-p256", ["-t", "ecdsa", "-b", "256"]],
    ["ecdsa-p384", ["-t", "ecdsa", "-b", "384"]],
    ["rsa", ["-t", "rsa", "-b", "3072"]]
  ] as const)("parses %s keys made by ssh-keygen", async (algorithm, args) => {
    const file = join(workDir, `generated-${algorithm}`);
    execFileSync("ssh-keygen", [...args, "-N", "", "-q", "-C", "made by ssh-keygen", "-f", file]);
    const line = readFileSync(`${file}.pub`, "utf8").trim();
    const parsed = await parseSshPublicKey(line);
    expect(parsed.algorithm).toBe(algorithm);
    expect(parsed.comment).toBe("made by ssh-keygen");
    expect(parsed.fingerprint).toBe(sshKeygenFingerprint(line)[0]);
    expect(parsed.line).toBe(line);
  });

  it.each([
    ["a P-521 key, a type Relocker doesn't support", ["-t", "ecdsa", "-b", "521"]],
    ["an RSA key under 3072 bits", ["-t", "rsa", "-b", "2048"]]
  ] as const)("refuses %s", async (name, args) => {
    const file = join(workDir, `refused-${name.split(" ")[1]}`);
    execFileSync("ssh-keygen", [...args, "-N", "", "-q", "-f", file]);
    await expect(parseSshPublicKey(readFileSync(`${file}.pub`, "utf8"))).rejects.toSatisfy((error) =>
      isRelockerCryptoError(error, "invalid_format")
    );
  });
});

describe("OpenSSH public key parsing", () => {
  it("refuses a blob that doesn't match its declared type", async () => {
    const key = await encodeSshPublicKey(await webCryptoMaterial("ed25519"));
    const lying = key.line.replace("ssh-ed25519", "ssh-rsa");
    await expect(parseSshPublicKey(lying)).rejects.toThrow();
  });

  it("refuses trailing data, bad base64 and non-lines", async () => {
    const key = await encodeSshPublicKey(await webCryptoMaterial("ed25519"));
    const [type, base64] = key.line.split(" ");
    const blob = Uint8Array.from(atob(base64!), (character) => character.charCodeAt(0));
    const padded = btoa(String.fromCharCode(...blob, 0, 0, 0, 0));
    await expect(parseSshPublicKey(`${type} ${padded}`)).rejects.toThrow();
    await expect(parseSshPublicKey(`${type} !!!`)).rejects.toThrow();
    await expect(parseSshPublicKey("not a key")).rejects.toThrow();
  });

  it("refuses RSA keys under 3072 bits, however they are padded, and malformed points", async () => {
    const exponent = new Uint8Array([1, 0, 1]);
    const rsa = (modulus: Uint8Array) => encodeSshPublicKey({ algorithm: "rsa", modulus, exponent });
    // 2048 bits, 3071 bits, and 2048 bits behind enough zero bytes to be 3072 bits long.
    await expect(rsa(new Uint8Array(256).fill(0xff))).rejects.toThrow("3072");
    await expect(rsa(Uint8Array.of(0x7f, ...new Uint8Array(383).fill(0xff)))).rejects.toThrow("3072");
    await expect(rsa(Uint8Array.of(...new Uint8Array(128), ...new Uint8Array(256).fill(0xff)))).rejects.toThrow("3072");
    await expect(rsa(new Uint8Array(384).fill(0xff))).resolves.toMatchObject({ algorithm: "rsa" });
    await expect(encodeSshPublicKey({ algorithm: "ecdsa-p256", publicKey: new Uint8Array(33) })).rejects.toThrow();
    // A P-256 point is not a P-384 key, and the other way round.
    const p256 = await webCryptoMaterial("ecdsa-p256");
    const p384 = await webCryptoMaterial("ecdsa-p384");
    await expect(encodeSshPublicKey({ ...p256, algorithm: "ecdsa-p384" } as SshPublicKeyMaterial)).rejects.toThrow();
    await expect(encodeSshPublicKey({ ...p384, algorithm: "ecdsa-p256" } as SshPublicKeyMaterial)).rejects.toThrow();
  });

  it("refuses an ECDSA key whose curve doesn't match its type", async () => {
    const key = await encodeSshPublicKey(await webCryptoMaterial("ecdsa-p384"));
    const blob = Uint8Array.from(atob(key.line.split(" ")[1]!), (character) => character.charCodeAt(0));
    // The curve name comes second in the blob, after the type. Only it changes, and lengths stay the same.
    const text = String.fromCharCode(...blob);
    const at = text.lastIndexOf("nistp384");
    const swapped = `${text.slice(0, at)}nistp256${text.slice(at + 8)}`;
    await expect(parseSshPublicKey(`ecdsa-sha2-nistp384 ${btoa(swapped)}`)).rejects.toThrow("curve");
  });

  it("strips control characters from comments", async () => {
    const key = await encodeSshPublicKey(await webCryptoMaterial("ed25519"), "line one\nline\ttwo");
    expect(key.comment).toBe("line one line two");
  });

  it("rejects weak RSA parameters, off-curve ECDSA points, and multiline OpenSSH strings", async () => {
    const goodModulus = new Uint8Array(384).fill(0xff);
    // RSA exponent 0, 1, 2, even, or > 64 bits.
    for (const exponent of [
      new Uint8Array(0),
      new Uint8Array([0]),
      new Uint8Array([1]),
      new Uint8Array([2]),
      new Uint8Array([4]),
      new Uint8Array(9).fill(0xff)
    ]) {
      await expect(encodeSshPublicKey({ algorithm: "rsa", modulus: goodModulus, exponent })).rejects.toSatisfy((error) =>
        isRelockerCryptoError(error, "invalid_format")
      );
    }

    // Even RSA modulus and oversized >16384-bit modulus.
    const evenModulus = new Uint8Array(384).fill(0xff);
    evenModulus[evenModulus.length - 1] = 0xfe;
    await expect(
      encodeSshPublicKey({ algorithm: "rsa", modulus: evenModulus, exponent: new Uint8Array([1, 0, 1]) })
    ).rejects.toThrow(/odd/u);
    const hugeModulus = new Uint8Array(2049).fill(0xff);
    await expect(
      encodeSshPublicKey({ algorithm: "rsa", modulus: hugeModulus, exponent: new Uint8Array([1, 0, 1]) })
    ).rejects.toThrow(/16384/u);

    // Off-curve P-256 and P-384 points (including (0, 0) and perturbed valid points).
    for (const algorithm of ["ecdsa-p256", "ecdsa-p384"] as const) {
      const valid = (await webCryptoMaterial(algorithm)) as Extract<SshPublicKeyMaterial, { algorithm: typeof algorithm }>;
      const zeros = new Uint8Array(valid.publicKey.length);
      zeros[0] = 0x04;
      await expect(encodeSshPublicKey({ algorithm, publicKey: zeros })).rejects.toThrow(/curve/u);
      const perturbed = valid.publicKey.slice();
      perturbed[perturbed.length - 1] = perturbed[perturbed.length - 1]! ^ 0x01;
      await expect(encodeSshPublicKey({ algorithm, publicKey: perturbed })).rejects.toThrow(/curve/u);
    }

    // Multiline OpenSSH lines must be rejected (even with valid base64 on the first line).
    const ed = await encodeSshPublicKey(await webCryptoMaterial("ed25519"), "ok");
    const [type, b64] = ed.line.split(" ");
    await expect(parseSshPublicKey(`${type}\n${b64}`)).rejects.toThrow();
    await expect(parseSshPublicKey(`${type} ${b64}\n${ed.line}`)).rejects.toThrow();
    await expect(parseSshPublicKey(`${type} ${b64} comment\nsecond-line`)).rejects.toThrow();
    // Single trailing newline (e.g. from reading a .pub file) is still accepted.
    await expect(parseSshPublicKey(`${ed.line}\n`)).resolves.toMatchObject({ fingerprint: ed.fingerprint });
  });
});
