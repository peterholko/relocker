// Makes the fixed values in RelockerChecks/LeaseRelayChecks.swift, so that the sealed form of a
// lease request and its answer (RelockerLeases/LeaseRelay.swift) is checked against something
// other than Swift: OpenSSL does the ML-KEM-1024, and Node the rest. Sealing uses fresh random
// values, so each run prints different ones, and all of them must open.
//
//   node apps/apple/scripts/relay-vector.mjs
//
// It needs OpenSSL 3.5 or later ($OPENSSL, or Homebrew's).
import { execFileSync } from "node:child_process";
import { createCipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const openssl = process.env.OPENSSL ?? "/opt/homebrew/opt/openssl@3/bin/openssl";
const run = (...args) => execFileSync(openssl, args, { stdio: ["ignore", "pipe", "inherit"] });

// The request, the approval key and the approval are LeaseChecks.swift's.
const checks = readFileSync(new URL("../RelockerKit/Sources/RelockerChecks/LeaseChecks.swift", import.meta.url), "utf8");
const payload = (prefix) => Buffer.from(new RegExp(`"${prefix}([A-Za-z0-9_-]+)"`, "u").exec(checks)[1], "base64url");
const request = payload("relocker-lease-request:");
const approvalKey = payload("relocker-phone-key:");
const approval = payload("relocker-lease-approval:");

const seal = (key, plain, label) => {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(label));
  return Buffer.concat([nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
};

const folder = mkdtempSync(join(tmpdir(), "relay-vector-"));
try {
  const key = join(folder, "key.pem");
  const seed = Buffer.from(Array.from({ length: 64 }, (_, i) => i));
  run("genpkey", "-algorithm", "ML-KEM-1024", "-pkeyopt", `hexseed:${seed.toString("hex")}`, "-out", key);
  // The public key is the last 1,568 bytes of its DER form.
  const sealingKey = run("pkey", "-in", key, "-pubout", "-outform", "DER").subarray(-1568);
  run("pkeyutl", "-encap", "-inkey", key, "-secret", join(folder, "secret"), "-out", join(folder, "encapsulated"));
  const secret = readFileSync(join(folder, "secret"));
  const encapsulated = readFileSync(join(folder, "encapsulated"));

  const offer = Buffer.concat([approvalKey, sealingKey]);
  const salt = Buffer.concat([encapsulated, offer]);
  const derive = (label) => Buffer.from(hkdfSync("sha256", secret, salt, label, 32));
  const requestLabel = "relocker-lease-relay-v1 request";
  const answerLabel = "relocker-lease-relay-v1 answer";

  const length = Buffer.alloc(4);
  length.writeUInt32BE(request.length);
  const padded = Buffer.alloc(Math.ceil((4 + request.length) / 1024) * 1024);
  Buffer.concat([length, request]).copy(padded);

  const hash = createHash("sha256").update("relocker-phone-offer-v1\0").update(offer).digest();
  const bits = [...hash].map((byte) => byte.toString(2).padStart(8, "0")).join("").slice(0, 100);
  const fingerprint = bits.match(/.{5}/gu).map((five) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[parseInt(five, 2)]).join("").match(/.{4}/gu).join("-");

  const show = (name, value) => console.log(`    static let ${name} =\n        "${value}"`);
  show("fingerprint", fingerprint);
  show("sealingKeyHash", createHash("sha256").update(sealingKey).digest("hex"));
  show("sealedRequest", Buffer.concat([encapsulated, seal(derive(requestLabel), padded, requestLabel)]).toString("base64url"));
  show("sealedApproval", seal(derive(answerLabel), Buffer.concat([Buffer.from([1]), approval]), answerLabel).toString("base64url"));
} finally {
  rmSync(folder, { recursive: true, force: true });
}
