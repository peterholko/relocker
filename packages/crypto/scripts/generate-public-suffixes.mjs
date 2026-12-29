#!/usr/bin/env node
// Regenerate the browser table from the checked-in Public Suffix List snapshot.
// Refresh data/public_suffix_list.dat from https://publicsuffix.org/list/public_suffix_list.dat first.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { domainToASCII } from "node:url";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const source = readFileSync(resolve(root, "data/public_suffix_list.dat"), "utf8");
const appleCopy = readFileSync(resolve(root, "../../apps/apple/RelockerKit/Sources/RelockerCore/Resources/public_suffix_list.dat"), "utf8");
if (appleCopy !== source) throw new Error("The Apple Public Suffix List snapshot differs from the browser's.");
const supplement = readFileSync(resolve(root, "data/known_shared_suffixes.txt"), "utf8");
const appleSupplement = readFileSync(resolve(root, "../../apps/apple/RelockerKit/Sources/RelockerCore/Resources/known_shared_suffixes.txt"), "utf8");
if (appleSupplement !== supplement) throw new Error("The Apple shared-host supplement differs from the browser's.");
const version = /^\/\/ VERSION: (.+)$/m.exec(source)?.[1];
if (!version || !source.includes("// ===BEGIN PRIVATE DOMAINS===")) {
  throw new Error("The Public Suffix List snapshot is incomplete.");
}

const rules = source.split(/\r?\n/u).map((line) => line.trim().split(/\s/u, 1)[0]).filter((line) => line && !line.startsWith("//")).map((line) => {
  const marker = line.startsWith("!") ? "!" : line.startsWith("*.") ? "*." : "";
  const ascii = domainToASCII(line.slice(marker.length));
  if (!ascii || ascii.includes("..")) throw new Error(`Invalid public suffix rule: ${line}`);
  return `${marker}${ascii.toLowerCase()}`;
});
const chunks = [];
for (let index = 0; index < rules.length; index += 80) {
  chunks.push(JSON.stringify(rules.slice(index, index + 80).join("\n")));
}
const hash = createHash("sha256").update(source).digest("hex");
const shared = supplement.split(/\r?\n/u).map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
if (!shared.every((host) => domainToASCII(host) === host)) throw new Error("The shared-host supplement has an invalid hostname.");
const output = `// Generated from data/public_suffix_list.dat by scripts/generate-public-suffixes.mjs.\n// ${version}; source SHA-256 ${hash}.\n// The source list is Mozilla Public License 2.0; keep it with this generated table.\nexport const PUBLIC_SUFFIX_RULES = [\n${chunks.map((chunk) => `  ${chunk}`).join(",\n")}\n].join("\\n");\nexport const KNOWN_SHARED_SUFFIXES = ${JSON.stringify(shared)};\n`;
const target = resolve(root, "src/public-suffix-data.ts");
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== output) throw new Error("The generated Public Suffix table is stale.");
} else {
  writeFileSync(target, output);
}
