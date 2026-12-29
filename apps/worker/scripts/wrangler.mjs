#!/usr/bin/env node
// Runs wrangler with your own deployment's settings when you have them.
//
// wrangler.jsonc is a template: its production block names an example domain and no database.
// Your real values (domain, D1 database ID, app IDs) go in wrangler.local.jsonc, a copy of it
// that git ignores. The npm scripts that touch production come through here, so they pick that
// file up by themselves.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const local = resolve(root, "wrangler.local.jsonc");
const config = existsSync(local) ? ["--config", local] : [];
if (config.length === 0) {
  console.error("No wrangler.local.jsonc: using the template as it is. Copy wrangler.jsonc to wrangler.local.jsonc and fill in env.production for your own deployment.");
}
const result = spawnSync("npx", ["wrangler", ...process.argv.slice(2), ...config], { cwd: root, stdio: "inherit" });
process.exit(result.status ?? 1);
