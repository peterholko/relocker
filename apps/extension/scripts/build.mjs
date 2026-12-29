#!/usr/bin/env node
// Builds the extension into dist/ for one Relocker origin:
//
//   RELOCKER_ORIGIN=https://vault.example.com npm run build --workspace @relocker/extension
//
// The origin is compiled in and is the extension's only host permission. To avoid typing it
// each time, put it on a line of its own in origin.local, which git ignores. With neither, the
// build stops instead of guessing a server.
// Optional RELOCKER_EXTENSION_KEY (a base64 public key) pins the extension ID,
// which the Worker's CHROME_EXTENSION_IDS must list.
//
// A test build, for the automated browser test only, needs --test:
//
//   RELOCKER_ORIGIN=http://localhost:8787 RELOCKER_TEST_HOSTS=http://127.0.0.1:8793 npm run build --workspace @relocker/extension -- --test
//
// Automation can't click the toolbar button that grants activeTab, so a test build gets host
// permission for its own login page instead. It goes to test-build/dist, never to dist/, so it
// can't be loaded by mistake, and RELOCKER_TEST_HOSTS left set in a shell stops a real build
// rather than slipping into it.
import { existsSync, readFileSync } from "node:fs";
import { cp, mkdir, rm, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

import esbuild from "esbuild";

import { buildStamp } from "../../../scripts/build-stamp.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const testBuild = process.argv.slice(2).includes("--test");
const dist = resolve(root, testBuild ? "test-build/dist" : "dist");
const pkg = JSON.parse(await (await import("node:fs/promises")).readFile(resolve(root, "package.json"), "utf8"));

function relockerOrigin(value) {
  const url = new URL(value);
  const loopback = url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname);
  // A `*` would become a wildcard host permission.
  if (url.hostname.includes("*") || (url.protocol !== "https:" && !loopback) || url.pathname !== "/" || url.search || url.hash || url.username) {
    throw new Error(`RELOCKER_ORIGIN must be an https:// origin (or http://localhost for development), not ${value}`);
  }
  return url.origin;
}

/** The browser test's own login page: loopback only, so a test build can never reach real sites. */
function testHost(value) {
  const origin = relockerOrigin(value);
  if (!["localhost", "127.0.0.1"].includes(new URL(origin).hostname)) {
    throw new Error(`RELOCKER_TEST_HOSTS takes loopback origins only, not ${value}`);
  }
  return origin;
}

const testHosts = (process.env.RELOCKER_TEST_HOSTS ?? "")
  .split(",")
  .map((host) => host.trim())
  .filter(Boolean)
  .map(testHost);
if (testHosts.length && !testBuild) {
  throw new Error("RELOCKER_TEST_HOSTS is set, but this is a real build. Unset it, or build with --test for the browser test.");
}
if (testBuild && !testHosts.length) {
  throw new Error("A test build (--test) needs RELOCKER_TEST_HOSTS: the browser test's own login page.");
}

// Your server: RELOCKER_ORIGIN, or a line in origin.local beside package.json (git ignores it),
// so a plain "npm run build" keeps building for your own vault.
const originFile = resolve(root, "origin.local");
const chosen = (process.env.RELOCKER_ORIGIN ?? (existsSync(originFile) ? readFileSync(originFile, "utf8") : "")).trim();
if (!chosen) {
  throw new Error(
    "Which server is this extension for? Set RELOCKER_ORIGIN=https://your.server, or put that address in apps/extension/origin.local. For the local development server: RELOCKER_ORIGIN=http://localhost:8787"
  );
}
const origin = relockerOrigin(chosen);

// Relocker's icon, drawn here so the extension carries no image files. Everything comes from the
// web app's tab icon, apps/web/public/favicon.svg: the gradient tile, its corner radius and the
// gear-and-keyhole path. So the two can't drift apart. The small sizes keep that file's enlarged
// mark, which leaves the keyhole open at 16 pixels; 128 draws the mark at its natural size.

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(bytes) {
  let c = 0xffffffff;
  for (const byte of bytes) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, "ascii");
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}
const artworkFile = resolve(root, "../web/public/favicon.svg");
const artwork = readFileSync(artworkFile, "utf8");
function artworkValue(pattern, what) {
  const match = artwork.match(pattern);
  if (!match) throw new Error(`${artworkFile}: can't find the ${what}.`);
  return match[1];
}
const VIEW = Number(artworkValue(/viewBox="0 0 ([\d.]+) [\d.]+"/, "square viewBox"));
const CORNER = Number(artworkValue(/<rect\b[^>]*\brx="([\d.]+)"/, "tile's corner radius"));
const STOPS = [...artwork.matchAll(/<stop\b([^>]*)\/>/g)].map(([, attributes]) => {
  const hex = attributes.match(/stop-color="#([0-9a-f]{6})"/i)?.[1];
  if (!hex) throw new Error(`${artworkFile}: every gradient stop needs a six-digit stop-color.`);
  return { offset: Number(attributes.match(/offset="([\d.]+)"/)?.[1] ?? 0), color: [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16)) };
});
if (STOPS.length < 2) throw new Error(`${artworkFile}: the tile's gradient needs at least two stops.`);
const ENLARGED = Number(artwork.match(/scale\(([\d.]+)\)/)?.[1] ?? 1);

/** The path as closed polygons, with its curves cut into short straight pieces. Absolute commands only. */
function polygons(d) {
  const tokens = d.match(/[A-Za-z]|-?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?/gi) ?? [];
  const shapes = [];
  const pieces = 16;
  let shape = null;
  let command = "";
  let x = 0;
  let y = 0;
  let i = 0;
  const number = () => {
    const value = Number(tokens[i++]);
    if (!Number.isFinite(value)) throw new Error(`${artworkFile}: the path has a number missing after ${command}.`);
    return value;
  };
  while (i < tokens.length) {
    if (/^[A-Za-z]$/.test(tokens[i])) command = tokens[i++];
    switch (command) {
      case "M":
        x = number();
        y = number();
        shape = [[x, y]];
        shapes.push(shape);
        command = "L";
        break;
      case "L":
        x = number();
        y = number();
        shape.push([x, y]);
        break;
      case "H":
        x = number();
        shape.push([x, y]);
        break;
      case "V":
        y = number();
        shape.push([x, y]);
        break;
      case "Q": {
        const [cx, cy, ex, ey] = [number(), number(), number(), number()];
        for (let step = 1; step <= pieces; step += 1) {
          const t = step / pieces;
          const u = 1 - t;
          shape.push([u * u * x + 2 * u * t * cx + t * t * ex, u * u * y + 2 * u * t * cy + t * t * ey]);
        }
        [x, y] = [ex, ey];
        break;
      }
      case "C": {
        const [ax, ay, bx, by, ex, ey] = [number(), number(), number(), number(), number(), number()];
        for (let step = 1; step <= pieces; step += 1) {
          const t = step / pieces;
          const u = 1 - t;
          shape.push([
            u ** 3 * x + 3 * u * u * t * ax + 3 * u * t * t * bx + t ** 3 * ex,
            u ** 3 * y + 3 * u * u * t * ay + 3 * u * t * t * by + t ** 3 * ey
          ]);
        }
        [x, y] = [ex, ey];
        break;
      }
      case "Z":
        [x, y] = shape[0];
        command = "";
        break;
      default:
        throw new Error(`${artworkFile}: the path command "${command || tokens[i]}" isn't one this build draws.`);
    }
  }
  return shapes;
}
const MARK = polygons(artworkValue(/\sd="([^"]+)"/, "mark's path"));

/** Inside the mark, counting crossings so the keyhole stays open (the SVG's evenodd rule). */
function inMark(px, py) {
  let inside = false;
  for (const shape of MARK) {
    for (let a = 0, b = shape.length - 1; a < shape.length; b = a, a += 1) {
      const [xa, ya] = shape[a];
      const [xb, yb] = shape[b];
      if (ya > py !== yb > py && px < ((xb - xa) * (py - ya)) / (yb - ya) + xa) inside = !inside;
    }
  }
  return inside;
}
function inTile(px, py) {
  if (px < 0 || py < 0 || px > VIEW || py > VIEW) return false;
  const cx = Math.min(Math.max(px, CORNER), VIEW - CORNER);
  const cy = Math.min(Math.max(py, CORNER), VIEW - CORNER);
  return (px - cx) ** 2 + (py - cy) ** 2 <= CORNER ** 2;
}
/** The tile's gradient runs corner to corner, as the SVG's x2="100%" y2="100%" does. */
function gradient(px, py) {
  const t = Math.min(Math.max((px + py) / (2 * VIEW), 0), 1);
  let index = 1;
  while (index < STOPS.length - 1 && STOPS[index].offset < t) index += 1;
  const from = STOPS[index - 1];
  const to = STOPS[index];
  const share = to.offset > from.offset ? Math.min(Math.max((t - from.offset) / (to.offset - from.offset), 0), 1) : 1;
  return from.color.map((channel, i) => channel + (to.color[i] - channel) * share);
}

function icon(size) {
  const scale = size >= 96 ? 1 : ENLARGED;
  const samples = size >= 96 ? 4 : 6;
  const center = VIEW / 2;
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y += 1) {
    const row = y * (size * 4 + 1);
    raw[row] = 0;
    for (let x = 0; x < size; x += 1) {
      const sum = [0, 0, 0];
      let covered = 0;
      for (let sy = 0; sy < samples; sy += 1) {
        for (let sx = 0; sx < samples; sx += 1) {
          const px = ((x + (sx + 0.5) / samples) * VIEW) / size;
          const py = ((y + (sy + 0.5) / samples) * VIEW) / size;
          if (!inTile(px, py)) continue;
          const white = inMark(center + (px - center) / scale, center + (py - center) / scale);
          const color = white ? [255, 255, 255] : gradient(px, py);
          covered += 1;
          for (let channel = 0; channel < 3; channel += 1) sum[channel] += color[channel];
        }
      }
      const offset = row + 1 + x * 4;
      for (let channel = 0; channel < 3; channel += 1) {
        raw[offset + channel] = covered ? Math.round(sum[channel] / covered) : 0;
      }
      raw[offset + 3] = Math.round((covered / samples ** 2) * 255);
    }
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header[8] = 8; // bit depth
  header[9] = 6; // RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", header),
    chunk("IDAT", deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0))
  ]);
}

// --- Build ---------------------------------------------------------------------------

await rm(dist, { recursive: true, force: true });
await mkdir(resolve(dist, "icons"), { recursive: true });
await cp(resolve(root, "public"), dist, { recursive: true });

const icons = {};
for (const size of [16, 32, 48, 128]) {
  await writeFile(resolve(dist, "icons", `icon-${size}.png`), icon(size));
  icons[size] = `icons/icon-${size}.png`;
}

const manifest = {
  manifest_version: 3,
  // A test build says so, so it can't be mistaken for the real one.
  name: testBuild ? "Relocker (TEST)" : "Relocker",
  description: "Fills logins from your Relocker vault. They are decrypted only on this device.",
  version: pkg.version,
  // What chrome://extensions shows instead: the version and the commit.
  version_name: buildStamp(root).label,
  // 140: the first version that can limit chrome.storage.local to the extension's own pages.
  minimum_chrome_version: "140",
  icons,
  permissions: ["activeTab", "alarms", "clipboardWrite", "contextMenus", "identity", "idle", "offscreen", "scripting", "storage"],
  // The vault's whole origin: Chrome ignores the path in a host permission, so `${origin}/api/*`
  // would grant exactly the same. It's needed for the API calls, which the server answers without CORS.
  host_permissions: [`${origin}/*`, ...testHosts.map((host) => `${host}/*`)],
  background: { service_worker: "service-worker.js", type: "module" },
  action: { default_popup: "popup.html", default_title: "Relocker", default_icon: { 16: icons[16], 32: icons[32] } },
  // Opening the popup by keyboard grants activeTab, like clicking the toolbar button.
  commands: {
    _execute_action: { suggested_key: { default: "Ctrl+Shift+L", mac: "Command+Shift+L" }, description: "Open Relocker" }
  },
  content_security_policy: {
    extension_pages: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src ${origin}; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
  },
  ...(process.env.RELOCKER_EXTENSION_KEY ? { key: process.env.RELOCKER_EXTENSION_KEY } : {})
};
await writeFile(resolve(dist, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);

await esbuild.build({
  absWorkingDir: root,
  bundle: true,
  entryPoints: ["src/service-worker.ts", "src/popup.ts", "src/offscreen.ts"],
  format: "esm",
  outdir: dist,
  platform: "browser",
  target: "chrome120",
  // Not minified: the functions injected into pages are sent as source text.
  minify: false,
  legalComments: "none",
  define: { __RELOCKER_ORIGIN__: JSON.stringify(origin) },
  logLevel: "warning"
});

console.log(`Built ${testBuild ? "test-build/dist/" : "dist/"} for ${origin}${testBuild ? ` (TEST BUILD: also ${testHosts.join(", ")}; never load it for real)` : ""}`);
